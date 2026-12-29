use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null;
use std::sync::{Mutex, OnceLock};

use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_SPECIFIC_ERROR, HANDLE,
    NO_ERROR, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
    RegisterServiceCtrlHandlerExW, SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STATUS_PROCESS,
    SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    SetServiceStatus, StartServiceCtrlDispatcherW,
};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForSingleObject};

use crate::security::{check, require_system, wide};

pub const SERVICE_NAME: &str = "PalladiumFirewall";
const WAIT_HINT_MS: u32 = 15_000;

struct Entry {
    run: fn(Service) -> io::Result<()>,
    stop: OwnedHandle,
    result: Mutex<Option<io::Result<()>>>,
}

static ENTRY: OnceLock<Entry> = OnceLock::new();

/// The lifecycle of a service running under the Windows Service Control Manager.
pub struct Service {
    status: SERVICE_STATUS_HANDLE,
    stop: &'static OwnedHandle,
}

impl Service {
    pub fn is_stopping(&self) -> bool {
        // SAFETY: stop is an open event and the zero timeout only checks its state.
        unsafe { WaitForSingleObject(self.stop_event(), 0) == WAIT_OBJECT_0 }
    }

    pub fn set_running(&self) -> io::Result<()> {
        report(self.status, SERVICE_RUNNING, None)
    }

    pub fn set_stopping(&self) -> io::Result<()> {
        report(self.status, SERVICE_STOP_PENDING, None)
    }

    pub(crate) fn stop_event(&self) -> HANDLE {
        self.stop.as_raw_handle()
    }
}

pub(crate) fn event() -> io::Result<OwnedHandle> {
    // SAFETY: null attributes and name create a new unnamed and non-inheritable event.
    let handle = unsafe { CreateEventW(null(), 1, 0, null()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateEventW succeeded and transferred ownership of the new event handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Runs the firewall service in the process launched for it by SCM.
pub fn run_service(run: fn(Service) -> io::Result<()>) -> io::Result<()> {
    let entry = Entry {
        run,
        stop: event()?,
        result: Mutex::new(None),
    };
    ENTRY
        .set(entry)
        .map_err(|_| io::Error::other("The service dispatcher already started."))?;
    let mut name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: name and table are valid until the dispatcher returns. The final row is null.
    check(unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) })?;
    ENTRY
        .get()
        .and_then(|entry| entry.result.lock().ok()?.take())
        .unwrap_or_else(|| Err(io::Error::other("The service dispatcher did not run.")))
}

unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    let Some(entry) = ENTRY.get() else {
        return;
    };
    let result = start(entry);
    if let Ok(mut output) = entry.result.lock() {
        *output = Some(result);
    }
}

fn start(entry: &'static Entry) -> io::Result<()> {
    let name = wide(SERVICE_NAME);
    // SAFETY: name is nul terminated and the callback uses the static process entry.
    let status =
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(service_control), null()) };
    if status.is_null() {
        return Err(io::Error::last_os_error());
    }
    let result = report(status, SERVICE_START_PENDING, None)
        .and_then(|()| require_system())
        .and_then(|()| {
            (entry.run)(Service {
                status,
                stop: &entry.stop,
            })
        });
    let stopped = report(status, SERVICE_STOPPED, result.as_ref().err());
    result.and(stopped)
}

fn report(handle: SERVICE_STATUS_HANDLE, state: u32, error: Option<&io::Error>) -> io::Result<()> {
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    let (win32, specific) = match error {
        None => (NO_ERROR, 0),
        Some(error) => match error.raw_os_error() {
            Some(code) => (code.cast_unsigned(), 0),
            None => (ERROR_SERVICE_SPECIFIC_ERROR, 1),
        },
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: win32,
        dwServiceSpecificExitCode: specific,
        dwCheckPoint: u32::from(pending),
        dwWaitHint: if pending { WAIT_HINT_MS } else { 0 },
    };
    // SAFETY: handle was returned by SCM and status remains valid throughout the call.
    check(unsafe { SetServiceStatus(handle, &status) })
}

unsafe extern "system" fn service_control(
    control: u32,
    _: u32,
    _: *mut c_void,
    _: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(entry) = ENTRY.get() {
                // SAFETY: the manual-reset stop event belongs to the static entry.
                if unsafe { SetEvent(entry.stop.as_raw_handle()) } == 0 {
                    return io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(ERROR_CALL_NOT_IMPLEMENTED.cast_signed())
                        .cast_unsigned();
                }
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

struct ScHandle(SC_HANDLE);

impl ScHandle {
    fn open(handle: SC_HANDLE) -> io::Result<Self> {
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }
}

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by SCM and has a single owner.
        unsafe { CloseServiceHandle(self.0) };
    }
}

pub(crate) fn running_pid() -> io::Result<u32> {
    let status = service_status()?;
    if status.dwCurrentState != SERVICE_RUNNING
        || status.dwServiceType != SERVICE_WIN32_OWN_PROCESS
        || status.dwProcessId == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "The Palladium firewall service is down.",
        ));
    }
    Ok(status.dwProcessId)
}

/// Queries the local service registration without starting or changing the service.
pub fn is_service_installed() -> io::Result<bool> {
    match service_status() {
        Ok(_) => Ok(true),
        Err(error) if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST.cast_signed()) => {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

/// Refuses offline maintenance unless the registered firewall service stopped or is absent.
pub fn require_service_stopped() -> io::Result<()> {
    match service_status() {
        Ok(status) if status.dwCurrentState == SERVICE_STOPPED => Ok(()),
        Err(error) if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST.cast_signed()) => {
            Ok(())
        }
        Ok(_) => Err(io::Error::other(
            "Stop the Palladium firewall service before running maintenance.",
        )),
        Err(error) => Err(error),
    }
}

fn service_status() -> io::Result<SERVICE_STATUS_PROCESS> {
    let name = wide(SERVICE_NAME);
    // SAFETY: null machine and database select the local active service database.
    let manager = ScHandle::open(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) })?;
    // SAFETY: manager is open, name is nul terminated, and only SCM status access is requested.
    let service =
        ScHandle::open(unsafe { OpenServiceW(manager.0, name.as_ptr(), SERVICE_QUERY_STATUS) })?;
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0;
    // SAFETY: output is the ABI structure for SC_STATUS_PROCESS_INFO and service is open.
    check(unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&raw mut status).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    })?;
    Ok(status)
}
