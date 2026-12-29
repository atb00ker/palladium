use std::io;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::ptr::null_mut;
use std::time::Instant;

use windows_sys::Win32::Foundation::{
    ERROR_IO_PENDING, ERROR_OPERATION_ABORTED, HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{WaitForMultipleObjects, WaitForSingleObject};

use crate::security::check;
use crate::service::event;

pub(crate) struct Transfer<'a> {
    pipe: &'a OwnedHandle,
    deadline: Instant,
    stop: Option<HANDLE>,
}

impl<'a> Transfer<'a> {
    pub(crate) fn new(pipe: &'a OwnedHandle, deadline: Instant, stop: Option<HANDLE>) -> Self {
        Self {
            pipe,
            deadline,
            stop,
        }
    }

    pub(crate) fn operation(&self, start: impl FnOnce(*mut OVERLAPPED) -> i32) -> io::Result<u32> {
        let event = event()?;
        let mut operation = OVERLAPPED {
            hEvent: event.as_raw_handle(),
            ..Default::default()
        };
        let pipe = self.pipe.as_raw_handle();
        let operation = &raw mut operation;
        match check(start(operation)) {
            Ok(()) => return finish(pipe, operation, false),
            Err(error) if error.raw_os_error() == Some(ERROR_IO_PENDING.cast_signed()) => {}
            Err(error) => return Err(error),
        }
        let wait = self.wait(&event);
        if wait.is_ok() {
            return finish(pipe, operation, false);
        }
        // SAFETY: this operation is owned by this frame. Cancellation can race with completion.
        unsafe { CancelIoEx(pipe, operation) };
        // Even after cancellation Windows may still use the OVERLAPPED and caller's I/O buffer.
        // Drain it before any of those go out of scope. Use the result if completion won the race.
        match finish(pipe, operation, true) {
            Err(error) if error.raw_os_error() == Some(ERROR_OPERATION_ABORTED.cast_signed()) => {
                wait.map(|()| 0)
            }
            result => result,
        }
    }

    fn wait(&self, event: &OwnedHandle) -> io::Result<()> {
        let done = event.as_raw_handle();
        let timeout = wait_millis(self.deadline);
        let outcome = match self.stop {
            Some(stop) => {
                let handles = [done, stop];
                // SAFETY: both events remain open throughout the wait.
                unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, timeout) }
            }
            // SAFETY: done is an open event.
            None => unsafe { WaitForSingleObject(done, timeout) },
        };
        match outcome {
            WAIT_OBJECT_0 => Ok(()),
            WAIT_TIMEOUT => Err(io::ErrorKind::TimedOut.into()),
            WAIT_FAILED => Err(io::Error::last_os_error()),
            _ => Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "The firewall service is stopping.",
            )),
        }
    }

    pub(crate) fn read_exact(&self, mut bytes: &mut [u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            if Instant::now() >= self.deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let count = self.operation(|operation| {
                // SAFETY: pipe and bytes stay live until operation has completed or drained.
                unsafe {
                    ReadFile(
                        self.pipe.as_raw_handle(),
                        bytes.as_mut_ptr(),
                        bytes.len() as u32,
                        null_mut(),
                        operation,
                    )
                }
            })? as usize;
            if count == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            bytes = &mut bytes[count..];
        }
        Ok(())
    }

    pub(crate) fn write_all(&self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            if Instant::now() >= self.deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let count = self.operation(|operation| {
                // SAFETY: pipe and bytes stay live until operation has completed or drained.
                unsafe {
                    WriteFile(
                        self.pipe.as_raw_handle(),
                        bytes.as_ptr(),
                        bytes.len() as u32,
                        null_mut(),
                        operation,
                    )
                }
            })? as usize;
            if count == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            bytes = &bytes[count..];
        }
        Ok(())
    }
}

fn finish(pipe: HANDLE, operation: *mut OVERLAPPED, wait: bool) -> io::Result<u32> {
    let mut transferred = 0;
    // SAFETY: pipe and operation belong to this operation and transferred is valid for output.
    check(unsafe { GetOverlappedResult(pipe, operation, &mut transferred, i32::from(wait)) })?;
    Ok(transferred)
}

pub(crate) fn wait_millis(deadline: Instant) -> u32 {
    let nanos = deadline
        .saturating_duration_since(Instant::now())
        .as_nanos();
    // The highest DWORD value means infinite to the Windows waiting functions.
    nanos.div_ceil(1_000_000).min(u128::from(u32::MAX - 1)) as u32
}
