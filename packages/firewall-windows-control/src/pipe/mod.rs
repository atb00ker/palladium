//! One exchange per local connection. A little-endian u32 length precedes each JSON payload.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use palladium_firewall::contract::{MAX_REQUEST, Request, Response};
use windows_sys::Win32::Foundation::{
    ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeServerProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, WaitNamedPipeW,
};

use crate::pipe::transfer::{Transfer, wait_millis};
use crate::security::{Descriptor, check, wide};
use crate::service::{Service, running_pid};

mod frame;
mod peer;
mod transfer;

pub use crate::pipe::peer::{CallerIdentity, Peer};

const NAME: &str = r"\\.\pipe\ProtectedPrefix\Administrators\PalladiumFirewall";
// Read, write and synchronize for interactive users. Generic write would give them the
// FILE_CREATE_PIPE_INSTANCE bit, which aliases FILE_APPEND_DATA on a pipe.
const USE_PIPE: u32 = 0x0012_019b;
const MEMBERS: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019b;;;IU)";
const BUFFER: u32 = 64 * 1024;
const RESPONSE_LIMIT: usize = 4 << 20;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);
const ACK_TIMEOUT: Duration = Duration::from_millis(250);
const ACK: [u8; 1] = [1];

/// The exclusive service end. It keeps its instance between calls to `serve_one`.
pub struct Pipe(OwnedHandle);

impl Pipe {
    pub fn bind() -> io::Result<Self> {
        let name = wide(NAME);
        let members = Descriptor::parse(MEMBERS)?;
        // SAFETY: name is nul terminated and the descriptor lives throughout the call.
        let handle = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                BUFFER,
                BUFFER,
                0,
                &members.attributes(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateNamedPipeW returned a new handle with an exclusive owner.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(handle) }))
    }

    /// Waits up to `idle_timeout` for a connection, then handles one bounded exchange.
    pub fn serve_one(
        &mut self,
        service: &Service,
        idle_timeout: Duration,
        handle: impl FnOnce(Peer, Request) -> Response,
    ) -> io::Result<()> {
        let pipe = self.0.as_raw_handle();
        let stop = Some(service.stop_event());
        let idle = Transfer::new(&self.0, Instant::now() + idle_timeout, stop);
        // SAFETY: pipe is the one open server instance. Transfer completes or drains the I/O.
        let connected = idle.operation(|operation| unsafe { ConnectNamedPipe(pipe, operation) });
        match connected {
            Ok(_) => {}
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_CONNECTED.cast_signed()) => {}
            Err(error) if error.raw_os_error() == Some(ERROR_NO_DATA.cast_signed()) => {
                // The client closed before accepting. Disconnect resets the instance for reuse.
                // SAFETY: pipe is open, and ConnectNamedPipe has completed.
                unsafe { DisconnectNamedPipe(pipe) };
                return Ok(());
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(());
            }
            Err(error) => return Err(error),
        }
        let _disconnect = Disconnect(&self.0);
        if service.is_stopping() {
            return Ok(());
        }

        let input = Transfer::new(&self.0, Instant::now() + REQUEST_TIMEOUT, stop);
        let request = frame::read(&input, MAX_REQUEST as usize);
        let response = match request {
            Ok(request) => match Peer::capture(pipe) {
                Ok(peer) if !service.is_stopping() => handle(peer, request),
                Ok(_) => return Ok(()),
                Err(_) => Response::failure("The firewall could not verify the caller."),
            },
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                Response::failure("The firewall request is invalid or too large.")
            }
            // A client that closes or stalls must not stop the firewall or keep the pipe occupied.
            Err(_) => return Ok(()),
        };
        let frame = frame::encode(&response, RESPONSE_LIMIT).or_else(|_| {
            frame::encode(
                &Response::failure("The firewall response is too large."),
                RESPONSE_LIMIT,
            )
        })?;
        let output = Transfer::new(&self.0, Instant::now() + RESPONSE_TIMEOUT, stop);
        if output.write_all(&frame).is_ok() {
            // Disconnect discards buffered data. An acknowledgment lets a waiting client drain
            // it without the unbounded wait that FlushFileBuffers would require.
            let ack = Transfer::new(&self.0, Instant::now() + ACK_TIMEOUT, stop);
            let _ = ack.read_exact(&mut [0]);
        }
        Ok(())
    }
}

struct Disconnect<'a>(&'a OwnedHandle);

impl Drop for Disconnect<'_> {
    fn drop(&mut self) {
        // SAFETY: all binding, reads and writes have completed, and the handle is still open.
        unsafe { DisconnectNamedPipe(self.0.as_raw_handle()) };
    }
}

/// Exchanges a typed request and response with the SCM-verified, local Palladium service.
pub fn ask(request: &Request) -> io::Result<Response> {
    let frame = frame::encode(request, MAX_REQUEST as usize)?;
    let pipe = connect()?;
    verify(&pipe)?;
    let exchange = Transfer::new(&pipe, Instant::now() + RESPONSE_TIMEOUT, None);
    exchange.write_all(&frame)?;
    let response: Response = frame::read(&exchange, RESPONSE_LIMIT)?;
    // The complete response is already available even if the server stopped before the ack.
    let ack = Transfer::new(&pipe, Instant::now() + ACK_TIMEOUT, None);
    let _ = ack.write_all(&ACK);
    Ok(response)
}

fn connect() -> io::Result<OwnedHandle> {
    let name = wide(NAME);
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    loop {
        // SAFETY: the name is nul terminated and opens an existing named pipe. Identification
        // lets the service read the peer identity without giving it authority to act as the peer.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                USE_PIPE,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            // SAFETY: CreateFileW succeeded, transferring ownership of the new pipe handle.
            return Ok(unsafe { OwnedHandle::from_raw_handle(handle) });
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_PIPE_BUSY.cast_signed()) {
            return Err(error);
        }
        let wait = wait_millis(deadline);
        if wait == 0 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // SAFETY: the pipe name is nul terminated and the wait is finite and nonzero.
        check(unsafe { WaitNamedPipeW(name.as_ptr(), wait) })?;
    }
}

fn verify(pipe: &OwnedHandle) -> io::Result<()> {
    let mut pid = 0;
    // SAFETY: pipe is open and pid is valid for output.
    check(unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) })?;
    if running_pid()? != pid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "The pipe does not belong to the Palladium firewall service.",
        ));
    }
    Ok(())
}
