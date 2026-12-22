//! Runs as root through pkexec. Reads one request and prints why it was refused.

use std::io::{self, Read, Write};
use std::process::ExitCode;

use palladium_native::change::REQUEST_LIMIT;
use palladium_native::{Error, System};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // The desktop shows a general message when this one cannot be written.
            let _ = writeln!(io::stdout(), "{error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Error> {
    let mut payload = Vec::new();
    io::stdin()
        .lock()
        .take(REQUEST_LIMIT as u64 + 1)
        .read_to_end(&mut payload)?;
    System::default().apply_request(&payload)
}
