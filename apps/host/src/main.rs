//! Answers the window in the Flatpak. The session bus starts it as the normal user when the window
//! asks, and it ends a minute after the last question.

use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    match palladium_host::serve() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(io::stderr(), "{error}");
            ExitCode::FAILURE
        }
    }
}
