use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::mode::Mode;
use crate::system::command;
use crate::{Error, System};

const TIMEOUT: Duration = Duration::from_secs(30);

/// Fails on any rule the kernel or feature ABI would ignore. Loads nothing.
const VERIFY: [&str; 6] = [
    "-Q",
    "-S",
    "--warn=rule-not-enforced",
    "--warn=rule-downgraded",
    "--Werror=rule-not-enforced",
    "--Werror=rule-downgraded",
];

impl System {
    /// The labels a policy text defines: its profile, then its hats and child profiles.
    pub(crate) fn names(&self, policy: &[u8]) -> Result<Vec<String>, Error> {
        let names = self.parse(&["-Q", "-N"], policy)?;
        Ok(String::from_utf8_lossy(&names)
            .lines()
            .map(str::to_owned)
            .collect())
    }

    /// Compiles a complete profile without loading it.
    pub(crate) fn compile(&self, policy: &[u8], mode: Mode) -> Result<Vec<u8>, Error> {
        let options: &[&str] = match mode {
            Mode::Watch => &["-Q", "-S", "-C"],
            Mode::Enforce | Mode::Off => &["-Q", "-S"],
        };
        let binary = self.parse(options, policy)?;
        if binary.is_empty() {
            return Err(Error::refused(
                "AppArmor did not compile a complete profile.",
            ));
        }
        Ok(binary)
    }

    pub(crate) fn verify(&self, policy: &[u8]) -> Result<(), Error> {
        self.parse(&VERIFY, policy).map(|_| ())
    }

    /// Replaces the running profile with one from `compile`.
    pub(crate) fn load(&self, binary: &[u8]) -> Result<(), Error> {
        self.parse(&["-r", "-B"], binary).map(|_| ())
    }

    /// Programs that run under the profile continue without one.
    pub(crate) fn unload(&self, policy: &[u8]) -> Result<(), Error> {
        self.parse(&["-R"], policy).map(|_| ())
    }

    fn parser(&self) -> Result<&PathBuf, Error> {
        self.parsers
            .iter()
            .find(|path| path.is_file())
            .ok_or_else(|| Error::refused("Install the AppArmor parser to apply changes."))
    }

    pub(crate) fn parse(&self, options: &[&str], input: &[u8]) -> Result<Vec<u8>, Error> {
        let mut child = command(self.parser()?)
            .arg("-K")
            .args(options)
            .current_dir(&self.profiles)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let (Some(mut stdin), Some(stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            return Err(Error::refused("AppArmor did not start."));
        };
        let input = input.to_vec();
        // A parser that rejects its input early closes the pipe. The exit status tells.
        thread::spawn(move || stdin.write_all(&input));
        let errors = read(stderr);
        let output = read(stdout);
        // Both pipes close when the parser ends, so waiting for them bounds the wait for it.
        let finished = output
            .recv_timeout(TIMEOUT)
            .and_then(|output| Ok((output, errors.recv_timeout(TIMEOUT)?)));
        let Ok((output, errors)) = finished else {
            child.kill()?;
            child.wait()?;
            return Err(Error::refused("AppArmor took too long to respond."));
        };
        if child.wait()?.success() {
            return Ok(output);
        }
        Err(Error::refused(parser_hint(&String::from_utf8_lossy(
            &errors,
        ))))
    }
}

fn parser_hint(errors: &str) -> &'static str {
    if errors.contains("not enforced") || errors.contains("downgrading") {
        return "This profile's feature ABI or this kernel does not enforce one of the rules. No changes were made.";
    }
    if errors.contains("conflicting x modifiers") {
        return "The profile already runs this program in another way. No changes were made.";
    }

    // The parser can print source text and paths from its temporary staging directory.
    // Give the user the recognized cause without exposing those values.
    for line in errors.lines() {
        if line.starts_with("Found reference to variable ")
            && line.ends_with(", but is never declared")
        {
            return "AppArmor found an undefined variable. Check the profile's tunables and included rules.";
        }
        let Some(error) = line.strip_prefix("AppArmor parser error") else {
            continue;
        };
        let detail = error.strip_prefix(": ").or_else(|| {
            let (_, location) = error.rsplit_once(" at line ")?;
            let (line_number, message) = location.split_once(": ")?;
            (!line_number.is_empty() && line_number.bytes().all(|byte| byte.is_ascii_digit()))
                .then_some(message)
        });
        let Some(detail) = detail else {
            continue;
        };
        if detail.starts_with("Could not open 'abi/") {
            return "AppArmor could not read the selected feature ABI. Check that its file is installed.";
        }
        if detail.starts_with("Could not open ") {
            return "AppArmor could not open an included file. Check its path and whether the file exists.";
        }
        if detail.starts_with("syntax error")
            || detail.starts_with("missing an end of line character")
        {
            return "AppArmor found invalid syntax. Check the edited statement and its includes for missing commas, quotes, or braces.";
        }
        if detail.starts_with("Invalid network entry") {
            return "AppArmor rejected a network statement. Check its socket family, type, and protocol.";
        }
    }
    "AppArmor rejected this policy. Ask an administrator to check the profile."
}

fn read(mut stream: impl Read + Send + 'static) -> mpsc::Receiver<Vec<u8>> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut content = Vec::new();
        if stream.read_to_end(&mut content).is_ok() {
            // The receiver is gone only after a timeout.
            let _ = sender.send(content);
        }
    });
    receiver
}

#[cfg(test)]
mod tests {
    use crate::parser::parser_hint;

    #[test]
    fn known_parser_errors_are_actionable_without_copying_source() {
        let noise =
            "Warning from stdin (line 1): config file '/etc/apparmor/parser.conf' not found";
        for (error, hint) in [
            (
                "AppArmor parser error at line 3: missing an end of line character? (entry: /fixture/private)",
                "invalid syntax",
            ),
            (
                "AppArmor parser error at line 2: Could not open 'abstractions/fixture-private'",
                "could not open an included file",
            ),
            (
                "Found reference to variable fixture-private, but is never declared",
                "undefined variable",
            ),
            (
                "AppArmor parser error at line 2: Invalid network entry.",
                "rejected a network statement",
            ),
            (
                "AppArmor parser error at line 2: Could not open 'abi/fixture-private'",
                "could not read the selected feature ABI",
            ),
            ("conflicting x modifiers", "already runs this program"),
            ("rule was not enforced", "does not enforce"),
        ] {
            let message = parser_hint(&format!("{noise}\n{error}"));
            assert!(message.contains(hint), "{message}");
            assert!(!message.contains("fixture-private"));
            assert!(!message.contains("/fixture/private"));
        }
        assert_eq!(
            parser_hint("diagnostic with unexpected format: Could not open 'private'"),
            "AppArmor rejected this policy. Ask an administrator to check the profile."
        );
    }
}
