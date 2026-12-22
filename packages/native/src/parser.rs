use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::mode::Mode;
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

    fn parse(&self, options: &[&str], input: &[u8]) -> Result<Vec<u8>, Error> {
        let mut child = Command::new(self.parser()?)
            .arg("-K")
            .args(options)
            .current_dir(&self.profiles)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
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
        let errors = String::from_utf8_lossy(&errors);
        Err(Error::refused(
            if errors.contains("not enforced") || errors.contains("downgrading") {
                "This profile's feature ABI or this kernel does not enforce one of the rules. No changes were made."
            } else if errors.contains("conflicting x modifiers") {
                "The profile already runs this program in another way. No changes were made."
            } else {
                "AppArmor rejected this policy. Ask an administrator to check the profile."
            },
        ))
    }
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
