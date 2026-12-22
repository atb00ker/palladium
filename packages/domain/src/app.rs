//! A program added by its path. Its profile allows everything, so the program works as before and
//! rules take permissions away. Programs it starts stay under the same profile.

use sha2::{Digest, Sha256};

use crate::Refusal;
use crate::rule::check_path;

const PREFIX: &str = "palladium.";
const STEM_LIMIT: usize = 60;

/// Leaves out `change_profile`, which would let the program step out of its rules.
const RULES: &str = "\
  file,
  network,
  unix,
  dbus,
  signal,
  ptrace,
  capability,
  mount,
  umount,
  pivot_root,
  userns,
  mqueue,
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct App {
    path: String,
}

impl App {
    pub fn new(path: &str) -> Result<Self, Refusal> {
        check_path(path)?;
        Ok(Self {
            path: path.to_owned(),
        })
    }

    /// Reads back a profile that Palladium wrote. Nothing for any other, or for an edited one.
    pub fn parse(filename: &str, text: &[u8]) -> Option<Self> {
        if !filename.starts_with(PREFIX) {
            return None;
        }
        let text = std::str::from_utf8(text).ok()?;
        let path = text.split('"').nth(1)?;
        let app = Self::new(path).ok()?;
        (app.filename() == filename && app.profile() == text).then_some(app)
    }

    /// Also the name of the profile: an exact path wins over any other profile for the program.
    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn filename(&self) -> String {
        let name = self.path.rsplit('/').next().unwrap_or_default();
        let stem: String = name
            .chars()
            .take(STEM_LIMIT)
            .map(|letter| {
                if letter.is_ascii_alphanumeric() {
                    letter
                } else {
                    '-'
                }
            })
            .collect();
        let digest = Sha256::digest(self.path.as_bytes());
        let code = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
        format!("{PREFIX}{stem}.{code:08x}")
    }

    pub fn profile(&self) -> String {
        format!(
            "# Added by Palladium. Everything is allowed except what the local file blocks.\n\
             abi <abi/4.0>,\n\
             profile \"{}\" flags=(attach_disconnected,mediate_deleted) {{\n\
             {RULES}  include if exists <local/{}>\n}}\n",
            self.path,
            self.filename()
        )
    }
}
