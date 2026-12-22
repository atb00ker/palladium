use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use keyring::Entry;

use crate::{Error, Settings};

const SERVICE: &str = "io.github.atb00ker.palladium";

pub struct Key {
    pub text: String,
    pub is_saved: bool,
}

/// Provider keys, in the password store of the desktop. Without one they last until the window
/// closes. Each belongs to one address, so a new address never receives an old key.
#[derive(Default)]
pub struct Keys(Mutex<HashMap<String, String>>);

impl Keys {
    pub fn get(&self, settings: &Settings) -> Option<Key> {
        let account = settings.base().ok()?;
        let memory = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(text) = memory.get(&account) {
            return Some(Key {
                text: text.clone(),
                is_saved: false,
            });
        }
        let text = Entry::new(SERVICE, &account).ok()?.get_password().ok()?;
        Some(Key {
            text,
            is_saved: true,
        })
    }

    pub fn set(&self, settings: &Settings, key: &str) {
        let Ok(account) = settings.base() else {
            return;
        };
        let mut memory = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match Entry::new(SERVICE, &account).and_then(|entry| entry.set_password(key)) {
            Ok(()) => {
                memory.remove(&account);
            }
            Err(error) => {
                tracing::warn!(error = %error, "assistant.key.not-saved");
                memory.insert(account, key.to_owned());
            }
        }
    }

    pub fn remove(&self, settings: &Settings) -> Result<(), Error> {
        let account = settings.base()?;
        let mut memory = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if memory.remove(&account).is_some() {
            return Ok(());
        }
        // Without a password store there is nothing to forget.
        let Ok(entry) = Entry::new(SERVICE, &account) else {
            return Ok(());
        };
        if entry.get_password().is_err() {
            return Ok(());
        }
        entry.delete_credential().map_err(|_| Error::Storage)
    }
}
