use std::collections::HashMap;
use std::io::ErrorKind;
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
        self.remove_with(&account, || {
            if let Err(error) = Entry::store_status() {
                return if no_password_store(error) {
                    Ok(())
                } else {
                    Err(Error::ForgetKey)
                };
            }
            match Entry::new(SERVICE, &account).and_then(|entry| entry.delete_credential()) {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(_) => Err(Error::ForgetKey),
            }
        })
    }

    fn remove_with(
        &self,
        account: &str,
        remove_persistent: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut memory = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        remove_persistent()?;
        memory.remove(account);
        Ok(())
    }
}

fn no_password_store(error: &keyring::Error) -> bool {
    let keyring::Error::PlatformFailure(cause) = error else {
        return false;
    };
    match cause.downcast_ref::<secret_service::Error>() {
        Some(secret_service::Error::Unavailable) => true,
        Some(secret_service::Error::Zbus(zbus::Error::Connection(error, _))) => {
            error.kind() == ErrorKind::NotFound
        }
        Some(secret_service::Error::Zbus(zbus::Error::MethodError(name, ..))) => matches!(
            name.as_str(),
            "org.freedesktop.DBus.Error.ServiceUnknown"
                | "org.freedesktop.DBus.Error.NameHasNoOwner"
        ),
        Some(secret_service::Error::ZbusFdo(
            zbus::fdo::Error::ServiceUnknown(_) | zbus::fdo::Error::NameHasNoOwner(_),
        )) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use crate::Error;
    use crate::keys::{Keys, no_password_store};

    #[test]
    fn a_memory_key_still_checks_the_store_and_survives_a_failed_removal() {
        let keys = Keys::default();
        let account = "https://example.test/";
        keys.0
            .lock()
            .unwrap()
            .insert(account.into(), "example-key".into());
        assert!(keys.remove_with(account, || Err(Error::ForgetKey)).is_err());
        assert!(keys.0.lock().unwrap().contains_key(account));
        keys.remove_with(account, || Ok(())).unwrap();
        assert!(!keys.0.lock().unwrap().contains_key(account));
    }

    #[test]
    fn only_a_missing_service_counts_as_no_password_store() {
        let absent = keyring::Error::PlatformFailure(Box::new(secret_service::Error::Unavailable));
        assert!(no_password_store(&absent));
        let absent =
            secret_service::Error::ZbusFdo(zbus::fdo::Error::ServiceUnknown("unavailable".into()));
        assert!(no_password_store(&keyring::Error::PlatformFailure(
            Box::new(absent)
        )));
        for error in [
            secret_service::Error::Locked,
            secret_service::Error::Prompt,
            secret_service::Error::PromptDisconnected,
        ] {
            let failure = keyring::Error::PlatformFailure(Box::new(error));
            assert!(!no_password_store(&failure));
        }
    }
}
