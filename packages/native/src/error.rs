use std::io;

use palladium_domain::Refusal;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Refused(#[from] Refusal),
    #[error("Authorization cancelled. No changes were made.")]
    Cancelled,
    #[error("Another change is in progress. Refresh and try again.")]
    Busy,
    #[error(
        "Cannot access AppArmor or its policy files. Ask an administrator to check the installation."
    )]
    Access(#[from] io::Error),
}

impl Error {
    pub(crate) fn refused(message: &'static str) -> Self {
        Self::Refused(Refusal::new(message))
    }
}

impl From<rustix::io::Errno> for Error {
    fn from(error: rustix::io::Errno) -> Self {
        Self::Access(error.into())
    }
}
