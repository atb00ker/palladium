#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Choose a provider first.")]
    NotConfigured,
    #[error("{0}")]
    Invalid(&'static str),
    #[error("The provider rejected the key. Check it in the settings.")]
    Key,
    #[error("The provider gets too many requests or your credit is used up. Try again later.")]
    Limited,
    #[error("The provider answered with an error (HTTP {status}). {detail}")]
    Refused { status: u16, detail: String },
    #[error("The provider cannot be reached. Check the address and your connection.")]
    Unreachable,
    #[error("The provider sent an answer that Palladium cannot read.")]
    Unreadable,
    #[error("The model declined to answer this. Ask in another way or choose another model.")]
    Declined,
    #[error("The answer was too long and got cut off. Ask for something smaller.")]
    CutOff,
    #[error("The assistant needed too many steps. Ask for something smaller.")]
    TooManySteps,
    #[error("Stopped.")]
    Stopped,
    #[error("The settings cannot be saved or removed. Check your home folder and password store.")]
    Storage,
    #[error(
        "The saved provider key could not be removed. Check password store access and try again."
    )]
    ForgetKey,
}
