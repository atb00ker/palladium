//! The desktop's file picker. The service asks for it from outside the sandbox, so the window gets
//! a path and no access to what is behind it.

use std::collections::HashMap;

use url::Url;
use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

use crate::{Failure, PathKind};

const PORTAL: &str = "org.freedesktop.portal.Desktop";
const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";
const TOKEN: &str = "palladium";
/// What the portal answers when a person chose something.
const CHOSEN: u32 = 0;

pub fn pick(kind: PathKind) -> Result<Option<String>, Failure> {
    let uri = choose(kind).map_err(|_| {
        Failure::new("Your desktop did not show a file picker. Type the path instead.")
    })?;
    // AppArmor sees the path behind any links.
    uri.map(|uri| {
        Url::parse(&uri)
            .ok()
            .and_then(|uri| uri.to_file_path().ok())
            .and_then(|path| path.canonicalize().ok())
            .and_then(|path| path.into_os_string().into_string().ok())
            .ok_or_else(|| {
                Failure::new(
                    "This path could not be resolved. Choose an accessible file or folder.",
                )
            })
    })
    .transpose()
}

fn choose(kind: PathKind) -> zbus::Result<Option<String>> {
    // A connection of its own, so two pickers cannot share a token.
    let connection = Connection::session()?;
    let sender = connection
        .unique_name()
        .map(|name| name.trim_start_matches(':').replace('.', "_"))
        .unwrap_or_default();
    let request = Proxy::new(
        &connection,
        PORTAL,
        format!("{PORTAL_PATH}/request/{sender}/{TOKEN}"),
        "org.freedesktop.portal.Request",
    )?;
    // Listens before it asks, because the answer may come at once.
    let mut responses = request.receive_signal("Response")?;
    let (title, is_folder) = match kind {
        PathKind::File => ("Choose a File", false),
        PathKind::Folder => ("Choose a Folder", true),
    };
    let options = HashMap::from([
        ("handle_token", Value::from(TOKEN)),
        ("directory", Value::from(is_folder)),
    ]);
    let chooser = Proxy::new(
        &connection,
        PORTAL,
        PORTAL_PATH,
        "org.freedesktop.portal.FileChooser",
    )?;
    let _: OwnedObjectPath = chooser.call("OpenFile", &("", title, options))?;
    let Some(response) = responses.next() else {
        return Ok(None);
    };
    let (code, mut results): (u32, HashMap<String, OwnedValue>) = response.body().deserialize()?;
    if code != CHOSEN {
        return Ok(None);
    }
    let uris: Vec<String> = results
        .remove("uris")
        .map(TryInto::try_into)
        .transpose()?
        .unwrap_or_default();
    Ok(uris.into_iter().next())
}
