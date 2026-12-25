use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use palladium_native::FORMAT_VERSION;
use palladium_native::change::REQUEST_LIMIT;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zbus::blocking::connection::Builder;

use crate::{Call, Failure, NAME, PATH};

const IDLE: Duration = Duration::from_secs(60);
const INTERVAL: Duration = Duration::from_secs(5);

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Reply {
    Answer(Value),
    Failure(Failure),
    /// The window and service use different protocol formats.
    OtherVersion(String),
}

/// The questions being answered now, and when the last one ended.
struct Work {
    running: usize,
    last: Instant,
}

#[derive(Clone)]
struct Service(Arc<Mutex<Work>>);

#[zbus::interface(name = "io.github.atb00ker.PalladiumHost")]
impl Service {
    async fn ask(&self, version: String, call: String) -> String {
        self.work().running += 1;
        // The parser takes a moment and an authorization prompt waits for a person.
        let reply = blocking::unblock(move || reply(&version, &call)).await;
        let mut work = self.work();
        work.running -= 1;
        work.last = Instant::now();
        reply
    }
}

impl Service {
    fn work(&self) -> MutexGuard<'_, Work> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_idle(&self) -> bool {
        let work = self.work();
        work.running == 0 && work.last.elapsed() >= IDLE
    }
}

/// Serves the window in the Flatpak until it has asked nothing for a while.
pub fn serve() -> Result<(), zbus::Error> {
    let service = Service(Arc::new(Mutex::new(Work {
        running: 0,
        last: Instant::now(),
    })));
    let connection = Builder::session()?
        .serve_at(PATH, service.clone())?
        .name(NAME)?
        .build()?;
    while !service.is_idle() {
        thread::sleep(INTERVAL);
    }
    // From here the bus starts a new service for the next question. One may still be on its way.
    connection.release_name(NAME)?;
    thread::sleep(INTERVAL);
    while !service.is_idle() {
        thread::sleep(INTERVAL);
    }
    Ok(())
}

pub(crate) fn reply(version: &str, call: &str) -> String {
    let reply = if version == FORMAT_VERSION {
        answer(call).map_or_else(Reply::Failure, Reply::Answer)
    } else {
        Reply::OtherVersion(FORMAT_VERSION.to_owned())
    };
    serde_json::to_string(&reply).unwrap_or_default()
}

fn answer(call: &str) -> Result<Value, Failure> {
    if call.len() > REQUEST_LIMIT {
        return Err(Failure::new("Request too large."));
    }
    let call: Call = serde_json::from_str(call).map_err(|_| Failure::new("Invalid request."))?;
    catch_unwind(AssertUnwindSafe(|| call.answer())).unwrap_or_else(|_| Err(Failure::stopped()))
}
