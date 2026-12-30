//! Private, bounded Activity storage. Packet handling offers events without waiting for the
//! database. A single worker owns SQLite and reserves space for blocks separately.

#[cfg(target_os = "linux")]
mod journal;

use std::borrow::Cow;
use std::fs;
use std::io::Write;
use std::net::IpAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
#[cfg(target_os = "linux")]
use std::time::Instant;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use palladium_firewall::contract::{
    Activity as View, ActivityChange, ActivityEntry, ActivityFilter, ActivityKind,
    ActivitySettings, ConnectionEntry,
};
use palladium_firewall::rules::Reason;
use rusqlite::{Connection, Error, ErrorCode, params};

#[cfg(target_os = "linux")]
pub use crate::activity::journal::{JournalChange, JournalCursor, JournalRead};

const DATABASE: &str = "activity.sqlite";
const DAMAGED_DATABASE: &str = "activity.sqlite.damaged";
const ROLLBACK_JOURNAL: &str = "activity.sqlite-journal";
const LEGACY_DATABASE: &str = "activity.json";
const SETTINGS: &str = "activity-settings.json";
const MAX_BLOCKED: i64 = 1000;
const MAX_ALLOWED: i64 = 2000;
const MAX_CHANGES: i64 = 256;
// SQLite keeps a searchable stable-ID index and a separate bounded journal on Linux.
#[cfg(target_os = "linux")]
const MAX_PAGE: u32 = 4096;
#[cfg(not(target_os = "linux"))]
const MAX_PAGE: u32 = 2048;
const MAX_APP_BYTES: usize = 256;
const MAX_DOMAIN_BYTES: usize = 253;
const POLL: Duration = Duration::from_millis(100);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const UNAVAILABLE: &str = "Firewall activity storage is unavailable.";

const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS events (
        kind INTEGER NOT NULL,
        app TEXT NOT NULL,
        destination TEXT NOT NULL,
        detail TEXT NOT NULL,
        domain TEXT,
        count INTEGER NOT NULL,
        first INTEGER NOT NULL,
        last INTEGER NOT NULL,
        PRIMARY KEY (kind, app, destination, detail)
    ) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS events_recent ON events(kind, last DESC);
";

#[cfg(target_os = "linux")]
const EVENT_IDENTITIES: &str = "
    CREATE TABLE IF NOT EXISTS event_id_sequence (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        last_id INTEGER NOT NULL,
        deletions INTEGER NOT NULL
    );
    INSERT OR IGNORE INTO event_id_sequence VALUES (1, 0, 0);
    CREATE TABLE IF NOT EXISTS event_ids (
        kind INTEGER NOT NULL,
        app TEXT NOT NULL,
        destination TEXT NOT NULL,
        detail TEXT NOT NULL,
        id INTEGER NOT NULL,
        PRIMARY KEY (kind, app, destination, detail)
    ) WITHOUT ROWID;
    INSERT INTO event_ids
        SELECT e.kind, e.app, e.destination, e.detail,
               (SELECT last_id FROM event_id_sequence) +
                   row_number() OVER (ORDER BY e.kind, e.app, e.destination, e.detail)
        FROM events AS e
        WHERE NOT EXISTS (
            SELECT 1 FROM event_ids AS ids WHERE
                (ids.kind, ids.app, ids.destination, ids.detail) =
                (e.kind, e.app, e.destination, e.detail)
        );
    UPDATE event_id_sequence
        SET last_id = max(last_id, coalesce((SELECT max(id) FROM event_ids), 0));
    CREATE TRIGGER IF NOT EXISTS assign_event_id AFTER INSERT ON events BEGIN
        UPDATE event_id_sequence SET last_id = last_id + 1;
        INSERT INTO event_ids VALUES (
            new.kind, new.app, new.destination, new.detail,
            (SELECT last_id FROM event_id_sequence)
        );
    END;
    CREATE TRIGGER IF NOT EXISTS remove_event_id AFTER DELETE ON events BEGIN
        UPDATE event_id_sequence SET deletions = deletions + 1;
        DELETE FROM event_ids WHERE (kind, app, destination, detail) =
            (old.kind, old.app, old.destination, old.detail);
    END;
";

#[derive(Clone, Debug)]
pub struct Activity {
    important: SyncSender<Stamped>,
    allowed: SyncSender<Stamped>,
    commands: SyncSender<Command>,
    generation: Arc<AtomicU64>,
    #[cfg(target_os = "linux")]
    journal_revision: Arc<AtomicU64>,
    settings: Arc<Mutex<ActivitySettings>>,
    directory: PathBuf,
}

#[derive(Debug)]
struct Stamped {
    generation: u64,
    event: Event,
}

#[derive(serde::Deserialize)]
struct LegacyEntry {
    #[serde(flatten)]
    connection: ConnectionEntry,
    reason: Reason,
}

#[derive(Debug)]
enum Event {
    Allowed(ConnectionEntry),
    Blocked(ConnectionEntry, Reason),
    Change(ActivityChange, u64),
}

type Reply<T> = SyncSender<Result<T, String>>;

enum Command {
    List(ActivityFilter, Reply<View>),
    Clear(Reply<View>),
    #[cfg(target_os = "linux")]
    ClearChecked {
        expected: u64,
        deadline: Instant,
        permitted: Box<dyn FnOnce() -> bool + Send>,
        reply: Reply<ClearResult>,
    },
    #[cfg(target_os = "linux")]
    History(ActivityFilter, bool, Reply<JournalSnapshot>),
    #[cfg(target_os = "linux")]
    Journal(JournalCursor, u16, Reply<JournalRead>),
    #[cfg(target_os = "linux")]
    HistoryMark(Reply<HistoryMark>),
    #[cfg(target_os = "linux")]
    HistoryCheck {
        mark: HistoryMark,
        permitted: Box<dyn FnOnce() -> bool + Send>,
        reply: Reply<HistoryAccess>,
    },
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryMark {
    pub generation: u64,
    pub deletions: u64,
}

#[cfg(target_os = "linux")]
pub enum ClearResult {
    Cleared(u64),
    Stale,
    Denied,
    Expired,
}

#[cfg(target_os = "linux")]
pub enum HistoryAccess {
    Allowed,
    Stale,
    Denied,
}

#[cfg(target_os = "linux")]
pub struct HistoricalEntry {
    pub id: u64,
    pub entry: ActivityEntry,
}

#[cfg(target_os = "linux")]
pub struct HistorySnapshot {
    pub mark: HistoryMark,
    pub rows: Vec<HistoricalEntry>,
    pub recovered: bool,
}

#[cfg(target_os = "linux")]
pub struct JournalSnapshot {
    pub history: HistorySnapshot,
    pub cursor: JournalCursor,
}

impl Activity {
    pub fn open(directory: &Path) -> Self {
        let (important, important_rx) = mpsc::sync_channel(1024);
        let (allowed, allowed_rx) = mpsc::sync_channel(512);
        let (commands, commands_rx) = mpsc::sync_channel(16);
        let generation = Arc::new(AtomicU64::new(0));
        let current = Arc::clone(&generation);
        #[cfg(target_os = "linux")]
        let journal_revision = Arc::new(AtomicU64::new(0));
        #[cfg(target_os = "linux")]
        let revision = Arc::clone(&journal_revision);
        let settings = Arc::new(Mutex::new(settings_from(directory)));
        let current_settings = Arc::clone(&settings);
        let directory = directory.to_owned();
        let db_path = directory.clone();
        let _ = std::thread::Builder::new()
            .name("activity-db".into())
            .spawn(move || {
                Worker::new(
                    db_path,
                    current,
                    current_settings,
                    #[cfg(target_os = "linux")]
                    revision,
                )
                .run(&important_rx, &allowed_rx, &commands_rx);
            });

        Self {
            important,
            allowed,
            commands,
            generation,
            #[cfg(target_os = "linux")]
            journal_revision,
            settings,
            directory,
        }
    }

    fn send(&self, sender: &SyncSender<Stamped>, event: Event) {
        let _ = sender.try_send(Stamped {
            generation: self.generation.load(Ordering::Acquire),
            event,
        });
    }

    pub fn connection(
        &self,
        app: &str,
        destination: IpAddr,
        domain: Option<String>,
        reason: Option<Reason>,
    ) {
        let now = unix_now();
        let connection = ConnectionEntry {
            app: limited(app, MAX_APP_BYTES).to_owned(),
            destination,
            domain: domain.map(|mut name| {
                name.truncate(name.floor_char_boundary(MAX_DOMAIN_BYTES));
                name
            }),
            count: 1,
            first: now,
            last: now,
        };
        match reason {
            Some(reason) => self.send(&self.important, Event::Blocked(connection, reason)),
            None => self.send(&self.allowed, Event::Allowed(connection)),
        }
    }

    pub fn change(&self, change: ActivityChange) {
        self.send(&self.important, Event::Change(change, unix_now()));
    }

    pub fn list(&self, filter: ActivityFilter) -> Result<View, String> {
        validate_filter(&filter)?;
        self.request(|reply| Command::List(filter, reply))
    }

    #[cfg(target_os = "linux")]
    pub fn journal_snapshot(
        &self,
        filter: ActivityFilter,
        destinations: bool,
    ) -> Result<JournalSnapshot, String> {
        validate_filter(&filter)?;
        self.request(|reply| Command::History(filter, destinations, reply))
    }

    #[cfg(target_os = "linux")]
    pub fn journal_page(&self, after: JournalCursor, limit: u16) -> Result<JournalRead, String> {
        if !(1..=journal::MAX_PAGE).contains(&limit) {
            return Err(format!(
                "Choose an Activity page size from 1 to {}.",
                journal::MAX_PAGE
            ));
        }
        self.request(|reply| Command::Journal(after, limit, reply))
    }

    #[cfg(target_os = "linux")]
    pub fn journal_revision(&self) -> u64 {
        self.journal_revision.load(Ordering::Acquire)
    }

    #[cfg(target_os = "linux")]
    pub fn history_mark(&self) -> Result<HistoryMark, String> {
        self.request(Command::HistoryMark)
    }

    #[cfg(target_os = "linux")]
    pub fn check_history(
        &self,
        mark: HistoryMark,
        permitted: impl FnOnce() -> bool + Send + 'static,
    ) -> Result<HistoryAccess, String> {
        self.request(|reply| Command::HistoryCheck {
            mark,
            permitted: Box::new(permitted),
            reply,
        })
    }

    #[cfg(target_os = "linux")]
    pub fn settings(&self) -> ActivitySettings {
        *self
            .settings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn set_settings(&self, settings: ActivitySettings) -> Result<(), String> {
        save_settings(&self.directory, settings).map_err(|_| UNAVAILABLE.to_owned())?;
        let mut current = self
            .settings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *current != settings {
            *current = settings;
            #[cfg(target_os = "linux")]
            self.journal_revision.fetch_add(1, Ordering::AcqRel);
        }
        Ok(())
    }

    pub fn clear(&self) -> Result<View, String> {
        self.request(Command::Clear)
    }

    #[cfg(target_os = "linux")]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    #[cfg(target_os = "linux")]
    pub fn clear_checked(
        &self,
        expected: u64,
        permitted: impl FnOnce() -> bool + Send + 'static,
    ) -> Result<ClearResult, String> {
        self.request(|reply| Command::ClearChecked {
            expected,
            deadline: Instant::now() + REQUEST_TIMEOUT,
            permitted: Box::new(permitted),
            reply,
        })
    }

    fn request<T>(&self, command: impl FnOnce(Reply<T>) -> Command) -> Result<T, String> {
        let (reply, result) = mpsc::sync_channel(1);
        self.commands
            .try_send(command(reply))
            .map_err(|_| UNAVAILABLE.to_owned())?;
        result
            .recv_timeout(REQUEST_TIMEOUT)
            .map_err(|_| UNAVAILABLE.to_owned())?
    }
}

fn validate_filter(filter: &ActivityFilter) -> Result<(), String> {
    if filter
        .search
        .as_ref()
        .is_some_and(|search| search.len() > 256)
    {
        return Err("Use fewer than 257 bytes to filter firewall activity.".into());
    }
    Ok(())
}

pub fn settings_from(directory: &Path) -> ActivitySettings {
    match fs::read(directory.join(SETTINGS)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => ActivitySettings::default(),
        result => result
            .ok()
            .and_then(|bytes| serde_json::from_slice::<ActivitySettings>(&bytes).ok())
            .and_then(|settings| settings.validate().ok())
            .unwrap_or(ActivitySettings {
                allowed: false,
                ..ActivitySettings::default()
            }),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn save_settings(directory: &Path, settings: ActivitySettings) -> std::io::Result<()> {
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    temporary.write_all(&serde_json::to_vec(&settings)?)?;
    temporary.as_file().sync_all()?;
    temporary.persist(directory.join(SETTINGS))?;
    Ok(())
}

struct Worker {
    directory: PathBuf,
    database: Option<Connection>,
    generation: Arc<AtomicU64>,
    settings: Arc<Mutex<ActivitySettings>>,
    recovered: bool,
    #[cfg(target_os = "linux")]
    journal_revision: Arc<AtomicU64>,
    #[cfg(target_os = "linux")]
    journal_cursor: Option<JournalCursor>,
}

impl Worker {
    fn new(
        directory: PathBuf,
        generation: Arc<AtomicU64>,
        settings: Arc<Mutex<ActivitySettings>>,
        #[cfg(target_os = "linux")] journal_revision: Arc<AtomicU64>,
    ) -> Self {
        Self {
            settings,
            directory,
            database: None,
            generation,
            recovered: false,
            #[cfg(target_os = "linux")]
            journal_revision,
            #[cfg(target_os = "linux")]
            journal_cursor: None,
        }
    }

    fn settings(&self) -> ActivitySettings {
        *self
            .settings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn run(
        mut self,
        important: &Receiver<Stamped>,
        allowed: &Receiver<Stamped>,
        commands: &Receiver<Command>,
    ) {
        let mut last_trim = std::time::Instant::now();
        loop {
            let generation = self.generation.load(Ordering::Acquire);
            let events = important
                .try_iter()
                .take(128)
                .chain(allowed.try_iter().take(128))
                .filter(|item| item.generation == generation)
                .map(|item| item.event)
                .collect::<Vec<_>>();
            if !events.is_empty() || last_trim.elapsed() >= Duration::from_secs(60) {
                let settings = self.settings();
                let _ = self.use_db(|db| store(db, events, settings, unix_now(), false));
                last_trim = std::time::Instant::now();
            }
            match commands.recv_timeout(POLL) {
                Ok(command) => self.command(command),
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
                Err(mpsc::RecvTimeoutError::Timeout) => (),
            }
        }
    }

    fn command(&mut self, command: Command) {
        match command {
            Command::List(filter, reply) => {
                let _ = reply.send(self.recent(&filter));
            }
            Command::Clear(reply) => {
                let result = self
                    .clear_records()
                    .and_then(|_| self.recent(&ActivityFilter::default()));
                let _ = reply.send(result);
            }
            #[cfg(target_os = "linux")]
            Command::ClearChecked {
                expected,
                deadline,
                permitted,
                reply,
            } => {
                let result = self.use_db(|_| Ok(())).and_then(|()| {
                    if self.generation.load(Ordering::Acquire) != expected {
                        return Ok(ClearResult::Stale);
                    }
                    if !permitted() {
                        return Ok(ClearResult::Denied);
                    }
                    if Instant::now() >= deadline {
                        return Ok(ClearResult::Expired);
                    }
                    self.clear_records().map(ClearResult::Cleared)
                });
                let _ = reply.send(result);
            }
            #[cfg(target_os = "linux")]
            Command::History(filter, destinations, reply) => {
                let _ = reply.send(self.history(&filter, destinations));
            }
            #[cfg(target_os = "linux")]
            Command::Journal(after, limit, reply) => {
                let _ = reply.send(self.journal(after, limit));
            }
            #[cfg(target_os = "linux")]
            Command::HistoryMark(reply) => {
                let _ = reply.send(self.history_mark());
            }
            #[cfg(target_os = "linux")]
            Command::HistoryCheck {
                mark,
                permitted,
                reply,
            } => {
                let result = self.history_mark().map(|current| {
                    if current != mark {
                        HistoryAccess::Stale
                    } else if permitted() {
                        HistoryAccess::Allowed
                    } else {
                        HistoryAccess::Denied
                    }
                });
                let _ = reply.send(result);
            }
        }
    }

    fn clear_records(&mut self) -> Result<u64, String> {
        self.use_db(|db| {
            let transaction = db.transaction()?;
            transaction.execute_batch("DELETE FROM events;")?;
            #[cfg(target_os = "linux")]
            journal::reset(&transaction)?;
            transaction.commit()
        })?;
        Ok(self.generation.fetch_add(1, Ordering::AcqRel) + 1)
    }

    fn recent(&mut self, filter: &ActivityFilter) -> Result<View, String> {
        let settings = self.settings();
        let entries = self.use_db(|db| {
            let transaction = db.transaction()?;
            trim(&transaction, settings, unix_now())?;
            let entries = list(&transaction, filter)?;
            transaction.commit()?;
            Ok(entries)
        })?;
        Ok(View {
            entries,
            settings,
            recovered: self.recovered,
        })
    }

    #[cfg(target_os = "linux")]
    fn history(
        &mut self,
        filter: &ActivityFilter,
        destinations: bool,
    ) -> Result<JournalSnapshot, String> {
        let settings = self.settings();
        let (rows, deletions, cursor) = self.use_db(|db| {
            let transaction = db.transaction()?;
            trim(&transaction, settings, unix_now())?;
            let rows = history_rows(&transaction, filter, destinations)?;
            let deletions = history_deletions(&transaction)?;
            let cursor = journal::cursor(&transaction)?;
            transaction.commit()?;
            Ok((rows, deletions, cursor))
        })?;
        Ok(JournalSnapshot {
            history: HistorySnapshot {
                mark: HistoryMark {
                    generation: self.generation.load(Ordering::Acquire),
                    deletions,
                },
                rows,
                recovered: self.recovered,
            },
            cursor,
        })
    }

    #[cfg(target_os = "linux")]
    fn journal(&mut self, after: JournalCursor, limit: u16) -> Result<JournalRead, String> {
        let settings = self.settings();
        let generation = Arc::clone(&self.generation);
        self.use_db(|db| {
            let transaction = db.transaction()?;
            trim_expired(&transaction, settings, unix_now())?;
            let mark = HistoryMark {
                generation: generation.load(Ordering::Acquire),
                deletions: history_deletions(&transaction)?,
            };
            let result = journal::read(&transaction, after, limit, mark)?;
            transaction.commit()?;
            Ok(result)
        })
    }

    #[cfg(target_os = "linux")]
    fn history_mark(&mut self) -> Result<HistoryMark, String> {
        let settings = self.settings();
        let deletions = self.use_db(|db| {
            let transaction = db.transaction()?;
            trim_expired(&transaction, settings, unix_now())?;
            let deletions = history_deletions(&transaction)?;
            transaction.commit()?;
            Ok(deletions)
        })?;
        Ok(HistoryMark {
            generation: self.generation.load(Ordering::Acquire),
            deletions,
        })
    }

    fn use_db<T>(
        &mut self,
        operation: impl FnOnce(&mut Connection) -> rusqlite::Result<T>,
    ) -> Result<T, String> {
        if self.database.is_none() {
            let damaged = self.directory.join(DAMAGED_DATABASE);
            let preserved = damaged.try_exists();
            self.recovered |= matches!(preserved, Ok(true));
            let path = self.directory.join(DATABASE);
            // An interrupted recovery can leave an orphan journal beside the damaged copy.
            if (self.recovered || preserved.is_err())
                && !path.try_exists().map_err(|_| UNAVAILABLE.to_owned())?
            {
                preserved.map_err(|_| UNAVAILABLE.to_owned())?;
                self.discard_rollback_journal()?;
            }
            match self.open_database(&path) {
                Ok(database) => self.database = Some(database),
                Err(error) if corrupt(&error) => {
                    self.preserve_damaged(&path, &damaged)?;
                    self.database = self.open_database(&path).ok();
                }
                Err(_) => return Err(UNAVAILABLE.into()),
            }
        }
        let Some(database) = &mut self.database else {
            return Err(UNAVAILABLE.into());
        };
        let result = (|| {
            #[cfg(target_os = "linux")]
            if self.journal_cursor.is_none() {
                self.journal_cursor = Some(journal::cursor(database)?);
            }
            let value = operation(database)?;
            #[cfg(target_os = "linux")]
            {
                let cursor = journal::cursor(database)?;
                if self.journal_cursor.replace(cursor) != Some(cursor) {
                    self.journal_revision.fetch_add(1, Ordering::AcqRel);
                }
            }
            Ok(value)
        })();
        match result {
            Ok(value) => Ok(value),
            Err(error) => {
                if corrupt(&error) {
                    self.database = None;
                }
                Err(UNAVAILABLE.into())
            }
        }
    }

    fn preserve_damaged(&mut self, path: &Path, damaged: &Path) -> Result<(), String> {
        fs::rename(path, damaged).map_err(|_| UNAVAILABLE.to_owned())?;
        self.recovered = true;
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.discard_rollback_journal()
    }

    fn discard_rollback_journal(&self) -> Result<(), String> {
        match fs::remove_file(self.directory.join(ROLLBACK_JOURNAL)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(UNAVAILABLE.into()),
        }
    }

    fn open_database(&self, path: &Path) -> rusqlite::Result<Connection> {
        let mut database = open(path)?;
        let legacy = self.directory.join(LEGACY_DATABASE);
        let version: u32 = database.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if version == 0 {
            let entries = fs::File::open(&legacy)
                .ok()
                .filter(|file| {
                    file.metadata()
                        .is_ok_and(|metadata| metadata.len() <= 8 * 1024 * 1024)
                })
                .and_then(|file| serde_json::from_reader::<_, Vec<LegacyEntry>>(file).ok())
                .unwrap_or_default()
                .into_iter()
                .take(MAX_BLOCKED as usize)
                .map(|entry| Event::Blocked(entry.connection, entry.reason))
                .collect();
            store(&mut database, entries, self.settings(), unix_now(), true)?;
        }
        let _ = fs::remove_file(legacy);
        Ok(database)
    }
}

fn corrupt(error: &Error) -> bool {
    matches!(
        error.sqlite_error_code(),
        Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase)
    )
}

fn open(path: &Path) -> rusqlite::Result<Connection> {
    let db = Connection::open(path)?;
    // On Windows the service opens the database under its ACL-protected data directory.
    #[cfg(unix)]
    if fs::set_permissions(path, fs::Permissions::from_mode(0o600)).is_err() {
        return Err(Error::InvalidPath(path.to_owned()));
    }
    db.execute_batch(
        "PRAGMA page_size = 4096; PRAGMA journal_mode = DELETE; PRAGMA synchronous = FULL; PRAGMA secure_delete = ON;",
    )?;
    db.pragma_update(None, "max_page_count", MAX_PAGE)?;
    let check: String = db.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
    if check != "ok" {
        return Err(Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
            None,
        ));
    }
    db.execute_batch(SCHEMA)?;
    #[cfg(target_os = "linux")]
    {
        let migration = db.unchecked_transaction()?;
        migration.execute_batch(EVENT_IDENTITIES)?;
        journal::install(&migration)?;
        migration.commit()?;
    }
    Ok(db)
}

fn kind_id(kind: ActivityKind) -> i64 {
    match kind {
        ActivityKind::Allowed => 0,
        ActivityKind::Blocked => 1,
        ActivityKind::Change => 2,
    }
}

fn json_name(value: impl serde::Serialize) -> rusqlite::Result<String> {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .ok_or(Error::InvalidQuery)
}

fn store(
    db: &mut Connection,
    events: Vec<Event>,
    settings: ActivitySettings,
    now: u64,
    migrate: bool,
) -> rusqlite::Result<()> {
    let transaction = db.transaction()?;
    {
        let mut insert = transaction.prepare_cached(
            "INSERT INTO events VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(kind, app, destination, detail) DO UPDATE SET
                 count = min(count + excluded.count, 2147483647),
                 first = min(first, excluded.first),
                 last = max(last, excluded.last),
                 domain = excluded.domain",
        )?;
        for event in events {
            let (kind, connection, mut detail) = match event {
                Event::Allowed(connection) if settings.allowed => {
                    (ActivityKind::Allowed, connection, String::new())
                }
                Event::Allowed(_) => continue,
                Event::Blocked(connection, reason) => {
                    (ActivityKind::Blocked, connection, json_name(reason)?)
                }
                Event::Change(change, at) => {
                    insert.execute(params![
                        kind_id(ActivityKind::Change),
                        "",
                        "",
                        json_name(change)?,
                        None::<String>,
                        1,
                        db_time(at),
                        db_time(at)
                    ])?;
                    continue;
                }
            };
            let app = display_text(&connection.app, MAX_APP_BYTES);
            let domain = connection
                .domain
                .as_deref()
                .map(|domain| display_text(domain, MAX_DOMAIN_BYTES));
            // Different names on the same address are different site decisions. A
            // missing name still folds with other attempts whose name was unavailable.
            if let Some(domain) = &domain {
                detail.push(':');
                detail.push_str(domain);
            }
            insert.execute(params![
                kind_id(kind),
                app.as_ref(),
                connection.destination.to_string(),
                detail,
                domain.as_deref(),
                db_time(connection.count.min(2147483647)),
                db_time(connection.first),
                db_time(connection.last)
            ])?;
        }
    }
    trim(&transaction, settings, now)?;
    if migrate {
        transaction.pragma_update(None, "user_version", 1)?;
    }
    transaction.commit()
}

fn limited(value: &str, max: usize) -> &str {
    &value[..value.floor_char_boundary(max)]
}

fn display_text(value: &str, max: usize) -> Cow<'_, str> {
    let value = limited(value, max);
    if value.chars().any(char::is_control) {
        // Process names and imported records reach terminals as well as the desktop.
        let mut escaped = value.replace(char::is_control, "�");
        escaped.truncate(escaped.floor_char_boundary(max));
        Cow::Owned(escaped)
    } else {
        Cow::Borrowed(value)
    }
}

fn trim_expired(db: &Connection, settings: ActivitySettings, now: u64) -> rusqlite::Result<()> {
    let earliest = now.saturating_sub(u64::from(settings.retention_days) * 86_400);
    db.execute(
        "DELETE FROM events WHERE kind IN (0, 1, 2) AND last < ?1",
        [db_time(earliest)],
    )?;
    Ok(())
}

fn trim(db: &Connection, settings: ActivitySettings, now: u64) -> rusqlite::Result<()> {
    trim_expired(db, settings, now)?;
    for (kind, max) in [
        (ActivityKind::Blocked, MAX_BLOCKED),
        (ActivityKind::Allowed, MAX_ALLOWED),
        (ActivityKind::Change, MAX_CHANGES),
    ] {
        db.execute(
            "DELETE FROM events WHERE (kind, app, destination, detail) IN (
                SELECT kind, app, destination, detail FROM events
                    WHERE kind = ?1 ORDER BY last DESC, app, destination, detail
                    LIMIT -1 OFFSET ?2
            )",
            params![kind_id(kind), max],
        )?;
    }
    Ok(())
}

fn list(db: &Connection, filter: &ActivityFilter) -> rusqlite::Result<Vec<ActivityEntry>> {
    let mut query = db.prepare_cached(
        "SELECT kind, app, destination, detail, domain, count, first, last FROM events
         WHERE (?1 IS NULL OR kind = ?1) AND (?2 IS NULL OR
            instr(lower(app), lower(?2)) OR instr(destination, ?2) OR
            instr(lower(coalesce(domain, '')), lower(?2)) OR instr(detail, lower(?2)))
         ORDER BY last DESC, kind DESC, app, destination, detail LIMIT 512",
    )?;
    let records = query.query_map(params![filter.kind.map(kind_id), filter.search], read_entry)?;
    records.collect()
}

#[cfg(target_os = "linux")]
fn history_deletions(db: &Connection) -> rusqlite::Result<u64> {
    db.query_row("SELECT deletions FROM event_id_sequence", [], |row| {
        number(row, 0)
    })
}

#[cfg(target_os = "linux")]
fn history_rows(
    db: &Connection,
    filter: &ActivityFilter,
    destinations: bool,
) -> rusqlite::Result<Vec<HistoricalEntry>> {
    let mut query = db.prepare_cached(
        "SELECT e.kind, e.app, e.destination, e.detail, e.domain, e.count, e.first, e.last, ids.id
         FROM events AS e INNER JOIN event_ids AS ids ON
            (ids.kind, ids.app, ids.destination, ids.detail) =
            (e.kind, e.app, e.destination, e.detail)
         WHERE (?1 IS NULL OR e.kind = ?1) AND (?2 IS NULL OR
            instr(lower(e.app), lower(?2)) OR
            (e.kind = 2 AND instr(e.detail, lower(?2))) OR
            (?3 AND (instr(e.destination, ?2) OR
                instr(lower(coalesce(e.domain, '')), lower(?2)) OR instr(e.detail, lower(?2)))))
         ORDER BY e.last DESC, e.kind DESC, e.app, e.destination, e.detail",
    )?;
    let records = query.query_map(
        params![filter.kind.map(kind_id), filter.search, destinations],
        |row| {
            Ok(HistoricalEntry {
                id: number(row, 8)?,
                entry: read_entry(row)?,
            })
        },
    )?;
    records.collect()
}

fn read_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<ActivityEntry> {
    let kind: i64 = row.get(0)?;
    let detail: String = row.get(3)?;
    let count = number(row, 5)?;
    let first = number(row, 6)?;
    let last = number(row, 7)?;
    if kind == kind_id(ActivityKind::Change) {
        return Ok(ActivityEntry::Change {
            change: from_name(detail)?,
            count,
            first,
            last,
        });
    }
    let connection = ConnectionEntry {
        app: row.get(1)?,
        destination: row
            .get::<_, String>(2)?
            .parse()
            .map_err(|_| Error::InvalidQuery)?,
        domain: row.get(4)?,
        count,
        first,
        last,
    };
    if kind == kind_id(ActivityKind::Allowed) {
        Ok(ActivityEntry::Allowed { connection })
    } else {
        Ok(ActivityEntry::Blocked {
            connection,
            reason: from_name(
                detail
                    .split_once(':')
                    .map_or(detail.as_str(), |(reason, _)| reason)
                    .to_owned(),
            )?,
        })
    }
}

fn from_name<T: serde::de::DeserializeOwned>(name: String) -> rusqlite::Result<T> {
    serde_json::from_value(serde_json::Value::String(name)).map_err(|_| Error::InvalidQuery)
}

fn db_time(seconds: u64) -> i64 {
    i64::try_from(seconds).unwrap_or(i64::MAX)
}

fn number(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<u64> {
    u64::try_from(row.get::<_, i64>(column)?).map_err(|_| Error::InvalidQuery)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command as Process, Stdio};
    use std::time::Instant;

    fn entry(app: &str, destination: IpAddr, at: u64) -> ConnectionEntry {
        ConnectionEntry {
            app: app.into(),
            destination,
            domain: Some("example.test".into()),
            count: 1,
            first: at,
            last: at,
        }
    }

    #[test]
    fn display_text_replaces_controls_without_exceeding_the_byte_limit() {
        assert_eq!(display_text("/app/\u{1b}[1m", 256), "/app/�[1m");
        assert_eq!(display_text("a\u{1b}\u{1b}", 4), "a�");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn clearing_activity_checks_the_live_generation_and_grant() {
        let directory = tempfile::tempdir().unwrap();
        let activity = Activity::open(directory.path());
        let before = activity.history_mark().unwrap();
        assert!(matches!(
            activity.clear_checked(before.generation, || false).unwrap(),
            ClearResult::Denied
        ));
        assert_eq!(activity.history_mark().unwrap(), before);
        assert!(matches!(
            activity
                .request(|reply| Command::ClearChecked {
                    expected: before.generation,
                    deadline: Instant::now() - Duration::from_secs(1),
                    permitted: Box::new(|| true),
                    reply,
                })
                .unwrap(),
            ClearResult::Expired
        ));
        assert_eq!(activity.history_mark().unwrap(), before);
        assert!(matches!(
            activity.clear_checked(before.generation, || true).unwrap(),
            ClearResult::Cleared(generation) if generation != before.generation
        ));
        assert!(matches!(
            activity
                .clear_checked(before.generation, || panic!(
                    "stale clear reached authorization"
                ))
                .unwrap(),
            ClearResult::Stale
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retained_event_ids_survive_folding_and_never_repeat_after_deletion() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(DATABASE);
        {
            let legacy = Connection::open(&path).unwrap();
            legacy.execute_batch(SCHEMA).unwrap();
            legacy
                .execute(
                    "INSERT INTO events VALUES (0, 'test.one', '192.0.2.1', ':example.test', 'example.test', 1, 100, 100)",
                    [],
                )
                .unwrap();
        }
        let mut db = open(&path).unwrap();
        let migrated = journal::cursor(&db).unwrap();
        assert_eq!(migrated.sequence, 0);
        let id = |db: &Connection| {
            db.query_row("SELECT id FROM event_ids", [], |row| number(row, 0))
                .unwrap()
        };
        let original = id(&db);
        let event = || Event::Allowed(entry("test.one", "192.0.2.1".parse().unwrap(), 101));
        store(
            &mut db,
            vec![event()],
            ActivitySettings::default(),
            101,
            false,
        )
        .unwrap();
        assert_eq!(id(&db), original);
        let repeats: u32 = db
            .query_row("SELECT count FROM events", [], |row| row.get(0))
            .unwrap();
        assert_eq!(repeats, 2);
        db.execute_batch("DELETE FROM events;").unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM event_ids", [], |row| row
                .get::<_, u32>(0))
                .unwrap(),
            0
        );
        store(
            &mut db,
            vec![event()],
            ActivitySettings::default(),
            102,
            false,
        )
        .unwrap();
        assert!(id(&db) > original);
        let new_id = id(&db);
        let mark = HistoryMark {
            generation: 0,
            deletions: history_deletions(&db).unwrap(),
        };
        let JournalRead::Page(first) = journal::read(&db, migrated, 1, mark).unwrap() else {
            panic!("retained journal");
        };
        assert_eq!(first.next.sequence, 1);
        assert_eq!(first.highwater.sequence, 3);
        assert!(matches!(&first.changes[..], [JournalChange::Delete(id)] if *id == original));
        let JournalRead::Page(all) = journal::read(&db, migrated, 3, mark).unwrap() else {
            panic!("retained journal");
        };
        assert_eq!(all.next, all.highwater);
        assert_eq!(all.mark, mark);
        assert!(matches!(
            &all.changes[..],
            [JournalChange::Delete(old), JournalChange::Upsert(new)]
            if *old == original && new.id == new_id
        ));
        let after = all.next;
        drop(db);
        assert_eq!(journal::cursor(&open(&path).unwrap()).unwrap(), after);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pages_folded_records_and_agrees_with_the_snapshot_filter() {
        let directory = tempfile::tempdir().unwrap();
        let mut db = open(&directory.path().join(DATABASE)).unwrap();
        let before = journal::cursor(&db).unwrap();
        let address = "192.0.2.1".parse().unwrap();
        let mut newer = entry("Example.App", address, 4000);
        newer.domain = Some("Example.TEST".into());
        let older = ConnectionEntry {
            first: 1,
            last: 1,
            ..newer.clone()
        };
        store(
            &mut db,
            vec![
                Event::Blocked(older, Reason::Sites),
                Event::Blocked(newer, Reason::Sites),
                Event::Change(ActivityChange::VpnUp, 4000),
            ],
            ActivitySettings::default(),
            4000,
            false,
        )
        .unwrap();
        let mark = HistoryMark {
            generation: 0,
            deletions: 0,
        };
        let JournalRead::Page(first) = journal::read(&db, before, 2, mark).unwrap() else {
            panic!("folded changes");
        };
        assert_eq!(first.next.sequence, 2);
        assert_eq!(first.highwater.sequence, 3);
        assert!(matches!(
            &first.changes[..],
            [JournalChange::Upsert(HistoricalEntry {
                entry: ActivityEntry::Blocked {
                    connection: ConnectionEntry {
                        count: 2,
                        first: 1,
                        last: 4000,
                        ..
                    },
                    ..
                },
                ..
            })]
        ));
        let JournalRead::Page(all) = journal::read(&db, before, 3, mark).unwrap() else {
            panic!("all changes");
        };
        for filter in [
            ActivityFilter::default(),
            ActivityFilter {
                kind: Some(ActivityKind::Change),
                search: Some("VPN_UP".into()),
            },
            ActivityFilter {
                kind: Some(ActivityKind::Blocked),
                search: Some("EXAMPLE.APP".into()),
            },
            ActivityFilter {
                kind: Some(ActivityKind::Allowed),
                search: None,
            },
            ActivityFilter {
                kind: None,
                search: Some("192.0.2".into()),
            },
            ActivityFilter {
                kind: None,
                search: Some("example.test".into()),
            },
            ActivityFilter {
                kind: None,
                search: Some("sites:".into()),
            },
        ] {
            for destinations in [false, true] {
                let expected: Vec<_> = history_rows(&db, &filter, destinations)
                    .unwrap()
                    .into_iter()
                    .map(|row| row.id)
                    .collect();
                let actual: Vec<_> = all
                    .changes
                    .iter()
                    .rev()
                    .filter_map(|change| match change {
                        JournalChange::Upsert(row) if row.matches(&filter, destinations) => {
                            Some(row.id)
                        }
                        _ => None,
                    })
                    .collect();
                assert_eq!(actual, expected);
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn committed_expiry_and_store_replacement_change_the_worker_revision() {
        let directory = tempfile::tempdir().unwrap();
        let revision = Arc::new(AtomicU64::new(0));
        let settings = Arc::new(Mutex::new(ActivitySettings::default()));
        let mut worker = Worker::new(
            directory.path().into(),
            Arc::new(AtomicU64::new(0)),
            Arc::clone(&settings),
            Arc::clone(&revision),
        );
        let now = unix_now();
        let cursor = worker
            .history(&ActivityFilter::default(), true)
            .unwrap()
            .cursor;
        let old_settings = *settings.lock().unwrap();
        worker
            .use_db(|db| {
                store(
                    db,
                    vec![Event::Blocked(
                        entry("retained", "192.0.2.1".parse().unwrap(), now - 2 * 86_400),
                        Reason::App,
                    )],
                    old_settings,
                    now,
                    false,
                )
            })
            .unwrap();
        let written = revision.load(Ordering::Acquire);
        assert!(written > 0);
        let failure = worker.use_db::<()>(|db| {
            let transaction = db.transaction()?;
            transaction.execute_batch("DELETE FROM events;")?;
            journal::reset(&transaction)?;
            Err(Error::InvalidQuery)
        });
        assert!(failure.is_err());
        assert_eq!(revision.load(Ordering::Acquire), written);
        let before_expiry = worker.history(&ActivityFilter::default(), true).unwrap();
        assert_eq!(before_expiry.cursor.generation, cursor.generation);
        assert_eq!(before_expiry.history.rows.len(), 1);
        let id = before_expiry.history.rows[0].id;
        settings.lock().unwrap().retention_days = 1;
        let JournalRead::Page(expiry) = worker.journal(before_expiry.cursor, 32).unwrap() else {
            panic!("expiry change");
        };
        assert_eq!(
            expiry.mark.deletions,
            before_expiry.history.mark.deletions + 1
        );
        assert!(
            matches!(expiry.changes.as_slice(), [JournalChange::Delete(deleted)] if *deleted == id)
        );
        let expired = revision.load(Ordering::Acquire);
        assert!(expired > written);
        drop(worker.database.take());
        fs::write(directory.path().join(DATABASE), b"corrupt SQLite file").unwrap();
        assert!(matches!(
            worker.journal(expiry.next, 32).unwrap(),
            JournalRead::Reset
        ));
        assert!(revision.load(Ordering::Acquire) > expired);
        assert!(worker.recovered);
        let fresh = worker.history(&ActivityFilter::default(), true).unwrap();
        assert_ne!(fresh.cursor.generation, expiry.next.generation);
        assert!(fresh.history.rows.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn migrates_a_large_existing_history_without_dropping_records() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(DATABASE);
        let old = Connection::open(&path).unwrap();
        old.execute_batch(SCHEMA).unwrap();
        old.execute_batch(EVENT_IDENTITIES).unwrap();
        let domain = format!(
            "{}.{}.{}.{}.test",
            "a".repeat(55),
            "b".repeat(55),
            "c".repeat(55),
            "d".repeat(55)
        );
        old.execute(
            "WITH RECURSIVE seq(id) AS (
                VALUES(1) UNION ALL SELECT id + 1 FROM seq WHERE id < 3000
             )
             INSERT INTO events
             SELECT id % 3 / 2, printf('app%0238d', id), printf('2001:db8::%x', id),
                    (CASE WHEN id % 3 = 2 THEN 'app:' ELSE ':' END) || ?1, ?1, 1, 1, 1
             FROM seq",
            [&domain],
        )
        .unwrap();
        let before: u32 = old
            .pragma_query_value(None, "page_count", |row| row.get(0))
            .unwrap();
        assert!(before <= 2048);
        drop(old);

        let database = open(&path).unwrap();
        let read_count = |table: &str| {
            database
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap()
        };
        assert_eq!(read_count("events"), 3000);
        assert_eq!(read_count("event_ids"), 3000);
        assert_eq!(read_count("activity_journal"), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn clear_of_an_empty_store_resets_its_journal_and_revision() {
        let directory = tempfile::tempdir().unwrap();
        let activity = Activity::open(directory.path());
        let first = activity
            .journal_snapshot(ActivityFilter::default(), false)
            .unwrap();
        let rev = activity.journal_revision();
        let JournalRead::Page(unchanged) = activity.journal_page(first.cursor, 1).unwrap() else {
            panic!("empty changes page");
        };
        assert_eq!(unchanged.next, first.cursor);
        assert_eq!(activity.journal_revision(), rev);
        assert!(activity.clear().unwrap().entries.is_empty());
        assert!(activity.journal_revision() > rev);
        assert!(matches!(
            activity.journal_page(first.cursor, 1).unwrap(),
            JournalRead::Reset
        ));
        let after = activity
            .journal_snapshot(ActivityFilter::default(), false)
            .unwrap();
        assert_ne!(after.cursor.generation, first.cursor.generation);
        assert_eq!(after.history.mark.deletions, first.history.mark.deletions);
        assert_ne!(after.history.mark.generation, first.history.mark.generation);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn history_reads_all_retained_activity_without_searching_redacted_addresses() {
        let directory = tempfile::tempdir().unwrap();
        let mut db = open(&directory.path().join(DATABASE)).unwrap();
        let events = (0..600)
            .map(|index| {
                Event::Allowed(entry(
                    &format!("test.application{index}"),
                    "192.0.2.1".parse().unwrap(),
                    100,
                ))
            })
            .collect();
        store(&mut db, events, ActivitySettings::default(), 4000, false).unwrap();
        let all = ActivityFilter::default();
        assert_eq!(list(&db, &all).unwrap().len(), 512);
        assert_eq!(history_rows(&db, &all, false).unwrap().len(), 600);
        let hidden = ActivityFilter {
            search: Some("192.0.2.1".into()),
            ..ActivityFilter::default()
        };
        assert!(history_rows(&db, &hidden, false).unwrap().is_empty());
        assert_eq!(history_rows(&db, &hidden, true).unwrap().len(), 600);
        trim(&db, ActivitySettings::default(), 700_000).unwrap();
        assert!(history_rows(&db, &all, false).unwrap().is_empty());
        assert_eq!(history_deletions(&db).unwrap(), 600);
    }

    #[test]
    fn keeps_distinct_site_names_and_unknown_attempts_at_one_address() {
        let directory = tempfile::tempdir().expect("directory");
        let mut db = open(&directory.path().join(DATABASE)).expect("database");
        let address = "192.0.2.17".parse().expect("address");
        let first = entry("browser", address, 1);
        let second = ConnectionEntry {
            domain: Some("other.test".into()),
            ..first.clone()
        };
        let unknown = ConnectionEntry {
            domain: None,
            ..first.clone()
        };
        store(
            &mut db,
            [first, second, unknown]
                .into_iter()
                .map(|entry| Event::Blocked(entry, Reason::Sites))
                .collect(),
            ActivitySettings::default(),
            1,
            false,
        )
        .expect("site decisions");
        let rows = list(&db, &ActivityFilter::default()).expect("activity");
        assert_eq!(rows.len(), 3);
        assert!(
            matches!(&rows[0], ActivityEntry::Blocked { connection, .. } if connection.domain.is_none())
        );
    }

    #[test]
    fn folds_repeats_and_bounds_allowed_separately_from_blocks() {
        let directory = tempfile::tempdir().expect("directory");
        let path = directory.path().join(DATABASE);
        let mut db = open(&path).expect("database");
        let (old, now) = (1, 2 * 86_400);
        let destination = "192.0.2.17".parse().expect("address");
        let settings = ActivitySettings::default();
        let events = [
            Event::Blocked(entry("blocked", destination, old), Reason::App),
            Event::Allowed(entry("allowed", destination, old)),
            Event::Allowed(entry("allowed", destination, now)),
        ];
        store(&mut db, Vec::from(events), settings, now, false).expect("store");
        let filter = ActivityFilter {
            kind: Some(ActivityKind::Allowed),
            search: Some("Example.Test".into()),
        };
        assert_eq!(
            list(&db, &filter).expect("filtered activity"),
            [ActivityEntry::Allowed {
                connection: ConnectionEntry {
                    count: 2,
                    first: old,
                    ..entry("allowed", destination, now)
                },
            }],
        );
        for start in (0..3_000u32).step_by(128) {
            let events = (start..(start + 128).min(3_000))
                .map(|index| {
                    let mut connection =
                        entry(&"🧪".repeat(256), IpAddr::from(index.to_be_bytes()), now);
                    connection.domain = Some("é".repeat(253));
                    Event::Allowed(connection)
                })
                .collect();
            store(&mut db, events, settings, now, false).expect("store allowed burst");
        }
        let count: i64 = db
            .query_row("SELECT count(*) FROM events WHERE kind = 0", [], |row| {
                row.get(0)
            })
            .expect("allowed size");
        assert_eq!(count, MAX_ALLOWED);
        let blocked = ActivityFilter {
            kind: Some(ActivityKind::Blocked),
            ..ActivityFilter::default()
        };
        assert_eq!(
            list(&db, &blocked)
                .expect("blocked after allowed burst")
                .len(),
            1
        );
        assert!(fs::metadata(path).expect("database metadata").len() <= u64::from(MAX_PAGE) * 4096);
        let shorter = ActivitySettings {
            retention_days: 1,
            ..settings
        };
        trim(&db, shorter, now).expect("trim");
        assert!(list(&db, &blocked).expect("expired blocks").is_empty());
    }

    #[test]
    fn migrates_the_previous_log_and_can_clear_it() {
        let directory = tempfile::tempdir().expect("directory");
        let now = unix_now();
        let old_path = directory.path().join(LEGACY_DATABASE);
        fs::write(
            &old_path,
            serde_json::to_vec(&serde_json::json!([{
                "app": "browser", "destination": "192.0.2.17", "reason": "app", "count": 15,
                "first": now - 3, "last": now - 1,
            }]))
            .expect("legacy entry"),
        )
        .expect("legacy file");
        let activity = Activity::open(directory.path());
        let view = activity
            .list(ActivityFilter::default())
            .expect("migrated activity");
        assert!(
            matches!(&view.entries[..], [ActivityEntry::Blocked { connection, reason: Reason::App }]
            if connection.app == "browser" && connection.count == 15 && connection.first == now - 3)
        );
        assert!(!old_path.exists());
        assert!(activity.clear().expect("clear").entries.is_empty());
        assert!(
            activity
                .list(ActivityFilter::default())
                .expect("after clear")
                .entries
                .is_empty()
        );
    }

    #[test]
    fn recovers_an_invalid_database_without_touching_rules() {
        let directory = tempfile::tempdir().expect("directory");
        let rules = directory.path().join("rules.json");
        fs::write(&rules, b"rules").expect("rules");
        fs::write(directory.path().join(DATABASE), b"damaged").expect("damage");
        let activity = Activity::open(directory.path());
        let view = activity
            .list(ActivityFilter::default())
            .expect("fresh activity");
        assert!(view.recovered && view.entries.is_empty());
        #[cfg(target_os = "linux")]
        {
            let snapshot = activity
                .journal_snapshot(ActivityFilter::default(), false)
                .expect("recovered history");
            assert!(snapshot.history.recovered);
            assert!(snapshot.history.rows.is_empty());
        }
        assert_eq!(fs::read(&rules).expect("rules"), b"rules");
        assert_eq!(
            fs::read(directory.path().join(DAMAGED_DATABASE)).expect("damaged copy"),
            b"damaged"
        );
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(directory.path().join(DATABASE))
                .expect("database")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn failed_rollback_cleanup_blocks_replacement_across_worker_restart() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(DATABASE);
        let damaged = directory.path().join(DAMAGED_DATABASE);
        let rollback = directory.path().join(ROLLBACK_JOURNAL);
        let generation = Arc::new(AtomicU64::new(0));
        let new_worker = |generation| {
            Worker::new(
                directory.path().into(),
                generation,
                Arc::new(Mutex::new(ActivitySettings::default())),
                #[cfg(target_os = "linux")]
                Arc::new(AtomicU64::new(0)),
            )
        };
        fs::write(&path, b"damaged").unwrap();
        fs::create_dir(&rollback).unwrap();
        let mut worker = new_worker(Arc::clone(&generation));

        assert_eq!(
            worker.preserve_damaged(&path, &damaged),
            Err(UNAVAILABLE.into())
        );
        assert!(worker.recovered);
        assert_eq!(generation.load(Ordering::Acquire), 1);
        assert_eq!(fs::read(&damaged).unwrap(), b"damaged");
        assert!(!path.exists());

        let list = |worker: &mut Worker| worker.recent(&ActivityFilter::default());
        assert_eq!(list(&mut worker).err().as_deref(), Some(UNAVAILABLE));
        assert!(!path.exists());
        drop(worker);

        let restarted_generation = Arc::new(AtomicU64::new(0));
        let mut restarted = new_worker(Arc::clone(&restarted_generation));
        assert_eq!(list(&mut restarted).err().as_deref(), Some(UNAVAILABLE));
        assert!(!path.exists());

        fs::remove_dir(&rollback).unwrap();
        fs::write(&rollback, b"orphaned rollback data").unwrap();
        let view = list(&mut restarted).unwrap();
        assert!(view.recovered && view.entries.is_empty());
        assert!(!rollback.exists());
        assert!(path.exists());
        assert_eq!(fs::read(&damaged).unwrap(), b"damaged");
        assert_eq!(generation.load(Ordering::Acquire), 1);
        assert_eq!(restarted_generation.load(Ordering::Acquire), 0);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_recovery_metadata_blocks_open_only_without_a_primary() {
        let directory = tempfile::tempdir().unwrap();
        let primary = directory.path().join(DATABASE);
        let damaged = directory.path().join(DAMAGED_DATABASE);
        let rollback = directory.path().join(ROLLBACK_JOURNAL);
        let healthy = directory.path().join("healthy.sqlite");
        open(&healthy)
            .unwrap()
            .execute_batch(
                "CREATE TABLE retained (value INTEGER); INSERT INTO retained VALUES (17);",
            )
            .unwrap();
        std::os::unix::fs::symlink(DAMAGED_DATABASE, &damaged).unwrap();
        assert!(damaged.try_exists().is_err());
        fs::write(&rollback, b"orphaned rollback data").unwrap();
        let mut worker = Worker::new(
            directory.path().into(),
            Arc::new(AtomicU64::new(0)),
            Arc::new(Mutex::new(ActivitySettings::default())),
            #[cfg(target_os = "linux")]
            Arc::new(AtomicU64::new(0)),
        );
        let read = |worker: &mut Worker| {
            worker.use_db(|db| {
                db.query_row("SELECT value FROM retained", [], |row| row.get::<_, i64>(0))
            })
        };
        assert_eq!(read(&mut worker), Err(UNAVAILABLE.into()));
        assert!(!primary.exists());
        assert_eq!(fs::read(&rollback).unwrap(), b"orphaned rollback data");

        fs::remove_file(&rollback).unwrap();
        fs::rename(&healthy, &primary).unwrap();
        assert_eq!(read(&mut worker), Ok(17));
        assert!(!worker.recovered);
    }

    #[test]
    fn interrupt_activity_transaction() {
        let Some(path) = std::env::var_os("PALLADIUM_TEST_ACTIVITY_CRASH_DB") else {
            return;
        };
        let path = PathBuf::from(path);
        let mut db = open(&path).expect("database");
        db.execute_batch("PRAGMA cache_size = 4;")
            .expect("cache limit");
        let transaction = db.transaction().expect("transaction");
        transaction
            .execute_batch("DELETE FROM events;")
            .expect("write transaction");
        fs::write(path.with_extension("ready"), b"").expect("ready");
        std::thread::park();
    }

    #[test]
    fn sqlite_integrity_survives_repeated_kills_during_writes() {
        let directory = tempfile::tempdir().expect("directory");
        let path = directory.path().join(DATABASE);
        let ready = path.with_extension("ready");
        let mut db = open(&path).expect("database");
        let now = unix_now();
        let entries = (0..128u32)
            .map(|index| {
                Event::Blocked(
                    entry(
                        &"browser".repeat(30),
                        IpAddr::from(index.to_be_bytes()),
                        now,
                    ),
                    Reason::App,
                )
            })
            .collect();
        store(&mut db, entries, ActivitySettings::default(), now, false).expect("seed");
        #[cfg(target_os = "linux")]
        let journal_checkpoint = journal::cursor(&db).expect("committed journal cursor");
        drop(db);
        for _ in 0..10 {
            let mut worker = Process::new(std::env::current_exe().expect("test executable"))
                .args(["--exact", "activity::tests::interrupt_activity_transaction"])
                .env("PALLADIUM_TEST_ACTIVITY_CRASH_DB", &path)
                .stdout(Stdio::null())
                .spawn()
                .expect("writer process");
            let deadline = Instant::now() + Duration::from_secs(5);
            while !ready.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            worker.kill().expect("kill writer");
            assert!(!worker.wait().expect("writer status").success());
            fs::remove_file(&ready).expect("writer entered its transaction");
            let db = open(&path).expect("reopen after kill");
            let integrity: String = db
                .query_row("PRAGMA integrity_check", [], |row| row.get(0))
                .expect("integrity check");
            assert_eq!(integrity, "ok");
            #[cfg(target_os = "linux")]
            assert_eq!(
                journal::cursor(&db).expect("journal after killed transaction"),
                journal_checkpoint
            );
            assert_eq!(
                list(&db, &ActivityFilter::default())
                    .expect("committed activity")
                    .len(),
                128
            );
        }
    }
}
