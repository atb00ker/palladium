use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use palladium_firewall::contract::v2::{self, ErrorCode};
use palladium_firewall::contract::{ActivityEntry, ActivityFilter, ConnectionEntry};
use serde_json::{Value, json};

use crate::activity::{Activity, HistoricalEntry, HistoryMark, HistorySnapshot};
use crate::sessions::{Principal, new_token};

const MAX_SNAPSHOT_ROWS: usize = 16_384;
const MAX_PAGE: u16 = 256;
const PAGE_DEFAULT: u16 = 100;
const LIFETIME: Duration = Duration::from_secs(60);

pub struct Access<'a> {
    pub owner: Principal,
    pub session: &'a str,
    pub filter: ActivityFilter,
    pub destinations: bool,
}

struct Page {
    owner: Principal,
    session: String,
    filter: ActivityFilter,
    destinations: bool,
    expires: Instant,
    snapshot: HistorySnapshot,
}

#[derive(Default)]
pub struct History {
    pages: BTreeMap<String, Page>,
    rows: usize,
}

impl History {
    pub fn read(
        &mut self,
        activity: &Activity,
        epoch: &str,
        access: Access<'_>,
        before: Option<&str>,
        limit: Option<u16>,
    ) -> Result<Value, v2::Error> {
        let limit = limit.unwrap_or(PAGE_DEFAULT);
        if !(1..=MAX_PAGE).contains(&limit) {
            return Err(v2::Error {
                code: ErrorCode::InvalidRequest,
                message: format!("Choose an Activity page size from 1 to {MAX_PAGE}."),
            });
        }
        let limit = usize::from(limit);
        let now = Instant::now();
        if let Some(cursor) = before {
            let mark = activity.history_mark().map_err(unavailable)?;
            self.prune(mark, now);
            let (id, offset) = cursor.split_once(':').ok_or_else(reset)?;
            let offset = offset.parse::<usize>().map_err(|_| reset())?;
            let page = self.pages.get(id).ok_or_else(reset)?;
            if page.owner != access.owner
                || page.session != access.session
                || page.filter != access.filter
                || page.destinations != access.destinations
                || offset == 0
                || offset >= page.snapshot.rows.len()
            {
                return Err(reset());
            }
            return Ok(render(
                epoch,
                &page.snapshot,
                id,
                offset,
                limit,
                page.destinations,
            ));
        }

        let snapshot = activity
            .history(access.filter.clone(), access.destinations)
            .map_err(unavailable)?;
        self.prune(snapshot.mark, now);
        let mut id = String::new();
        if snapshot.rows.len() > limit {
            id = new_token().map_err(|error| unavailable(error.to_string()))?;
            if self.pages.contains_key(&id) || snapshot.rows.len() > MAX_SNAPSHOT_ROWS {
                return Err(unavailable("Cannot allocate an Activity page.".into()));
            }
        }
        let response = render(epoch, &snapshot, &id, 0, limit, access.destinations);
        if !id.is_empty() {
            while self.rows + snapshot.rows.len() > MAX_SNAPSHOT_ROWS {
                let Some(oldest) = self
                    .pages
                    .iter()
                    .min_by_key(|(_, page)| page.expires)
                    .map(|(key, _)| key.clone())
                else {
                    return Err(unavailable("Cannot allocate an Activity page.".into()));
                };
                if let Some(page) = self.pages.remove(&oldest) {
                    self.rows -= page.snapshot.rows.len();
                }
            }
            self.rows += snapshot.rows.len();
            self.pages.insert(
                id,
                Page {
                    owner: access.owner,
                    session: access.session.to_owned(),
                    filter: access.filter,
                    destinations: access.destinations,
                    snapshot,
                    expires: now + LIFETIME,
                },
            );
        }
        Ok(response)
    }

    fn prune(&mut self, mark: HistoryMark, now: Instant) {
        self.pages.retain(|_, page| {
            let keep = page.expires > now && page.snapshot.mark == mark;
            if !keep {
                self.rows -= page.snapshot.rows.len();
            }
            keep
        });
    }
}

fn unavailable(message: String) -> v2::Error {
    v2::Error {
        code: ErrorCode::Unavailable,
        message,
    }
}

fn reset() -> v2::Error {
    v2::Error {
        code: ErrorCode::CursorReset,
        message: "Activity changed or the page expired. Reload the authorized history.".into(),
    }
}

pub fn generation(epoch: &str, generation: u64) -> String {
    format!("{epoch}:activity:{generation}")
}

pub fn expected_generation(epoch: &str, request: &str) -> Option<u64> {
    let (prefix, generation) = request.rsplit_once(":activity:")?;
    if epoch != prefix {
        return None;
    }
    generation.parse().ok()
}

fn render(
    epoch: &str,
    snapshot: &HistorySnapshot,
    id: &str,
    offset: usize,
    limit: usize,
    destinations: bool,
) -> Value {
    let end = (offset + limit).min(snapshot.rows.len());
    let entries: Vec<_> = snapshot.rows[offset..end]
        .iter()
        .map(|row| project(row, destinations))
        .collect();
    let older = (end < snapshot.rows.len()).then(|| format!("{id}:{end}"));
    json!({
        "generation": generation(epoch, snapshot.mark.generation),
        "entries": entries,
        "older_cursor": older,
        "changes_cursor": null,
    })
}

fn project(row: &HistoricalEntry, destinations: bool) -> Value {
    let id = row.id.to_string();
    let connection = |connection: &ConnectionEntry, kind| {
        let mut record = json!({
            "id": id,
            "kind": kind,
            "target": {"kind": "application", "id": connection.app},
            "first": connection.first,
            "last": connection.last,
            "count": connection.count,
        });
        if destinations {
            record["destination"] = json!(connection.destination);
            if let Some(domain) = &connection.domain {
                record["domain"] = json!(domain);
            }
        }
        record
    };
    match &row.entry {
        ActivityEntry::Allowed { connection: entry } => connection(entry, "allowed"),
        ActivityEntry::Blocked {
            connection: entry,
            reason,
        } => {
            let mut record = connection(entry, "blocked");
            record["reason"] = json!(reason);
            record
        }
        ActivityEntry::Change {
            change,
            first,
            last,
            count,
        } => json!({
            "id": id,
            "kind": "change",
            "change": change,
            "first": first,
            "last": last,
            "count": count,
        }),
    }
}

#[cfg(test)]
mod tests {
    use palladium_firewall::contract::ActivityKind;

    use super::*;

    #[test]
    fn older_pages_are_session_scoped_and_reset_when_retention_changes() {
        let directory = tempfile::tempdir().unwrap();
        let activity = Activity::open(directory.path());
        let mark = activity.history_mark().unwrap();
        let now = Instant::now();
        let owner = Principal {
            uid: 1201,
            grant_generation: Some(1),
        };
        let row = |id| HistoricalEntry {
            id,
            entry: ActivityEntry::Allowed {
                connection: ConnectionEntry {
                    app: "test.browser".into(),
                    destination: "192.0.2.1".parse().unwrap(),
                    domain: Some("example.test".into()),
                    first: 1,
                    last: 2,
                    count: 2,
                },
            },
        };
        let mut history = History::default();
        let filter = ActivityFilter {
            kind: Some(ActivityKind::Allowed),
            search: None,
        };
        history.pages.insert(
            "page".into(),
            Page {
                owner,
                session: "one".into(),
                filter: filter.clone(),
                destinations: false,
                expires: now + LIFETIME,
                snapshot: HistorySnapshot {
                    mark,
                    rows: vec![row(2), row(1)],
                },
            },
        );
        history.rows = 2;
        let access = |session| Access {
            owner,
            session,
            filter: filter.clone(),
            destinations: false,
        };
        assert_eq!(
            history
                .read(&activity, "epoch", access("two"), Some("page:1"), Some(1))
                .unwrap_err()
                .code,
            ErrorCode::CursorReset
        );
        let page = history
            .read(&activity, "epoch", access("one"), Some("page:1"), Some(1))
            .unwrap();
        assert_eq!(page["entries"][0]["id"], "1");
        assert!(page["entries"][0].get("destination").is_none());
        assert!(page["entries"][0].get("domain").is_none());
        activity.clear().unwrap();
        assert_eq!(
            history
                .read(&activity, "epoch", access("one"), Some("page:1"), Some(1))
                .unwrap_err()
                .code,
            ErrorCode::CursorReset
        );
    }
}
