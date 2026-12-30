mod changes;

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use palladium_firewall::contract::v2::{self, ErrorCode};
use palladium_firewall::contract::{ActivityEntry, ActivityFilter, ConnectionEntry};
use serde_json::{Value, json};

use crate::activity::{Activity, HistoricalEntry, HistoryAccess, HistoryMark, HistorySnapshot};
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
    mark: HistoryMark,
    rows: Vec<Value>,
    recovered: bool,
}

#[derive(Debug)]
pub struct RenderedPage {
    pub mark: HistoryMark,
    pub result: Value,
}

#[derive(Default)]
pub struct History {
    pages: BTreeMap<String, Page>,
    rows: usize,
    changes: changes::Changes,
}

impl History {
    pub fn read(
        &mut self,
        activity: &Activity,
        epoch: &str,
        access: Access<'_>,
        before: Option<&str>,
        limit: Option<u16>,
    ) -> Result<RenderedPage, v2::Error> {
        let limit = usize::from(page_limit(limit)?);
        let now = Instant::now();
        if let Some(cursor) = before {
            let mark = activity.history_mark().map_err(unavailable)?;
            self.prune(Some(mark), now, |_, _| true);
            let (id, offset) = cursor.split_once(':').ok_or_else(reset)?;
            let offset = offset.parse::<usize>().map_err(|_| reset())?;
            let page = self.pages.get(id).ok_or_else(reset)?;
            if page.owner != access.owner
                || page.session != access.session
                || page.filter != access.filter
                || page.destinations != access.destinations
                || offset == 0
                || offset >= page.rows.len()
            {
                return Err(reset());
            }
            return Ok(render(
                epoch,
                page.mark,
                &page.rows,
                id,
                offset,
                limit,
                page.recovered,
            ));
        }

        let snapshot = activity
            .journal_snapshot(access.filter.clone(), access.destinations)
            .map_err(unavailable)?;
        self.prune(Some(snapshot.history.mark), now, |_, _| true);
        let cursor = self.changes.open(&snapshot, &access, now)?;
        let HistorySnapshot {
            mark,
            rows,
            recovered,
        } = snapshot.history;
        let rows: Vec<_> = rows
            .iter()
            .map(|row| project(row, access.destinations))
            .collect();
        let mut id = String::new();
        if rows.len() > limit {
            id = new_token().map_err(|error| unavailable(error.to_string()))?;
            if self.pages.contains_key(&id) || rows.len() > MAX_SNAPSHOT_ROWS {
                return Err(unavailable("Cannot allocate an Activity page.".into()));
            }
        }
        let mut response = render(epoch, mark, &rows, &id, 0, limit, recovered);
        response.result["changes_cursor"] = json!(cursor);
        if !id.is_empty() {
            while self.rows + rows.len() > MAX_SNAPSHOT_ROWS {
                let Some(oldest) = self
                    .pages
                    .iter()
                    .min_by_key(|(_, page)| page.expires)
                    .map(|(key, _)| key.clone())
                else {
                    return Err(unavailable("Cannot allocate an Activity page.".into()));
                };
                if let Some(page) = self.pages.remove(&oldest) {
                    self.rows -= page.rows.len();
                }
            }
            self.rows += rows.len();
            self.pages.insert(
                id,
                Page {
                    owner: access.owner,
                    session: access.session.to_owned(),
                    filter: access.filter,
                    destinations: access.destinations,
                    mark,
                    rows,
                    recovered,
                    expires: now + LIFETIME,
                },
            );
        }
        Ok(response)
    }

    pub fn read_changes(
        &mut self,
        activity: &Activity,
        epoch: &str,
        access: &Access<'_>,
        cursor: &str,
        limit: Option<u16>,
    ) -> Result<RenderedPage, v2::Error> {
        self.changes
            .read(activity, epoch, access, cursor, page_limit(limit)?)
    }

    pub fn is_empty(&self) -> bool {
        self.pages.is_empty() && self.changes.is_empty()
    }

    pub fn clear(&mut self) {
        self.pages.clear();
        self.rows = 0;
        self.changes = changes::Changes::default();
    }

    pub fn end_session(&mut self, token: &str) {
        self.changes.end_session(token);
        self.pages.retain(|_, page| {
            let keep = page.session != token;
            if !keep {
                self.rows -= page.rows.len();
            }
            keep
        });
    }

    pub fn prune(
        &mut self,
        mark: Option<HistoryMark>,
        now: Instant,
        authorized: impl Fn(&str, Principal) -> bool,
    ) {
        self.changes
            .prune(now, mark.map(|mark| mark.generation), &authorized);
        self.pages.retain(|_, page| {
            let keep = page.expires > now
                && Some(page.mark) == mark
                && authorized(&page.session, page.owner);
            if !keep {
                self.rows -= page.rows.len();
            }
            keep
        });
    }
}

fn page_limit(limit: Option<u16>) -> Result<u16, v2::Error> {
    let limit = limit.unwrap_or(PAGE_DEFAULT);
    if (1..=MAX_PAGE).contains(&limit) {
        Ok(limit)
    } else {
        Err(v2::Error {
            code: ErrorCode::InvalidRequest,
            message: format!("Choose an Activity page size from 1 to {MAX_PAGE}."),
        })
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

pub fn still_retained(
    activity: &Activity,
    page: RenderedPage,
    permitted: impl FnOnce() -> bool + Send + 'static,
) -> Result<Value, v2::Error> {
    match activity
        .check_history(page.mark, permitted)
        .map_err(unavailable)?
    {
        HistoryAccess::Allowed => Ok(page.result),
        HistoryAccess::Stale => Err(reset()),
        HistoryAccess::Denied => Err(v2::Error {
            code: ErrorCode::PermissionDenied,
            message: "Activity permissions changed. Open a new authorized session.".into(),
        }),
    }
}

fn render(
    epoch: &str,
    mark: HistoryMark,
    rows: &[Value],
    id: &str,
    offset: usize,
    limit: usize,
    recovered: bool,
) -> RenderedPage {
    let end = (offset + limit).min(rows.len());
    let older = (end < rows.len()).then(|| format!("{id}:{end}"));
    RenderedPage {
        mark,
        result: json!({
            "generation": generation(epoch, mark.generation),
            "entries": &rows[offset..end],
            "recovered": recovered,
            "older_cursor": older,
            "changes_cursor": null,
        }),
    }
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
    fn change_feed_folds_by_id_without_sharing_projection_or_session() {
        use palladium_firewall::rules::Reason;

        let directory = tempfile::tempdir().unwrap();
        let activity = Activity::open(directory.path());
        let owner = Principal {
            uid: 1201,
            grant_generation: Some(1),
        };
        let access = |session, destinations| Access {
            owner,
            session,
            filter: ActivityFilter {
                kind: Some(ActivityKind::Blocked),
                search: Some("example".into()),
            },
            destinations,
        };
        let block = || {
            activity.connection(
                "example-browser",
                "192.0.2.1".parse().unwrap(),
                Some("site.test".into()),
                Some(Reason::App),
            );
            for _ in 0..2 {
                activity.list(ActivityFilter::default()).unwrap();
            }
        };
        block();
        let mut history = History::default();
        let first = history
            .read(&activity, "epoch", access("one", false), None, Some(1))
            .unwrap();
        assert_eq!(first.result["recovered"], false);
        let cursor = first.result["changes_cursor"].as_str().unwrap();
        let id = first.result["entries"][0]["id"].clone();
        assert_eq!(first.result["entries"][0]["count"], 1);

        for denied in [access("two", false), access("one", true)] {
            assert_eq!(
                history
                    .read_changes(&activity, "epoch", &denied, cursor, None)
                    .unwrap_err()
                    .code,
                ErrorCode::CursorReset
            );
        }
        let changes = |history: &mut History, cursor| {
            history
                .read_changes(&activity, "epoch", &access("one", false), cursor, None)
                .unwrap()
        };
        let unchanged = changes(&mut history, cursor).result;
        assert_eq!(unchanged["upserts"], json!([]));
        assert_eq!(unchanged["changes_cursor"], cursor);

        block();
        let folded = still_retained(&activity, changes(&mut history, cursor), || true).unwrap();
        assert_eq!(folded["upserts"][0]["id"], id);
        assert_eq!(folded["upserts"][0]["count"], 2);
        assert!(folded["upserts"][0].get("destination").is_none());
        assert!(folded["upserts"][0].get("domain").is_none());
        assert_eq!(changes(&mut history, cursor).result, folded);
        let cursor = folded["changes_cursor"].as_str().unwrap();
        activity.clear().unwrap();
        assert_eq!(
            history
                .read_changes(&activity, "epoch", &access("one", false), cursor, None)
                .unwrap_err()
                .code,
            ErrorCode::CursorReset
        );
    }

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
                mark,
                rows: vec![project(&row(2), false), project(&row(1), false)],
                recovered: true,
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
        assert_eq!(page.result["recovered"], true);
        assert_eq!(page.result["entries"][0]["id"], "1");
        assert!(page.result["entries"][0].get("destination").is_none());
        assert!(page.result["entries"][0].get("domain").is_none());
        activity.clear().unwrap();
        assert_eq!(
            still_retained(&activity, page, || true).unwrap_err().code,
            ErrorCode::CursorReset
        );
        assert_eq!(
            history
                .read(&activity, "epoch", access("one"), Some("page:1"), Some(1))
                .unwrap_err()
                .code,
            ErrorCode::CursorReset
        );
    }
}
