use palladium_firewall::contract::{ActivityEntry, ActivityFilter, ActivityKind};
use rusqlite::{Connection, params};

use crate::activity::{HistoricalEntry, HistoryMark, json_name, number, read_entry};

pub(crate) const MAX_PAGE: u16 = 256;
/// Store a bounded number of changes independently of the retention of Activity records.
const CAPACITY: u64 = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JournalCursor {
    pub generation: [u8; 16],
    pub sequence: u64,
}

pub enum JournalChange {
    Upsert(HistoricalEntry),
    Delete(u64),
}

pub struct JournalPage {
    pub mark: HistoryMark,
    pub next: JournalCursor,
    pub highwater: JournalCursor,
    pub changes: Vec<JournalChange>,
}

pub enum JournalRead {
    Page(JournalPage),
    Reset,
}

impl HistoricalEntry {
    /// Match the same searchable fields as `history_rows`. A caller that already
    /// exposed this ID must remove it if the full current row no longer matches.
    pub fn matches(&self, filter: &ActivityFilter, destinations: bool) -> bool {
        let (kind, connection, detail) = match &self.entry {
            ActivityEntry::Allowed { connection } => {
                (ActivityKind::Allowed, Some(connection), None)
            }
            ActivityEntry::Blocked { connection, reason } => (
                ActivityKind::Blocked,
                Some(connection),
                json_name(reason).ok(),
            ),
            ActivityEntry::Change { change, .. } => {
                (ActivityKind::Change, None, json_name(change).ok())
            }
        };
        if filter.kind.is_some_and(|filter| filter != kind) {
            return false;
        }
        let Some(search) = &filter.search else {
            return true;
        };
        let lower = search.to_ascii_lowercase();
        let Some(connection) = connection else {
            return detail.is_some_and(|detail| detail.contains(&lower));
        };
        if connection.app.to_ascii_lowercase().contains(&lower) {
            return true;
        }
        if !destinations {
            return false;
        }
        let domain = connection.domain.as_deref().unwrap_or_default();
        let mut detail = detail.unwrap_or_default();
        if connection.domain.is_some() {
            detail.push(':');
            detail.push_str(domain);
        }
        connection.destination.to_string().contains(search)
            || domain.to_ascii_lowercase().contains(&lower)
            || detail.contains(&lower)
    }
}

/// The existing ID triggers assign and remove IDs. Observing that table avoids
/// depending on the order of multiple event insert or delete triggers.
pub(crate) fn install(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(&format!(
        "CREATE UNIQUE INDEX IF NOT EXISTS event_ids_by_id ON event_ids(id);
         CREATE TABLE IF NOT EXISTS activity_journal_meta (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            generation BLOB NOT NULL CHECK (length(generation) = 16)
         );
         INSERT OR IGNORE INTO activity_journal_meta VALUES (1, randomblob(16));
         CREATE TABLE IF NOT EXISTS activity_journal (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER NOT NULL
         );
         CREATE TRIGGER IF NOT EXISTS journal_added AFTER INSERT ON event_ids BEGIN
            INSERT INTO activity_journal(event_id) VALUES (new.id);
         END;
         CREATE TRIGGER IF NOT EXISTS journal_folded AFTER UPDATE ON events BEGIN
            INSERT INTO activity_journal(event_id)
                SELECT id FROM event_ids WHERE (kind, app, destination, detail) =
                   (new.kind, new.app, new.destination, new.detail);
         END;
         CREATE TRIGGER IF NOT EXISTS journal_removed AFTER DELETE ON event_ids BEGIN
            INSERT INTO activity_journal(event_id) VALUES (old.id);
         END;
         CREATE TRIGGER IF NOT EXISTS journal_bound AFTER INSERT ON activity_journal BEGIN
            DELETE FROM activity_journal WHERE sequence <= new.sequence - {CAPACITY};
         END;"
    ))
}

pub(crate) fn reset(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "UPDATE activity_journal_meta SET generation = randomblob(16) WHERE singleton = 1;
         DELETE FROM activity_journal;",
    )
}

pub(crate) fn cursor(db: &Connection) -> rusqlite::Result<JournalCursor> {
    db.prepare_cached(
        "SELECT generation, coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'activity_journal'), 0)
         FROM activity_journal_meta WHERE singleton = 1",
    )?
    .query_row([], |row| {
        Ok(JournalCursor {
            generation: row.get(0)?,
            sequence: number(row, 1)?,
        })
    })
}

pub(crate) fn read(
    db: &Connection,
    after: JournalCursor,
    limit: u16,
    mark: HistoryMark,
) -> rusqlite::Result<JournalRead> {
    let highwater = cursor(db)?;
    if after.generation != highwater.generation
        || after.sequence > highwater.sequence
        || after.sequence < highwater.sequence.saturating_sub(CAPACITY)
    {
        return Ok(JournalRead::Reset);
    }

    let count = (highwater.sequence - after.sequence).min(u64::from(limit));
    let next = JournalCursor {
        sequence: after.sequence + count,
        ..after
    };
    let mut changes = Vec::new();
    if count != 0 {
        // The range limits raw sequences before grouping. Look up only the current
        // version of each selected ID, even if a later sequence already deleted it.
        let mut query = db.prepare_cached(
            "WITH bounded AS MATERIALIZED (
                SELECT sequence, event_id FROM activity_journal WHERE sequence > ?1 AND sequence <= ?2
             ), latest AS (
                SELECT max(sequence) AS sequence, event_id FROM bounded GROUP BY event_id
             )
             SELECT e.kind, e.app, e.destination, e.detail, e.domain, e.count, e.first, e.last,
                 latest.event_id, (SELECT count(*) FROM bounded)
             FROM latest
             LEFT JOIN event_ids AS ids ON ids.id = latest.event_id
             LEFT JOIN events AS e ON (e.kind, e.app, e.destination, e.detail) =
                 (ids.kind, ids.app, ids.destination, ids.detail)
             ORDER BY latest.sequence",
        )?;
        let integer = |sequence| i64::try_from(sequence).map_err(|_| rusqlite::Error::InvalidQuery);
        let mut rows = query.query(params![integer(after.sequence)?, integer(next.sequence)?])?;
        while let Some(row) = rows.next()? {
            if number(row, 9)? != count {
                return Ok(JournalRead::Reset);
            }
            let id = number(row, 8)?;
            changes.push(if row.get::<_, Option<i64>>(0)?.is_none() {
                JournalChange::Delete(id)
            } else {
                JournalChange::Upsert(HistoricalEntry {
                    id,
                    entry: read_entry(row)?,
                })
            });
        }
        if changes.is_empty() {
            return Ok(JournalRead::Reset);
        }
    }

    Ok(JournalRead::Page(JournalPage {
        mark,
        next,
        highwater,
        changes,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_the_journal_and_resets_after_a_gap() {
        let directory = tempfile::tempdir().unwrap();
        let db = crate::activity::open(&directory.path().join("activity.sqlite")).unwrap();
        let before = cursor(&db).unwrap();
        let mark = HistoryMark {
            generation: 0,
            deletions: 0,
        };
        db.execute(
            "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
             INSERT INTO activity_journal(event_id) SELECT i FROM n",
            [i64::try_from(CAPACITY + 2).unwrap()],
        )
        .unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM activity_journal", [], |row| number(
                row, 0
            ))
            .unwrap(),
            CAPACITY
        );
        let highwater = cursor(&db).unwrap();
        assert_eq!(highwater.sequence, CAPACITY + 2);
        assert!(matches!(
            read(&db, before, 2, mark).unwrap(),
            JournalRead::Reset
        ));
        let oldest = JournalCursor {
            sequence: 2,
            ..before
        };
        let JournalRead::Page(page) = read(&db, oldest, 2, mark).unwrap() else {
            panic!("retained range");
        };
        assert_eq!(page.next.sequence, 4);
        assert_eq!(page.highwater, highwater);
        assert!(matches!(
            &page.changes[..],
            [JournalChange::Delete(3), JournalChange::Delete(4)]
        ));
        db.execute("DELETE FROM activity_journal WHERE sequence = 4", [])
            .unwrap();
        assert!(matches!(
            read(&db, oldest, 2, mark).unwrap(),
            JournalRead::Reset
        ));
        let ahead = JournalCursor {
            sequence: highwater.sequence + 1,
            ..highwater
        };
        assert!(matches!(
            read(&db, ahead, 2, mark).unwrap(),
            JournalRead::Reset
        ));
    }
}
