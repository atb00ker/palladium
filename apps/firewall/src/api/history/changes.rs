use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use palladium_firewall::contract::ActivityFilter;
use palladium_firewall::contract::v2;
use serde_json::json;

use crate::activity::{Activity, JournalChange, JournalCursor, JournalRead, JournalSnapshot};
use crate::sessions::{Principal, new_token};

use crate::api::history::{Access, RenderedPage, generation, project, reset, unavailable};

const MAX_VIEWS: usize = 32;
const MAX_VISIBLE_IDS: usize = 32_768;
const LIFETIME: Duration = Duration::from_secs(3600);

struct View {
    owner: Principal,
    session: String,
    destinations: bool,
    filter: ActivityFilter,
    expires: Instant,
    generation: u64,
    start: JournalCursor,
    issued: u64,
    visible: BTreeSet<u64>,
}

#[derive(Default)]
pub(super) struct Changes {
    views: BTreeMap<String, View>,
    ids: usize,
}

impl Changes {
    pub(super) fn open(
        &mut self,
        snapshot: &JournalSnapshot,
        access: &Access<'_>,
        now: Instant,
    ) -> Result<String, v2::Error> {
        let visible: BTreeSet<_> = snapshot.history.rows.iter().map(|row| row.id).collect();
        if visible.len() > MAX_VISIBLE_IDS {
            return Err(unavailable(
                "Cannot allocate an Activity change cursor.".into(),
            ));
        }
        let id = new_token().map_err(|error| unavailable(error.to_string()))?;
        if self.views.contains_key(&id) {
            return Err(unavailable(
                "Cannot allocate an Activity change cursor.".into(),
            ));
        }
        while self.views.len() >= MAX_VIEWS || self.ids + visible.len() > MAX_VISIBLE_IDS {
            let oldest = self
                .views
                .iter()
                .min_by_key(|(_, view)| view.expires)
                .map(|(key, _)| key.clone())
                .ok_or_else(reset)?;
            self.remove(&oldest);
        }
        self.ids += visible.len();
        self.views.insert(
            id.clone(),
            View {
                owner: access.owner,
                session: access.session.to_owned(),
                destinations: access.destinations,
                filter: access.filter.clone(),
                expires: now + LIFETIME,
                generation: snapshot.history.mark.generation,
                start: snapshot.cursor,
                issued: snapshot.cursor.sequence,
                visible,
            },
        );
        Ok(cursor(&id, snapshot.cursor.sequence))
    }

    pub(super) fn read(
        &mut self,
        activity: &Activity,
        epoch: &str,
        access: &Access<'_>,
        encoded: &str,
        limit: u16,
    ) -> Result<RenderedPage, v2::Error> {
        let (id, sequence) = encoded.split_once(':').ok_or_else(reset)?;
        let sequence = sequence.parse::<u64>().map_err(|_| reset())?;
        let view = self.views.get_mut(id).ok_or_else(reset)?;
        if view.owner != access.owner
            || view.session != access.session
            || view.destinations != access.destinations
            || sequence < view.start.sequence
            || sequence > view.issued
            || view.expires <= Instant::now()
        {
            return Err(reset());
        }
        let after = JournalCursor {
            sequence,
            ..view.start
        };
        let page = match activity.journal_page(after, limit).map_err(unavailable)? {
            JournalRead::Page(page) => page,
            JournalRead::Reset => {
                self.remove(id);
                return Err(reset());
            }
        };
        let mut upserts = Vec::new();
        let mut deleted = Vec::new();
        for change in page.changes {
            let id = match change {
                JournalChange::Upsert(row) if row.matches(&view.filter, view.destinations) => {
                    if !view.visible.contains(&row.id) {
                        if self.ids == MAX_VISIBLE_IDS {
                            self.remove(id);
                            return Err(reset());
                        }
                        view.visible.insert(row.id);
                        self.ids += 1;
                    }
                    upserts.push(project(&row, view.destinations));
                    continue;
                }
                JournalChange::Upsert(row) => row.id,
                JournalChange::Delete(id) => id,
            };
            // Keep visibility until the view expires so retrying the same cursor can
            // still report a tombstone after a lost response.
            if view.visible.contains(&id) {
                deleted.push(id.to_string());
            }
        }
        view.issued = view.issued.max(page.next.sequence);
        Ok(RenderedPage {
            mark: page.mark,
            result: json!({
                "generation": generation(epoch, page.mark.generation),
                "upserts": upserts,
                "deleted": deleted,
                "changes_cursor": cursor(id, page.next.sequence),
                "has_more": page.next.sequence < page.highwater.sequence,
            }),
        })
    }

    fn remove(&mut self, id: &str) {
        if let Some(view) = self.views.remove(id) {
            self.ids -= view.visible.len();
        }
    }

    pub(super) fn prune(
        &mut self,
        now: Instant,
        generation: Option<u64>,
        authorized: impl Fn(&str, Principal) -> bool,
    ) {
        self.views.retain(|_, view| {
            let keep = view.expires > now
                && Some(view.generation) == generation
                && authorized(&view.session, view.owner);
            if !keep {
                self.ids -= view.visible.len();
            }
            keep
        });
    }

    pub(super) fn end_session(&mut self, token: &str) {
        self.views.retain(|_, view| {
            let keep = view.session != token;
            if !keep {
                self.ids -= view.visible.len();
            }
            keep
        });
    }

    pub(super) fn is_empty(&self) -> bool {
        self.views.is_empty()
    }
}

fn cursor(id: &str, sequence: u64) -> String {
    format!("{id}:{sequence}")
}
