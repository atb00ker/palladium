//! Installed live handoff. Release State before each exchange with the worker.
mod resume;
mod trial;

use std::fs;
use std::io;
use std::sync::{Arc, MutexGuard};
use std::time::Instant;

use palladium_firewall::contract::v2::ErrorCode;
use serde::{Deserialize, Serialize};

use crate::api::inventory::installed_pause::live::trial::Trial;
use crate::api::inventory::installed_pause::peer::Connection;
use crate::api::inventory::installed_pause::supervisor::Supervisor;
use crate::api::inventory::installed_pause::{
    BOOT, Mode, Probe, invalid, refused, remaining, token,
};
use crate::api::inventory::tests::pause::wire::{Request, SourceSet};
use crate::api::inventory::{
    Binding, Coverage, Endpoint, Frame, Inventory, Reason, Runtime, Stream, View, WATCH_DEADLINE,
};
use crate::sessions::new_token;
use crate::state::{Enforcer, Shared, State};

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Message {
    LiveReady {
        boot: String,
        watcher: String,
        frame: Frame,
    },
    Released {
        echo: Request,
    },
    Evidence {
        echo: Request,
        frame: Frame,
    },
    Resumed {
        echo: Request,
        descriptor: i32,
        frame: Frame,
    },
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Outgoing<'a> {
    Release { request: &'a Request },
    Resume { request: &'a Request },
}

fn send(connection: &Connection, value: &impl Serialize, deadline: Instant) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    if bytes.len() > 64 * 1024 {
        return Err(invalid("private live handoff request exceeded its bound"));
    }
    connection.send(&bytes, deadline)
}

fn release(connection: &mut Connection, request: &Request, deadline: Instant) -> io::Result<()> {
    send(connection, &Outgoing::Release { request }, deadline)?;
    let Message::Released { echo } = serde_json::from_slice(&connection.receive(deadline)?)? else {
        return Err(invalid("expected installed live worker release echo"));
    };
    if echo != *request {
        return Err(refused(
            "installed live worker acknowledged a different release",
        ));
    }
    Ok(())
}

fn receive_evidence(
    connection: &mut Connection,
    request: &Request,
    deadline: Instant,
) -> io::Result<Frame> {
    send(connection, request, deadline)?;
    let Message::Evidence { echo, frame } = serde_json::from_slice(&connection.receive(deadline)?)?
    else {
        return Err(invalid("expected installed live worker offline evidence"));
    };
    if echo != *request {
        return Err(refused(
            "installed live worker evidence did not match the offline challenge",
        ));
    }
    Ok(frame)
}

impl Probe {
    pub(super) fn verify_live<E: Enforcer>(self, shared: &Shared<E>) -> io::Result<()> {
        let deadline = self.deadline;
        let mut connection = Connection::connect(deadline)?;
        let Message::LiveReady {
            boot,
            watcher,
            frame,
        } = serde_json::from_slice(&connection.receive(deadline)?)?
        else {
            return Err(invalid("expected authenticated live worker baseline"));
        };
        token(&watcher)?;
        if boot != self.boot {
            return Err(refused("live worker boot changed"));
        }
        let worker = connection.worker(self.lease.owner, self.mode, deadline)?;
        let recheck = |connection: &Connection| -> io::Result<()> {
            worker.check(connection, deadline)?;
            if self.lease.current()? != self.held || fs::read_to_string(BOOT)?.trim() != self.boot {
                return Err(refused("installed live fixture lease or boot changed"));
            }
            remaining(deadline)?;
            Ok(())
        };
        recheck(&connection)?;
        self.lease.require_contention()?;
        let mut request = Request {
            version: 1,
            boot,
            watcher,
            owner: self.lease.owner,
            sources: self.lease.sources.clone(),
            held: self.held.clone(),
            flushed: 1,
            nonce: token(&new_token()?)?,
        };
        let mut exchange = LiveExchange::install(shared, &request, frame, deadline)?;
        if matches!(self.mode, Mode::Trial | Mode::Acknowledgment | Mode::Resume) {
            recheck(&connection)?;
            exchange.stage(shared)?;
            recheck(&connection)?;
            self.lease.require_contention()?;
        }
        let supervisor = matches!(self.mode, Mode::Acknowledgment | Mode::Resume)
            .then(|| Supervisor::contend(&request, self.mode, deadline))
            .transpose()?;
        if supervisor.is_some() {
            recheck(&connection)?;
            self.lease.require_contention()?;
        }
        release(&mut connection, &request, deadline)?;
        recheck(&connection)?;
        let next_nonce = token(&new_token()?)?;
        if next_nonce == [0; 16] || next_nonce == request.nonce {
            return Err(invalid("offline challenge nonce was not fresh"));
        }
        request.nonce = next_nonce;
        let writer = match supervisor {
            Some(supervisor) => Some(supervisor.acquire(&request)?),
            None => {
                self.lease.acquire_after_release(deadline)?;
                None
            }
        };
        let fenced = |connection: &Connection| -> io::Result<()> {
            recheck(connection)?;
            if let Some(writer) = &writer {
                writer.check()?;
            }
            Ok(())
        };
        fenced(&connection)?;
        let frame = receive_evidence(&mut connection, &request, deadline)?;
        fenced(&connection)?;
        let offline = exchange.install_offline(shared, &request, frame)?;
        fenced(&connection)?;
        if let Some(current) = &writer {
            drop(exchange.check_offline(shared, &offline)?);
            let ack = current.acknowledge(&offline.report.source_revision)?;
            fenced(&connection)?;
            if self.mode == Mode::Resume {
                let writer = writer.ok_or_else(|| refused("missing resume supervisor"))?;
                let released = writer.advance(ack, |expected| {
                    self.check_generation(&worker, &connection, expected)?;
                    let state = exchange.check_offline(shared, &offline)?;
                    exchange.restored(&state)?;
                    Ok(())
                })?;
                return exchange.resume(shared, &offline, self, worker, connection, released);
            }
        }
        exchange.finish(shared, &offline)?;
        // The worker has no resume path. Close before dropping the exclusive FD.
        drop(connection);
        if let Some(writer) = writer {
            writer.finish()?;
        }
        drop(self);
        Ok(())
    }
}

fn same_fresh_view(observed: &View, expected: &View) -> bool {
    Arc::ptr_eq(&observed.watcher, &expected.watcher)
        && Arc::ptr_eq(&observed.report, &expected.report)
        && observed.seen == expected.seen
        && observed.seen.elapsed() <= WATCH_DEADLINE
}

struct LiveExchange {
    stream: Stream,
    baseline: View,
    binding: Binding,
    trial: Option<Trial>,
    deadline: Instant,
}

impl LiveExchange {
    fn install<E: Enforcer>(
        shared: &Shared<E>,
        request: &Request,
        frame: Frame,
        deadline: Instant,
    ) -> io::Result<Self> {
        remaining(deadline)?;
        let [SourceSet { instance, targets }] = request.sources.as_slice() else {
            return Err(invalid("live fixture requires exactly one source"));
        };
        let [target] = targets.as_slice() else {
            return Err(invalid("live fixture requires exactly one target"));
        };
        if request.version != 1
            || request.flushed != 1
            || request.owner == 0
            || request.nonce == [0; 16]
        {
            return Err(invalid("invalid live worker challenge scope"));
        }
        let mut stream = Stream::new(request.watcher.clone());
        let baseline = stream.ingest(frame, Instant::now())?;
        let report = &baseline.report;
        let [row] = report.workloads.as_slice() else {
            return Err(refused("live fixture did not report one running target"));
        };
        if report.endpoints.len() != 1
            || !matches!(report.endpoints.get(instance), Some(Endpoint::Online))
            || row.target.id != *target
            || row.instance != *instance
            || row.owner_uid != request.owner
            || row.runtime != Runtime::Podman
            || row.display_name != "pd137-watch-pause"
            || !matches!(
                (row.coverage, row.reason),
                (Coverage::Unsupported, Reason::FirstPacketUnverified)
            )
        {
            return Err(refused(
                "live worker did not report the exact unsupported Podman target",
            ));
        }
        let incarnation = row
            .public_incarnation
            .as_deref()
            .ok_or_else(|| refused("missing live incarnation"))?;
        let state = shared
            .try_lock()
            .map_err(|_| refused("installed State is unavailable"))?;
        if state.fixture_has_pending_change() {
            return Err(refused(
                "installed State already has pending or recovering work",
            ));
        }
        remaining(deadline)?;
        {
            let mut current = state
                .inventory
                .0
                .try_lock()
                .map_err(|_| refused("installed inventory is unavailable"))?;
            if current.is_some() {
                return Err(refused("installed State already has inventory"));
            }
            *current = Some(baseline.clone());
        }
        let installed = state
            .inventory
            .snapshot()
            .filter(|view| same_fresh_view(view, &baseline))
            .ok_or_else(|| refused("installed live inventory is missing or stale"))?;
        let binding = installed
            .bind(&row.target, Some(incarnation))
            .map_err(|_| refused("installed live target was not bindable"))?;
        if !Binding::current(std::slice::from_ref(&binding), &state.inventory) {
            return Err(refused("installed live binding is not current"));
        }
        Ok(Self {
            stream,
            baseline,
            binding,
            trial: None,
            deadline,
        })
    }

    fn stage<E: Enforcer>(&mut self, shared: &Shared<E>) -> io::Result<()> {
        let mut state = shared
            .try_lock()
            .map_err(|_| refused("installed State is unavailable"))?;
        remaining(self.deadline)?;
        if !state
            .inventory
            .snapshot()
            .is_some_and(|view| same_fresh_view(&view, &self.baseline))
        {
            return Err(refused("live inventory changed before the trial"));
        }
        self.trial = Some(Trial::stage(&mut state, &self.binding)?);
        remaining(self.deadline).map(|_| ())
    }

    fn install_offline<E: Enforcer>(
        &mut self,
        shared: &Shared<E>,
        request: &Request,
        frame: Frame,
    ) -> io::Result<View> {
        if !matches!(&frame, Frame::Snapshot { report, .. }
            if report.endpoints.len() == 1 && report.workloads.len() == 1)
            || !request.matches(&frame, 2)
        {
            return Err(refused(
                "offline evidence did not match the exact target set",
            ));
        }
        let mut state = shared
            .try_lock()
            .map_err(|_| refused("installed State is unavailable"))?;
        remaining(self.deadline)?;
        if let Some(trial) = &self.trial {
            trial.check(&state, &self.binding, true)?;
        } else if state.fixture_has_pending_change() {
            return Err(refused("installed State has pending or recovering work"));
        }
        let offline = {
            let mut current = state
                .inventory
                .0
                .try_lock()
                .map_err(|_| refused("installed inventory is unavailable"))?;
            if !current
                .as_ref()
                .is_some_and(|view| same_fresh_view(view, &self.baseline))
            {
                return Err(refused(
                    "installed live inventory changed before offline evidence",
                ));
            }
            let offline = self.stream.ingest(frame, Instant::now())?;
            if !Arc::ptr_eq(&offline.watcher, &self.baseline.watcher)
                || offline.report.source_revision == self.baseline.report.source_revision
                || Arc::ptr_eq(&offline.report, &self.baseline.report)
            {
                return Err(refused("offline evidence did not refresh the same watcher"));
            }
            *current = Some(offline.clone());
            offline
        };
        self.require_invalidated(&state.inventory, &offline)?;
        if let Some(trial) = &self.trial {
            trial.check(&state, &self.binding, false)?;
        }
        // expire() may consult inventory. The Inventory lock is already released.
        state.expire();
        if state.fixture_has_pending_change() {
            return Err(refused(
                "installed State retained pending or recovering work",
            ));
        }
        if let Some(trial) = &mut self.trial {
            trial.verify_rollback(&mut state)?;
        }
        remaining(self.deadline)?;
        Ok(offline)
    }

    fn require_invalidated(&self, inventory: &Inventory, expected: &View) -> io::Result<()> {
        let view = inventory
            .snapshot()
            .ok_or_else(|| refused("offline inventory is missing or stale"))?;
        let target = &self.binding.target;
        if !same_fresh_view(&view, expected)
            || Binding::current(std::slice::from_ref(&self.binding), inventory)
            || !view
                .bind(target, self.binding.incarnation.as_deref())
                .is_err_and(|error| error.code == ErrorCode::StaleTarget)
            || !view
                .bind(target, None)
                .is_err_and(|error| error.code == ErrorCode::StaleTarget)
        {
            return Err(refused(
                "installed offline inventory did not invalidate the live binding",
            ));
        }
        Ok(())
    }

    fn check_offline<'a, E: Enforcer>(
        &self,
        shared: &'a Shared<E>,
        offline: &View,
    ) -> io::Result<MutexGuard<'a, State<E>>> {
        let state = shared
            .try_lock()
            .map_err(|_| refused("installed State is unavailable"))?;
        remaining(self.deadline)?;
        if state.fixture_has_pending_change() {
            return Err(refused(
                "installed State has pending or recovering work at close",
            ));
        }
        self.require_invalidated(&state.inventory, offline)?;
        Ok(state)
    }

    fn finish<E: Enforcer>(self, shared: &Shared<E>, offline: &View) -> io::Result<()> {
        let state = self.check_offline(shared, offline)?;
        let mut current = state
            .inventory
            .0
            .try_lock()
            .map_err(|_| refused("installed inventory is unavailable"))?;
        if !current
            .as_ref()
            .is_some_and(|view| same_fresh_view(view, offline))
        {
            return Err(refused("installed offline inventory changed before close"));
        }
        remaining(self.deadline)?;
        *current = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    mod resume;

    use super::*;

    use std::sync::Mutex;
    use std::time::Duration;

    use serde_json::json;

    use crate::api::inventory::tests::pause::wire::Held;
    use crate::state::tests::{flush_test_activity, open};

    fn request() -> Request {
        Request {
            version: 1,
            boot: "boot".into(),
            watcher: "watcher".into(),
            owner: 1201,
            sources: vec![SourceSet {
                instance: "live".into(),
                targets: vec!["a".repeat(64)],
            }],
            held: Held {
                directory: (1, 2),
                lock: (1, 3),
                marker: (1, 4),
                generation: 1,
            },
            flushed: 1,
            nonce: [1; 16],
        }
    }

    fn snapshot(live: bool, revision: &str, target: &str) -> Frame {
        serde_json::from_value(json!({
            "version": 1,
            "kind": "snapshot",
            "sequence": if live { 1 } else { 2 },
            "report": {
                "revision": revision.repeat(64),
                "endpoints": {"live": if live { "online" } else { "offline" }},
                "workloads": [{
                    "target": {"kind": "container", "id": target.repeat(64)},
                    "display_name": "pd137-watch-pause", "instance": "live", "runtime": "podman", "owner_uid": 1201,
                    "incarnation": live.then(|| "b".repeat(64)),
                    "coverage": if live { "unsupported" } else { "offline" },
                    "reason": if live { "first_packet_unverified" } else { "runtime_offline" }
                }]
            }
        })).unwrap()
    }

    #[test]
    fn installs_the_live_binding_then_proves_invalidation_before_cleanup() {
        let temp = tempfile::tempdir().unwrap();
        let shared = Arc::new(Mutex::new(open(temp.path())));
        let saved = shared.try_lock().unwrap().api_export();
        let request = request();
        let mut exchange = LiveExchange::install(
            &shared,
            &request,
            snapshot(true, "c", "a"),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        assert!(Binding::current(
            std::slice::from_ref(&exchange.binding),
            &shared.try_lock().unwrap().inventory
        ));
        let offline = exchange
            .install_offline(&shared, &request, snapshot(false, "d", "a"))
            .unwrap();
        {
            let state = shared.try_lock().unwrap();
            assert!(same_fresh_view(
                &state.inventory.snapshot().unwrap(),
                &offline
            ));
            assert!(!Binding::current(
                std::slice::from_ref(&exchange.binding),
                &state.inventory
            ));
            assert!(!state.fixture_has_pending_change());
        }
        exchange.finish(&shared, &offline).unwrap();
        let state = shared.try_lock().unwrap();
        assert!(state.inventory.snapshot().is_none());
        assert_eq!(state.api_export(), saved);
        flush_test_activity(&state);
    }

    #[test]
    fn rolls_back_owned_trial() {
        for fail in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let shared = Arc::new(Mutex::new(open(temp.path())));
            let saved = shared.try_lock().unwrap().api_export();
            let request = request();
            let mut exchange = LiveExchange::install(
                &shared,
                &request,
                snapshot(true, "c", "a"),
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap();
            exchange.stage(&shared).unwrap();
            let trial = exchange.trial.take().unwrap();
            assert!(
                exchange
                    .install_offline(&shared, &request, snapshot(false, "d", "a"))
                    .is_err()
            );
            assert!(same_fresh_view(
                &shared.try_lock().unwrap().inventory.snapshot().unwrap(),
                &exchange.baseline
            ));
            exchange.trial = Some(trial);
            if fail {
                shared.try_lock().unwrap().enforcer.reject_apps = Some(0);
            }
            let result = exchange.install_offline(&shared, &request, snapshot(false, "d", "a"));
            if fail {
                assert!(result.is_err());
                let mut state = shared.try_lock().unwrap();
                assert!(state.fixture_has_pending_change());
                let status = state.api_status();
                assert_eq!(status["reason"], "policy_recovery_failed");
                assert_eq!(status["pending"]["confirmable"], false);
                assert_eq!(state.api_export(), saved);
                state.enforcer.reject_apps = None;
                state.expire();
                exchange
                    .trial
                    .as_mut()
                    .unwrap()
                    .verify_rollback(&mut state)
                    .unwrap();
            } else {
                exchange.finish(&shared, &result.unwrap()).unwrap();
            }
            let state = shared.try_lock().unwrap();
            assert!(!state.fixture_has_pending_change());
            assert_eq!(state.api_export(), saved);
            assert!(!temp.path().join("firewall.json").exists());
            flush_test_activity(&state);
        }
    }

    #[test]
    fn rejects_wrong_targets_stale_reports_and_a_replaced_current_view() {
        let temp = tempfile::tempdir().unwrap();
        let shared = Arc::new(Mutex::new(open(temp.path())));
        let request = request();
        let deadline = Instant::now() + Duration::from_secs(5);
        assert!(
            LiveExchange::install(&shared, &request, snapshot(true, "c", "e"), deadline,).is_err()
        );
        assert!(shared.try_lock().unwrap().inventory.snapshot().is_none());
        let mut exchange =
            LiveExchange::install(&shared, &request, snapshot(true, "c", "a"), deadline).unwrap();
        assert!(
            exchange
                .install_offline(&shared, &request, snapshot(false, "d", "e"))
                .is_err()
        );
        let mut extra = snapshot(false, "d", "a");
        if let Frame::Snapshot { report, .. } = &mut extra {
            report
                .endpoints
                .insert("unconfigured".into(), Endpoint::Offline);
        }
        assert!(exchange.install_offline(&shared, &request, extra).is_err());
        assert!(
            exchange
                .install_offline(&shared, &request, snapshot(false, "c", "a"))
                .is_err()
        );
        let mut replaced = exchange.baseline.clone();
        replaced.seen -= Duration::from_millis(1);
        *shared.try_lock().unwrap().inventory.lock() = Some(replaced.clone());
        assert!(
            exchange
                .install_offline(&shared, &request, snapshot(false, "d", "a"))
                .is_err()
        );
        let state = shared.try_lock().unwrap();
        assert!(same_fresh_view(
            &state.inventory.snapshot().unwrap(),
            &replaced
        ));
        flush_test_activity(&state);
    }
}
