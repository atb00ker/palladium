//! Install one cold snapshot while the original worker holds the new shared lease.
use std::fs;
use std::io;
use std::sync::Arc;
use std::time::Instant;

use palladium_firewall::contract::v2::ErrorCode;

use crate::api::inventory::installed_pause::live::{
    LiveExchange, Message, Outgoing, same_fresh_view, send,
};
use crate::api::inventory::installed_pause::peer::{Connection, Worker};
use crate::api::inventory::installed_pause::supervisor::Released;
use crate::api::inventory::installed_pause::{BOOT, Probe, invalid, refused, remaining};
use crate::api::inventory::tests::pause::wire::Held;
use crate::api::inventory::{Binding, Coverage, Endpoint, Frame, Reason, View};
use crate::state::{Enforcer, Shared, State};

impl Probe {
    pub(super) fn check_generation(
        &self,
        worker: &Worker,
        connection: &Connection,
        expected: &Held,
    ) -> io::Result<()> {
        worker.check(connection, self.deadline)?;
        if self.lease.current()? != *expected || fs::read_to_string(BOOT)?.trim() != self.boot {
            return Err(refused("resume fixture lease, config or boot changed"));
        }
        remaining(self.deadline).map(|_| ())
    }
}

impl LiveExchange {
    pub(super) fn resume<E: Enforcer>(
        mut self,
        shared: &Shared<E>,
        offline: &View,
        probe: Probe,
        worker: Worker,
        mut connection: Connection,
        released: Released,
    ) -> io::Result<()> {
        let request = &released.request;
        let check = |connection: &Connection, descriptor: i32| {
            released.check()?;
            probe.check_generation(&worker, connection, &request.held)?;
            worker.shared(descriptor, request.held.lock)?;
            probe.lease.require_contention()?;
            released.check()
        };
        {
            let state = self.check_offline(shared, offline)?;
            self.restored(&state)?;
        }
        released.check()?;
        send(&connection, &Outgoing::Resume { request }, self.deadline)?;
        let Message::Resumed {
            echo,
            descriptor,
            frame,
        } = serde_json::from_slice(&connection.receive(self.deadline)?)?
        else {
            return Err(invalid("expected a resumed worker snapshot"));
        };
        if echo != *request {
            return Err(refused("worker did not echo the release scope"));
        }
        check(&connection, descriptor)?;
        let fresh = self.install_resumed(shared, offline, frame)?;
        check(&connection, descriptor)?;
        self.finish_resumed(shared, &fresh)?;
        check(&connection, descriptor)?;
        drop(connection);
        released.finish()
    }

    pub(super) fn restored<E: Enforcer>(&self, state: &State<E>) -> io::Result<()> {
        self.trial
            .as_ref()
            .ok_or_else(|| refused("missing rolled back trial"))?
            .restored(state)
    }

    pub(super) fn install_resumed<E: Enforcer>(
        &mut self,
        shared: &Shared<E>,
        offline: &View,
        frame: Frame,
    ) -> io::Result<View> {
        let state = self.check_offline(shared, offline)?;
        self.restored(&state)?;
        let Frame::Snapshot { sequence: 3, .. } = &frame else {
            return Err(invalid("resume requires a sequence 3 snapshot"));
        };
        let fresh = self.stream.ingest(frame, Instant::now())?;
        let report = &fresh.report;
        let [before] = self.baseline.report.workloads.as_slice() else {
            return Err(invalid("missing live baseline"));
        };
        let [after] = report.workloads.as_slice() else {
            return Err(invalid("expected a single resumed container"));
        };
        if !Arc::ptr_eq(&fresh.watcher, &offline.watcher)
            || report.source_revision == offline.report.source_revision
            || report.source_revision == self.baseline.report.source_revision
            || report.endpoints.len() != 1
            || !matches!(
                report.endpoints.get(&before.instance),
                Some(Endpoint::Online)
            )
            || after.instance != before.instance
            || after.target != before.target
            || after.owner_uid != before.owner_uid
            || after.runtime != before.runtime
            || after.display_name != before.display_name
            || !matches!(
                (after.coverage, after.reason),
                (Coverage::Unsupported, Reason::FirstPacketUnverified)
            )
            || after.incarnation.is_none()
            || after.incarnation == before.incarnation
            || after.observed_since != Some(3)
        {
            return Err(refused(
                "resumed snapshot did not start a new incarnation for the original target",
            ));
        }
        {
            let mut current = state
                .inventory
                .0
                .try_lock()
                .map_err(|_| refused("inventory is unavailable"))?;
            if !current
                .as_ref()
                .is_some_and(|view| same_fresh_view(view, offline))
            {
                return Err(refused("the pinned offline view changed before resume"));
            }
            remaining(self.deadline)?;
            *current = Some(fresh.clone());
        }
        self.check_resumed(&state, &fresh)?;
        Ok(fresh)
    }

    fn check_resumed<E: Enforcer>(&self, state: &State<E>, fresh: &View) -> io::Result<()> {
        self.restored(state)?;
        let current = state
            .inventory
            .snapshot()
            .filter(|view| same_fresh_view(view, fresh))
            .ok_or_else(|| refused("resumed inventory is missing or stale"))?;
        let incarnation = current.report.workloads[0]
            .public_incarnation
            .as_deref()
            .ok_or_else(|| refused("missing resumed incarnation"))?;
        let target = &self.binding.target;
        let new = current
            .bind(target, Some(incarnation))
            .map_err(|_| refused("new binding is not eligible"))?;
        if !Binding::current(std::slice::from_ref(&new), &state.inventory)
            || Binding::current(std::slice::from_ref(&self.binding), &state.inventory)
            || [self.binding.incarnation.as_deref(), None]
                .into_iter()
                .any(|old| {
                    !current
                        .bind(target, old)
                        .is_err_and(|error| error.code == ErrorCode::StaleTarget)
                })
        {
            return Err(refused("resumed binding did not fence the old incarnation"));
        }
        remaining(self.deadline).map(|_| ())
    }

    pub(super) fn finish_resumed<E: Enforcer>(
        self,
        shared: &Shared<E>,
        fresh: &View,
    ) -> io::Result<()> {
        let state = shared
            .try_lock()
            .map_err(|_| refused("installed State is unavailable"))?;
        self.check_resumed(&state, fresh)?;
        let mut current = state
            .inventory
            .0
            .try_lock()
            .map_err(|_| refused("inventory is unavailable"))?;
        if !current
            .as_ref()
            .is_some_and(|view| same_fresh_view(view, fresh))
        {
            return Err(refused("resumed snapshot changed before close"));
        }
        remaining(self.deadline)?;
        *current = None;
        Ok(())
    }
}
