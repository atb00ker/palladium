//! State half of an already-offline fixture exchange. The caller must keep
//! the authenticated worker and exclusive lease pinned across both checks.
use std::io::BufRead;
use std::sync::Arc;
use std::time::Instant;

use crate::api::inventory::tests::pause::wire::{Awaiting, Request};
use crate::api::inventory::{Frame, Stream, View, WATCH_DEADLINE};
use crate::state::{Enforcer, Shared};

pub(in crate::api::inventory) struct OfflineExchange {
    pub(in crate::api::inventory) stream: Stream,
    pub(in crate::api::inventory) ready: View,
    pub(in crate::api::inventory) evidence: Frame,
    pub(in crate::api::inventory) deadline: Instant,
}

#[derive(PartialEq, Eq)]
pub(in crate::api::inventory) enum Checkpoint {
    BeforeInstall,
    BeforeClose,
}

impl OfflineExchange {
    // The eventual transport supplies bounded input on the checked connection.
    fn read(request: Request, input: &mut impl BufRead, deadline: Instant) -> Option<Self> {
        if Instant::now() >= deadline {
            return None;
        }
        let (awaiting, stream, ready) = Awaiting::begin(request, input)?;
        let evidence = awaiting.evidence(&stream, input)?;
        (Instant::now() < deadline).then_some(Self {
            stream,
            ready,
            evidence,
            deadline,
        })
    }

    pub(in crate::api::inventory) fn check<E: Enforcer>(
        mut self,
        shared: &Shared<E>,
        mut recheck: impl FnMut(Checkpoint, Instant) -> bool,
    ) -> Option<()> {
        {
            let state = shared.try_lock().ok()?;
            if state.fixture_has_pending_change() || state.inventory.0.try_lock().ok()?.is_some() {
                return None;
            }
        }
        if Instant::now() >= self.deadline || !recheck(Checkpoint::BeforeInstall, self.deadline) {
            return None;
        }
        let installed = {
            let mut state = shared.try_lock().ok()?;
            if state.fixture_has_pending_change()
                || Instant::now() >= self.deadline
                || self.ready.seen.elapsed() > WATCH_DEADLINE
            {
                return None;
            }
            let installed = {
                let mut current = state.inventory.0.try_lock().ok()?;
                if current.is_some() {
                    return None;
                }
                *current = Some(self.ready);
                let Ok(evidence) = self.stream.ingest(self.evidence, Instant::now()) else {
                    *current = None;
                    return None;
                };
                *current = Some(evidence.clone());
                evidence
            };
            // No pending change can enter while we hold State. Inventory is
            // unlocked, as in the ordinary expiry path.
            state.expire();
            installed
        };

        let verified =
            Instant::now() < self.deadline && recheck(Checkpoint::BeforeClose, self.deadline);
        let state = shared.try_lock().ok()?;
        let mut current = state.inventory.0.try_lock().ok()?;
        let ours = current.as_ref().is_some_and(|view| {
            Arc::ptr_eq(&view.watcher, &installed.watcher)
                && Arc::ptr_eq(&view.report, &installed.report)
                && view.seen == installed.seen
        });
        if ours {
            *current = None;
        }
        (ours
            && verified
            && !state.fixture_has_pending_change()
            && installed.seen.elapsed() <= WATCH_DEADLINE
            && Instant::now() < self.deadline)
            .then_some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Mutex;
    use std::time::Duration;

    use crate::api::inventory::tests::pause::wire::{FIXTURE, expected};
    use crate::sessions::Principal;
    use crate::state::tests::{flush_test_activity, open};

    #[test]
    fn final_verification_sees_the_installed_snapshot_without_holding_state() {
        let temp = tempfile::tempdir().unwrap();
        let shared = Arc::new(Mutex::new(open(temp.path())));
        let saved = shared.try_lock().unwrap().api_export();
        let deadline = Instant::now() + Duration::from_secs(5);
        let exchange =
            OfflineExchange::read(expected(), &mut FIXTURE.as_bytes(), deadline).unwrap();
        let baseline = exchange.ready.clone();
        let mut checks = 0;
        assert!(
            exchange
                .check(&shared, |point, budget| {
                    assert_eq!(budget, deadline);
                    let state = shared
                        .try_lock()
                        .expect("external verifier does not hold State");
                    assert!(!state.fixture_has_pending_change());
                    let current = state.inventory.snapshot();
                    if point == Checkpoint::BeforeInstall {
                        assert!(current.is_none());
                    } else {
                        let current = current.unwrap();
                        assert!(Arc::ptr_eq(&current.watcher, &baseline.watcher));
                        assert!(!Arc::ptr_eq(&current.report, &baseline.report));
                        assert_eq!(current.revision(), baseline.revision());
                        assert!(current.workloads().all(
                            |row| row["coverage"] == "offline" && row["incarnation"].is_null()
                        ));
                    }
                    checks += 1;
                    true
                })
                .is_some()
        );
        assert_eq!(checks, 2);
        let state = shared.try_lock().unwrap();
        assert!(state.inventory.snapshot().is_none());
        assert_eq!(state.api_export(), saved);
        flush_test_activity(&state);
    }

    #[test]
    fn failed_final_verification_and_replaced_view_do_not_confirm() {
        for replace in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let shared = Arc::new(Mutex::new(open(temp.path())));
            let deadline = Instant::now() + Duration::from_secs(5);
            let exchange =
                OfflineExchange::read(expected(), &mut FIXTURE.as_bytes(), deadline).unwrap();
            assert!(
                exchange
                    .check(&shared, |point, _| {
                        if point == Checkpoint::BeforeInstall {
                            return true;
                        }
                        let state = shared.try_lock().unwrap();
                        let mut current = state.inventory.0.try_lock().unwrap();
                        assert!(current.is_some());
                        if replace {
                            current.as_mut().unwrap().seen -= Duration::from_millis(1);
                        }
                        replace
                    })
                    .is_none()
            );
            let state = shared.try_lock().unwrap();
            assert_eq!(state.inventory.snapshot().is_some(), replace);
            flush_test_activity(&state);
        }
    }

    #[test]
    fn expired_and_pending_checks_stop_before_installation() {
        assert!(
            OfflineExchange::read(expected(), &mut FIXTURE.as_bytes(), Instant::now()).is_none()
        );
        let temp = tempfile::tempdir().unwrap();
        let shared = Arc::new(Mutex::new(open(temp.path())));
        let deadline = Instant::now() + Duration::from_secs(5);
        let exchange =
            OfflineExchange::read(expected(), &mut FIXTURE.as_bytes(), deadline).unwrap();
        let before = {
            let mut state = shared.try_lock().unwrap();
            let before = state.api_export();
            let on = state.api_status()["on"].as_bool().unwrap();
            state
                .api_change(
                    None,
                    Some(!on),
                    "unrelated",
                    Principal {
                        uid: 1302,
                        grant_generation: Some(1),
                    },
                    false,
                    || true,
                )
                .unwrap();
            before
        };
        assert!(
            exchange
                .check(&shared, |_, _| panic!("pending trial reached the verifier"))
                .is_none()
        );
        let state = shared.try_lock().unwrap();
        assert!(state.fixture_has_pending_change());
        assert!(state.inventory.snapshot().is_none());
        assert_eq!(state.api_export(), before);
        flush_test_activity(&state);
    }

    #[test]
    fn existing_view_or_contended_state_prevents_the_fixture_install() {
        let temp = tempfile::tempdir().unwrap();
        let shared = Arc::new(Mutex::new(open(temp.path())));
        let probe = || {
            OfflineExchange::read(
                expected(),
                &mut FIXTURE.as_bytes(),
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap()
        };
        {
            let state = shared.try_lock().unwrap();
            assert!(
                probe()
                    .check(&shared, |_, _| panic!(
                        "contended State reached the verifier"
                    ))
                    .is_none()
            );
            assert!(state.inventory.snapshot().is_none());
            *state.inventory.0.try_lock().unwrap() = Some(probe().ready);
        }
        assert!(
            probe()
                .check(&shared, |_, _| panic!("existing view reached the verifier"))
                .is_none()
        );
        let state = shared.try_lock().unwrap();
        assert!(state.inventory.snapshot().is_some());
        flush_test_activity(&state);
    }
}
