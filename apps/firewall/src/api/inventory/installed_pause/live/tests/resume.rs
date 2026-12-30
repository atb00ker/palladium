use super::*;

#[test]
fn only_the_exact_offline_view_can_be_replaced_by_a_new_incarnation() {
    for case in [
        "success",
        "wrong sequence",
        "old revision",
        "old incarnation",
        "wrong target",
        "unknown current",
        "replaced current",
        "stale current",
    ] {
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
        let offline = exchange
            .install_offline(&shared, &request, snapshot(false, "d", "a"))
            .unwrap();
        let mut candidate = snapshot(true, "e", "a");
        let Frame::Snapshot {
            sequence, report, ..
        } = &mut candidate
        else {
            unreachable!()
        };
        *sequence = 3;
        report.workloads[0].incarnation = Some("f".repeat(64));
        let mut expected = Some(offline.clone());
        match case {
            "wrong sequence" => *sequence = 4,
            "old revision" => report.revision = "c".repeat(64),
            "old incarnation" => report.workloads[0].incarnation = Some("b".repeat(64)),
            "wrong target" => report.workloads[0].target.id = "9".repeat(64),
            "unknown current" => expected = None,
            "replaced current" => expected.as_mut().unwrap().seen -= Duration::from_millis(1),
            "stale current" => expected.as_mut().unwrap().seen -= WATCH_DEADLINE,
            "success" => (),
            _ => unreachable!(),
        }
        *shared.try_lock().unwrap().inventory.lock() = expected.clone();
        let result = exchange.install_resumed(&shared, &offline, candidate);
        if case == "success" {
            let fresh = result.unwrap();
            assert!(Arc::ptr_eq(&fresh.watcher, &offline.watcher));
            let new = fresh
                .bind(
                    &exchange.binding.target,
                    Some(&format!("watcher:{}", "f".repeat(64))),
                )
                .unwrap();
            assert_eq!(new.eligible_since, 3);
            assert!(!Binding::current(
                std::slice::from_ref(&exchange.binding),
                &shared.try_lock().unwrap().inventory
            ));
            assert!(Binding::current(
                &[new],
                &shared.try_lock().unwrap().inventory
            ));
            exchange.finish_resumed(&shared, &fresh).unwrap();
            assert!(shared.try_lock().unwrap().inventory.snapshot().is_none());
        } else {
            assert!(result.is_err(), "{case}");
            let state = shared.try_lock().unwrap();
            let current = state.inventory.lock();
            assert_eq!(
                current.as_ref().map(|view| view.seen),
                expected.as_ref().map(|view| view.seen)
            );
            if let Some(expected) = &expected {
                assert!(Arc::ptr_eq(
                    &current.as_ref().unwrap().report,
                    &expected.report
                ));
            }
        }
        let state = shared.try_lock().unwrap();
        assert_eq!(state.api_export(), saved);
        assert!(!state.fixture_has_pending_change());
        flush_test_activity(&state);
    }
}
