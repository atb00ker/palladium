//! The rules the web forms write (`apps/web/tests/rules/fields.test.ts`), read by the engine.

#![cfg(target_os = "linux")]

use palladium_domain::features::Features;
use palladium_domain::rule::{Rule, render};
use serde_json::Value;

fn fixture() -> Value {
    serde_json::from_str(include_str!("../../web/tests/fixtures/rules.json"))
        .expect("the fixture is valid JSON")
}

#[test]
fn the_engine_accepts_every_rule_the_forms_write() {
    let fixture = fixture();
    for value in fixture["rules"].as_array().expect("rules") {
        let rule: Rule = serde_json::from_value(value.clone())
            .unwrap_or_else(|error| panic!("{value}: {error}"));
        render(std::slice::from_ref(&rule)).unwrap_or_else(|error| panic!("{value}: {error}"));
        assert_eq!(serde_json::to_value(&rule).expect("a rule is JSON"), *value);
    }
}

#[test]
fn the_window_knows_every_kernel_feature() {
    let known: Vec<String> =
        serde_json::from_value(fixture()["categories"].clone()).expect("categories");
    for coverage in Features::default().coverage() {
        assert!(
            known.iter().any(|name| name == coverage.category),
            "{coverage:?}"
        );
    }
}
