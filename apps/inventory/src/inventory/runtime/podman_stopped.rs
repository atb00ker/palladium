#[cfg(test)]
use palladium_firewall_inventory::{binding_matches, verify_native_row, verify_version};
#[cfg(test)]
mod tests;

#[test]
#[ignore = "requires root in the disposable offline QEMU Podman inventory fixture"]
fn stock_native_list_matches_protected_binding() {
    tests::check_stock_response();
}

#[test]
#[ignore = "requires root in the disposable offline QEMU Podman inventory fixture"]
fn owner_local_inspect_matches_protected_binding() {
    tests::check_owner_local_inspect();
}
