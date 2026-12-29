fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        // Keep the Windows permission manifest outside Linux's default search path.
        println!("cargo:rerun-if-changed=acl/windows.toml");
        let manifest = tauri_build::AppManifest::new().permissions_path_pattern("acl/windows.toml");
        let windows = tauri_build::WindowsAttributes::new()
            .app_manifest(include_str!("windows-app-manifest.xml"));
        let attributes = tauri_build::Attributes::new()
            .app_manifest(manifest)
            .windows_attributes(windows);
        tauri_build::try_build(attributes).expect("build the Windows Tauri app");
    } else {
        tauri_build::build();
    }
}
