# Releasing

Only the owner releases. A tag builds and tests everything and leaves a **draft** on the [releases page](https://github.com/atb00ker/palladium/releases). Nothing is public until someone publishes the draft.

1. Set the same version in `Cargo.toml`, `package.json`, `apps/web/package.json`, `apps/dca/package.json` and `apps/dca/tauri.conf.json`. Run `cargo check` to update `Cargo.lock`, then merge.
2. To rehearse, start the [Release workflow](https://github.com/atb00ker/palladium/actions/workflows/release.yml) by hand on `main`. It does everything except the draft and attaches the files as `release`.
3. Tag the commit on `main` and push the tag.

   ```sh
   git tag v0.1.0
   git push origin v0.1.0
   ```

4. Compare the version and commit in `manifest.json` with the tag you pushed. Confirm that the tag still points to that commit, then review the notes and publish the draft.

The workflow stops when the tag and version files differ, when the tag is outside `main` history or when the tag already has a release or draft. Before drafting, it checks that `manifest.json` names the commit built by the workflow and that the current tag still resolves to that commit. To try a tag again, delete the draft first.

The repository owner configures required checks for `main`, prevents updates and deletions of `v*` tags, and enables Dependabot alerts and security updates in GitHub settings.

## What a Release Holds

| File | For |
| --- | --- |
| `palladium_*.deb`, `palladium-*.rpm` | The window, the root helper and `palladiumctl` |
| `palladium-*.AppImage`, `palladium-*.flatpak` | The window alone |
| `palladium-helper*.deb`, `palladium-helper*.rpm` | The root helper and `palladiumctl` for the AppImage and the Flatpak |
| `manifest.json` | Version, commit, and for each package its content, needs, size and SHA-256 |
| `LICENSE`, `THIRD-PARTY-LICENSES` | The license of Palladium and of what is built into it. The packages contain both |
| `SHA256SUMS` | Checksums of all of the above |

The checksums show that a download is complete and is what the workflow built. The packages are not signed.

## The AppImage Tools

Tauri would download the tools for the AppImage without a checksum, and one of them becomes the start of the finished file. [`appimage-tools.sh`](../apps/dca/packaging/appimage-tools.sh) downloads fixed versions with checksums instead. The build fails when an update of `@tauri-apps/cli` wants a tool that is not in that list.
