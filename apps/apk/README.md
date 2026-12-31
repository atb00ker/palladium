# Palladium for Android

Palladium runs the firewall on Android 10 and later using Android's VPN
permission. Turn on protection in Palladium, approve the Android prompt, and
add a rule for an app. **VPN Settings** opens Android's controls for
**Always-on VPN** and **Block connections without VPN**. If another VPN takes
over, use **Take Back VPN** to request the VPN slot again. After an explicit
Android force stop, reopen Palladium and turn protection on again.

## Destination coverage

Existing installs and new rule sets start with version 1. Its per-app rules
apply to public internet traffic. Open **Review local access** to see how
current rules would change for example public, private, link-local, VPN and
DNS destinations on Wi-Fi and mobile data. Review the services your applications
need and add their addresses or ranges to allowlists before confirming.
**Apply to local traffic** keeps the original rules on the device. **Review restore**
shows the rollback before restoring that original. Export any version 2 edits
you want to keep before restoring.

Version 2 applies the same per-app rules to IPv4 and IPv6 TCP and UDP sent
through the VPN, including traffic to the LAN. Android can keep on-device
loopback, traffic from other profiles, system or explicitly exempt sockets,
and some scoped multicast or broadcast traffic outside the VPN. The service
cannot control those paths. Android allows one VPN per profile. Palladium
standalone and a separate tailnet VPN cannot occupy the slot together. An
embedded host can apply the rules to the peers and subnet routes it captures.
Android identifies TCP and UDP by UID. Apps sharing a UID have to satisfy
every applicable rule on that UID. Version 2 also applies app rules to
system UIDs with an attributable package. Captured traffic with unresolved
ownership is dropped while restrictive version 2 rules are active. The
Android resolver's dedicated DNS sockets retain their service access.

Android Private DNS and app-managed encrypted DNS stay under their existing
configuration. App-owned resolver connections receive the same verdict as
other destinations. A DNS question or reply supplies no name for a separate
connection. Site rules use visible names in the initial TLS connection and
explicit IP addresses or CIDR ranges. For hidden names and protocols without
a visible TLS name, Only These Sites needs an address match. Everything
Except These Sites permits a hidden name when its address is outside the list.

Rules and Activity live on the device. **Export Rules** saves the active
policy version with its rules. **Import Rules** validates the backup and
shows a preview for confirmation before replacing the rules.

The firewall needs broad package visibility to attribute traffic to installed
apps, including apps without launcher activities. Google Play publication
would require a declaration for `QUERY_ALL_PACKAGES`.

## Activity

Activity shows allowed connections in the active coverage, blocked attempts, and changes
to rules, the VPN, or the physical network. Repeated entries show a count.
Use the filters to select a type or show today's history. Search can find an
app, address, or visible domain.

**Activity Settings** controls retention from 1 through 30 days, with seven
days by default. The log keeps up to 2,000 allowed entries, 1,000 blocked
entries, and 256 changes. Turn off **Record allowed connections** for
Blocked only mode. The VPN continues to filter all apps in both modes.
Changing **Record allowed connections** resets active relayed connections.
Changing only retention keeps those connections open. Use **Clear Activity**
to delete the history.

Activity uses private, atomic snapshots outside Android device backups and
the rules export. Activity usually saves a batch every five seconds. A sudden
process exit can discard the pending batch. Palladium shows when it recovers
from damaged storage.

## Build and test

Use JDK 21, the Go version in [go.mod](go.mod), and the Android SDK with
`platforms;android-29`, `platforms;android-37.0`, `build-tools;36.0.0` and
`ndk;28.2.13676358`. Set `ANDROID_HOME` to the SDK path and
`ANDROID_NDK_HOME` to the installed NDK directory.

```bash
cd apps/apk/android
./gradlew :app:assembleDebug :app:assembleRelease \
  :emulator-fixture:assembleDebug :emulator-fixture:assemblePeer \
  :emulator-fixture:assembleDebugAndroidTest
```

The output includes a debug APK for testing and an unsigned release APK. Both
include the engine for ARM, ARM64, x86, and x86-64. Run `apps/apk/test-emulator.sh` from the
repository root with a disposable, root-capable Android 10 x86-64 emulator
connected to `adb`. The test uses a local echo server and clears app data on
that emulator. It uses two separately installed app UIDs to exercise opposite
rules for the same private and public destinations. Set
`PALLADIUM_SCREENSHOT_DIR` to collect the coverage, preview, editor and rollback
screens. GitHub Actions builds both APKs and runs the same emulator test.

## Reuse the screens in another host

`:firewall-ui` is a Compose Android library containing Firewall, App Rule,
Activity and Search. A host such as ZTNET can add the module from a pinned
Palladium checkout, use `FirewallScreens` in its Compose theme, pass a
`FirewallState`, and implement `FirewallActions` for its own persistence,
VPN lifecycle, and document picker. A host with an exit node can enable
`supportsExit` in its state.

An optional embedded VPN host can reuse the version 2 route fixtures and
activation requirements in the [engine integration guide](../../packages/firewall-android/README.md#version-2-host-integration).
