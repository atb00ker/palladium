# Palladium for Android

Palladium runs the firewall on Android 10 and later using Android's VPN
permission. Turn on protection in Palladium, approve the Android prompt, and
add a rule for an app. **VPN Settings** opens Android's controls for
**Always-on VPN** and **Block connections without VPN**. If another VPN takes
over, use **Take Back VPN** to request the VPN slot again. After an explicit
Android force stop, reopen Palladium and turn protection on again.

Rules and Activity live on the device. **Export Rules** saves a
versioned JSON document containing the rules. **Import Rules** replaces the
current rules after validation. Android Private DNS and app-managed encrypted
DNS stay under their existing configuration. Site rules use visible names in the initial TLS connection or explicit IP addresses and CIDR ranges. For a hidden name, an address rule takes precedence. Otherwise, Only These Sites denies the connection and Everything Except These Sites allows it.

The firewall needs broad package visibility to attribute traffic to installed
apps, including apps without launcher activities. Google Play publication
would require a declaration for `QUERY_ALL_PACKAGES`.

## Activity

Activity shows allowed internet connections, blocked attempts, and changes
to rules, the VPN, or the physical network. Repeated entries show a count.
Use the filters to select a type or show today's history. Search can find an
app, address, or visible domain.

**Activity Settings** controls retention from 1 through 30 days, with seven
days by default. The log keeps up to 2,000 allowed entries, 1,000 blocked
entries, and 256 changes. Turn off **Record allowed connections** for
Blocked only mode. This changes which connections Activity records. The
VPN continues to carry all apps in both modes so changing capture settings
does not interrupt filtering. Use **Clear Activity** to delete the history.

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
  :emulator-fixture:assembleDebug :emulator-fixture:assembleDebugAndroidTest
```

The output includes a debug APK for testing and an unsigned release APK. Both
include the engine for ARM, ARM64, x86, and x86-64. Run `apps/apk/test-emulator.sh` from the
repository root with a disposable, root-capable Android 10 x86-64 emulator
connected to `adb`. The test uses a local echo server and clears app data on
that emulator. GitHub Actions builds both APKs and runs the same emulator test.

## Reuse the screens in another host

`:firewall-ui` is a Compose Android library containing Firewall, App Rule,
Activity and Search. A host such as ZTNET can add the module from a pinned
Palladium checkout, use `FirewallScreens` in its Compose theme, pass a
`FirewallState`, and implement `FirewallActions` for its own persistence,
VPN lifecycle, and document picker. A host with an exit node can enable
`supportsExit` in its state.
