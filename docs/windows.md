# Palladium on Windows

Palladium applies internet access rules to individual applications. One installer adds the desktop window and the Windows firewall service. Windows 11 x64 is the desktop target.

## Install or Update

Download the `palladium-windows-x64-unsigned` artifact when a build is available, then extract the archive and run `palladium-windows-x64-setup.exe`. The installer is unsigned, so Windows may show a SmartScreen warning. It requires administrator approval to install the machine-wide service. [Windows installer workflow](https://github.com/atb00ker/palladium/actions/workflows/windows-installer.yml)

Palladium uses Microsoft Edge WebView2 Evergreen Runtime for its window. [Microsoft WebView2](https://developer.microsoft.com/microsoft-edge/webview2/)

Start **Palladium** from the Start menu with your usual Windows account. Close the window before running a newer installer. An update keeps the rules and active firewall protection. The firewall starts off on a new installation.

## Set a Rule

1. Open **Firewall** and select **Applications**.
2. Choose the application's executable. Select **Allow Everything**, **Only These Sites**, or **Block Everything**, then apply the rule.
3. Turn on the firewall. Windows applies the saved rules for all users on the device.

**Only These Sites** takes domain names or IP addresses and CIDR ranges. You can turn the firewall off and keep the saved rules. From a remote session, a rule change waits up to 60 seconds for confirmation before it takes effect.

Use **Activity** to see attributed connection attempts and rule changes. You can choose how long events are kept and clear the history. Rules exports contain only rules. Importing a rules backup replaces the saved rules after you confirm the replacement.

## Windows Limits

- A rule for an executable uses its exact local path. Update the rule if an upgrade moves the executable. A packaged application can use its package family identity.
- Internet blocks preserve loopback, private network access, DNS and other essential system traffic. Separate Windows firewall policies still apply.
- Site names resolve to IP addresses. Sites sharing an address can share access. DNS grants disappear if the firewall service stops. Explicit address rules and blocks remain in Windows Filtering Platform.
- Activity contains only events Windows can attribute. Recording allowed connections depends on what Windows reports on the device.

Uninstall **Palladium** from **Installed apps**. The uninstaller removes Palladium's Windows Filtering Platform objects and its service. It keeps the saved rules for a later reinstall.

## Verify Routed IPv6

In an elevated PowerShell on a disposable Windows VM with routed IPv6, run the
[standalone firewall smoke test](../scripts/test-windows-firewall.ps1) against a
local build of the service.

```powershell
.\scripts\test-windows-firewall.ps1 -Binary .\target\debug\palladium-firewalld.exe -RequireIpv6
```

With `-RequireIpv6`, a missing default IPv6 route stops the test before it
registers the temporary service. The test verifies baseline IPv6 connections,
enforcement, and restored access after cleanup. The same option is available
on manual runs of the Windows firewall workflow.
