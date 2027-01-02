# AppArmor for Desktop Users

Suppose a photo viewer can open your Pictures folder but fails to save one caption. First check that its process is using the profile you plan to edit. Then allow just the caption file. A gallery that saves by writing a temporary file and renaming it may need a writable folder instead. Prefer a dedicated caption folder over granting write access to your whole home directory.

## Find What Made the Decision

**Blocked Actions** does this for you when your account may read the system log. It leaves out what the rules allow by now. Palladium shows when the journal is unavailable or AppArmor messages may be in the separate audit log. The kernel can also drop messages during bursts of activity. The window uses trusted kernel and audit messages. To check a denial recorded by another service, look by hand:

1. Reproduce the problem once. Note the application, operation, time and exact path. Close unrelated applications if practical.
2. Check `sudo aa-status` for the loaded profile, its mode and the process. For a known PID, read `/proc/PID/attr/apparmor/current` or the older `/proc/PID/attr/current`. The profile name can differ from the launcher, package or executable name. A helper process can run under another profile.
3. Inspect a short interval locally. On systems with systemd, try `sudo journalctl -k --since "5 minutes ago" | grep 'apparmor='`. With auditd, look in the audit log. Match `profile`, `operation`, `name`, `requested_mask` and `denied_mask`. Logs can include private paths. Explicit denies can be quiet unless audited. A missing event alone proves little.
4. Check ordinary permissions and parent directories. An AppArmor allow still leaves Unix ownership, ACLs, read-only mounts, namespaces and other security layers in place. A Flatpak portal, Snap policy or browser sandbox can impose its own limit.
5. In Palladium, select the matching profile, add the smallest rule, choose **Review Changes** and approve the system prompt. Retry the exact action. Also check that an unrelated file remains protected. Remove the rule if it did not solve the problem.

## What a Profile Controls

The Linux kernel must have AppArmor enabled as an active security module. Userspace compiles text policy and loads it into the kernel. A file on disk is only evidence of configuration. The running kernel may have a different version. Programs usually acquire a profile via an executable attachment at launch. A named profile can instead be entered through a transition. Reloading a profile affects processes already in that profile. It does not automatically attach an unconfined process. Restart the application and verify its label if necessary.

| State | Behavior | Palladium |
| --- | --- | --- |
| Enforce | A conventional enforcing profile restricts mediated operations to its grants. | **Limits On**. Apply checks the loaded name and mode. |
| Complain | Missing permissions are logged and allowed. On the tested kernels this includes explicit denies. | **Watch Only**. Each logged action waits for your decision, because an app can also try things it should not. |
| Disabled or unloaded | The intended policy is absent, or the distribution loader skips it. | **Off**, or **Not Active** when the kernel does something else than the files say. |
| Unconfined or default allow | Some distribution profiles exist chiefly to grant user namespace access or to label a process. Restrictions and reporting vary by kernel. | Exclude these flags even when the kernel reports enforce. |
| Kill or prompt | Violations can terminate a task or require a userspace response, depending on support. | Leave these modes to the system administrator. |

A profile can incorporate variables, abstractions shared by many profiles, aliases, conditional rules, nested profiles and hats. A feature ABI tells the parser which semantics the author expected. Kernel and parser support are separate. New syntax compiling successfully on one distribution does not establish enforcement on another.

## What the Controls Mean

| Selection | Generated policy | Practical effect |
| --- | --- | --- |
| File, Allow Read | `"/srv/caption.txt" r,` | Adds a read grant. Existing writes remain possible. |
| File, Allow Read and Write | `"/srv/caption.txt" rwk,` | Also grants locks and writes, which can include truncation, creation or deletion under AppArmor. Other access checks still apply. |
| Read Only | `"/srv/caption.txt" r,` and `audit deny "/srv/caption.txt" wlk,` | Adds read and explicitly denies writes (including append), links and locks. Existing execution permissions remain. |
| Folder Only | `"/srv/photos/" r,` | Allows listing names, including the names of subfolders. Adds no grant for the files themselves. |
| Folder and Direct Files | `"/srv/photos/" r,` and `"/srv/photos/*" r,` | Also covers files directly inside. A single star stops at a slash. |
| Folder and All Subfolders | `"/srv/photos/" r,` and `"/srv/photos/**" r,` | Covers that directory and its entire tree, including future entries. |
| Block a file or folder | `audit deny "/srv/private" rwklmx,` for a file | Denies read, write, lock, link, executable mapping and execution. Requests audit records. It does not guarantee metadata invisibility or revoke copies already made. |
| Allow or block IP sockets | `network inet,` and `network inet6,` with optional `audit deny` | Covers both address families, including loopback, listeners and local-network traffic. Unix sockets, proxies, portals and existing connections require separate consideration. |

Rules normally accumulate at equal priority. An explicit deny takes precedence over an overlapping allow at that priority, even if the allow appears later. Some newer policy versions support different priorities, which can change this result. An existing deny may therefore make a new allow ineffective. Removing a Palladium rule restores the other policy's decision. For a block, that may mean renewed access.

AppArmor works with paths as seen by the confined process. Symlink targets, bind mounts, private mount namespaces and alternate hard links matter. Use the resolved path from the denial when possible. The editor treats names literally and rejects wildcard syntax, hidden controls, ambiguous components, root and conflicting scopes. A file choice targets a path even if the object is later replaced. Folder permissions can cover other users' files. **Only Files Owned by the User Running the Application** adds the `owner` qualifier.

**Protect the Folder Location** is available for Read Only and Block Access when the rule covers all owners. It adds write restrictions to the parent folder entries and denies mounts from the matched paths and their parent folders. It can affect apps that organize or mount folders, so review the generated rules before applying. This choice needs AppArmor mount mediation. It leaves browser and application sandbox settings in place. AppArmor evaluates the selected paths, so the setting does not establish a single permission for every name that can refer to the same data.

**Built-In Rules** summarizes common file permissions, IP and Unix socket rules, capabilities and shared includes. The list reflects declarations on disk, including the pre-existing part of the local file. It does not evaluate conditions, expand every abstraction or query a process for its effective privileges. **Source Text** shows advanced syntax as written. Use **Edit Source** to review and apply changes to editable statements in the selected profile or shared abstraction. Add rules at the end using explicit path permissions such as `deny /srv/private/** r,` or named capabilities such as `audit deny capability net_raw,`. **Your Rules** holds the rules Palladium manages, saved and pending.

A useful exception is allowing a photo library while blocking a private album. Add a recursive read grant on Pictures, then a recursive block on Pictures/Private. The album name may remain visible at the top level. A grant inside a broader explicit block cannot undo it. Narrow the broader rule instead. These folder choices generate AppArmor glob patterns automatically. No regular expression or wildcard input is needed.

## Handwritten Profiles and Shared Rules

Open an application and choose **Your Rules**. Select the profile by its full label. For a named profile, the attachment below the selector shows which executables it matches.

- **Only This Profile** adds a private local include to that declaration on the first save. Later edits change the private rules. Existing includes, comments and sibling profiles stay in place. A grant here cannot override an explicit denial in a shared file at the same priority.
- **Open Shared Rules** opens the included file. You can also find it under **Shared Rules → Installed Abstractions**. Expand **Used By** to visit referring profiles. Review lists the profiles AppArmor found affected by the actual change.
- Under **Path Rules**, search for a path or permission. The pencil changes the permission on that exact pattern. A trailing `/**` covers the contents recursively. A trailing `/*` stops at a slash. Neither adds a separate grant for the folder itself. To choose a different path, remove the original rule and add a new one before reviewing.
- The editor recognizes simple allow rules with `r`, `rw`, `rwk`, `rm`, `ix`, `mix` or `rwixk` and denials with `r`, `w` or `rw`. Inherited execution keeps the current profile. Read access alone leaves other grants in place. **Source Text** shows declarations that stay unchanged, including complex process and mount rules.

Direct editing requires a top-level administrator-maintained abstraction or a simple profile file with distinct labels. Palladium checks package ownership before writing. Files with nested profiles or unsupported flags can still be inspected. A multi-profile file has no independent startup mode switches.

## Areas of AppArmor Policy

| Area | What an administrator can express | Why it needs separate decisions |
| --- | --- | --- |
| File details | Append `a`, executable mapping `m`, locking `k`, linking `l`, owner conditions and link subsets | Append and write are distinct. Mapping executable code and hard links change trust assumptions. |
| Execution | Inherit with `ix`, transition to another profile with `px` or `Px`, enter a child with `cx` or `Cx`, or execute unconfined with `ux` or `Ux` | Uppercase transitions request environment scrubbing. Losing confinement or falling back to inherited policy is consequential. **Program** offers `ix`, `Px` and `Ux`, and marks the last as high impact. `Px` to a profile that is not enforced is refused, because it would limit nothing. |
| Communication | Unix sockets, signals, ptrace, D-Bus bus names, peers, paths and interfaces | Both endpoints and mediation support matter. D-Bus also depends on the bus implementation. |
| Networking | Family, socket type, protocol and, on supporting stacks, address or port conditions | A broad IP socket rule cannot express a website allowlist. Check effective ABI before promising finer controls. |
| Privilege and isolation | Linux capabilities, mounts, pivot_root, resource limits, user namespaces and io_uring where supported | Grants can affect the whole machine. AppArmor permission by itself cannot confer a missing Linux capability. |
| Composition | Tunables, abstractions, aliases, includes, hats, change_profile, namespaces and stacked profiles | One include can affect more than one program. A stacked restriction may remain binding. |
| Diagnostics | Audit flags, quiet denies, complain mode, learning with aa-genprof and aa-logprof | Review every suggestion against intended behavior. Never train on untrusted input or accept the whole log indiscriminately. |

## Apps That Palladium Adds

Most desktop apps have no profile, or one with `flags=(unconfined)` that limits nothing. **Add App** gives such a program a profile named after its exact path, in a file of its own such as `/etc/apparmor.d/palladium.notes.1a2b3c4d`. An exact path wins over a wildcard, and over the unconfined profiles of Ubuntu.

The profile starts by allowing everything, because a safe list of what an unknown app needs cannot be guessed. Your blocks take things away from there. This keeps the app working and protects what you name. It does not contain a hostile program as tightly as a profile written for it.

- Programs the app starts follow its rules too. For that reason an added app cannot start Snap apps, whose launcher needs a profile of its own.
- The app can still ask a service that is already running to do something for it, for example over D-Bus. For D-Bus, a service-name rule covers calls addressed to that name. **Block by Object and Interface** instead covers matching calls on the selected bus wherever they are addressed. Choose the exact object path and interface. This can affect multiple services that use the same selectors.
- The path counts. Updating a program in place keeps the rules. A new AppImage with another file name is a new app.
- Programs that run with extra privileges (setuid), `apparmor_parser` and the helper of Palladium are refused.
- Snap and Flatpak apps have a sandbox of their own and are not listed.
- Restart the app after adding it. A running copy keeps running without limits.

A rule set is an AppArmor abstraction in `/etc/apparmor.d/abstractions/palladium`. The first line of the file records its rules, and saving it reloads every app that includes it. It cannot be deleted while an app uses it. A set with high-impact rules needs their confirmation again for each app that starts to use it.

## Limits On, Watch Only and Off

AppArmor itself reads two folders when the machine starts. A link in `/etc/apparmor.d/disable` keeps a profile from loading, and a link in `/etc/apparmor.d/force-complain` loads it in complain mode. Palladium sets these links and reloads the profile, so the choice also holds after a restart. The profile file stays as it is.

- **Watch Only** and **Off** lift your blocks too, and ask first.
- A program that starts while its profile is off stays without limits until it restarts. Palladium names such apps.
- Limits stay off for programs that start or protect others, such as shells and the sign-in screen.
- If the profile file itself says `complain`, an administrator turns it on with `sudo aa-enforce`, which edits that file.

## When an App Is Read-Only

Palladium lists readable profile files under `/etc/apparmor.d`. It edits compatible local additions. Profiles from a package that do not end with a local include stay as they are. A package may also store policy outside the standard tree or generate it again at each update.

Check for a maintained profile from the distribution or application first. On a disposable test machine, an administrator can use `aa-genprof` for an executable, exercise only expected behavior, review suggestions with `aa-logprof`, then test an enforcing profile with `aa-enforce` and verify it with `aa-status`. The ordinary desktop user should never have to run Palladium as root.

For an administrator preparing a profile, this excerpt goes at the end of a single conventional profile in a file called `usr.bin.example`. The name must match the profile **file**, even when the kernel label has a different name.

```text
  include if exists <local/usr.bin.example>
}
```

The local file belongs in the distribution's root-owned `local` directory. An unconditional include requires that file already to exist. Validate the complete profile with `sudo apparmor_parser -Q -K /etc/apparmor.d/usr.bin.example` before an intentional reload. Check the distribution's update policy before editing a packaged file. If the profile is complex, use the distribution's specialist tooling.

## Sources and Evidence

- [Linux kernel AppArmor documentation](https://docs.kernel.org/admin-guide/LSM/apparmor.html) covers kernel selection and userspace policy.
- [Ubuntu Server AppArmor guide](https://documentation.ubuntu.com/server/how-to/security/apparmor/) covers local additions, modes and troubleshooting.
- [Debian AppArmor wiki](https://wiki.debian.org/AppArmor), [ArchWiki](https://wiki.archlinux.org/title/AppArmor) and [SUSE profile components](https://documentation.suse.com/sles/15-SP6/html/SLES-all/cha-apparmor-profiles.html) describe distribution setup and profile structure.
- [AppArmor policy language](https://manpages.debian.org/trixie/apparmor/apparmor.d.5.en.html) and [parser options](https://manpages.debian.org/trixie/apparmor/apparmor_parser.8.en.html) describe grammar, ABI, execution modes, warning controls and compilation. Prefer the installed manual for the exact local version.
- [Debian package archive](https://deb.debian.org/debian/pool/main/a/apparmor/) supplied the 3.0.8 and 4.1.0 parsers. The 4.1.0 package's `local/README`, `firefox`, `lsb_release` and `transmission` illustrate site additions, unconfined stubs, named policies and multi-profile files.
