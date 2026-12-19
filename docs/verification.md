# Verification and recovery

## What Apply does

The UI reads profile files as the desktop user. An installed file is a candidate. The root helper checks live state only after authorization. The desktop sends a filename, a revision of the two source files and a bounded list of choices to a fixed helper. The helper accepts no user-provided command, directory or raw policy. Use normal system administration permissions for installation. All parents of the installation must be trusted.

1. Lock changes by this helper. Check ownership, links, modes, the exact include, the existing generated section and the revision. Refuse unsupported metadata on existing local files. Check for the exact label in enforce mode. For IP rules, check for both socket families in securityfs.
2. Ask the parser for the names in the original and proposed policies. Require a single matching label. Compile both with cache access and loading disabled, treating warnings about unenforced and downgraded rules as errors. The preview substitutes the proposed local contents at the final include.
3. Recheck the sources and loaded mode. Atomically replace the local file or remove the file if Palladium created it and all its rules were removed. Preserve the existing administrator prefix and ordinary permissions. Sync the containing directory.
4. Load the compiled replacement and check the label and mode. If reload fails, restore the earlier local contents and reload the compiled original disk policy. The UI reads back the local rules on success.

**Apply reloads the whole profile from disk.** Coordinating with other administrators is important. Disk contents can differ from active kernel policy. Recovery uses the old disk sources. The helper does not snapshot the running kernel policy. It checks the vendor and local files for stale changes. The lock does not cover other tools or transitive includes. Use a dedicated local include and avoid concurrent package upgrades. A local file referenced by other policies may also affect them when they reload.

## Recover an interrupted change

A filesystem update and a kernel load cannot form one atomic transaction. A crash or power loss in between can leave them out of sync. Stop editing, save a copy of the affected local and vendor files somewhere outside the policy tree, and check the exact application label with `sudo aa-status`. Compare the local file to the intended policy. Preserve any administrator content. The final managed section starts with `# Palladium rules v1`. If another editor changed that section, have an administrator reconcile it before retrying.

An administrator can check a reviewed file without loading it, then intentionally reload that one complete profile. Replace the example filename with the actual vendor profile. Do not load a local fragment on its own.

```sh
sudo apparmor_parser -Q -K /etc/apparmor.d/usr.bin.example
# Only after a successful check and review
sudo apparmor_parser -r -K /etc/apparmor.d/usr.bin.example
sudo aa-status
```

Retest both the intended operation and an operation that should remain blocked. Avoid disabling AppArmor globally to troubleshoot one application.

## Verification record for the first implementation

| Environment | Scope |
| --- | --- |
| Debian 13, GTK 3, Xvfb | Desktop entry point, navigation, edit, review, cancellation and practice. The interaction tests inject a system adapter. |
| Debian AppArmor 3.0.8 and 4.1.0 | Real offline compilation using the packaged 3.0 feature ABI. |
| Disposable QEMU guest, Linux 6.12.117, Debian AppArmor 4.1.0 | Installed helper, real parser and securityfs, file grants and denials, stale revision rejection, removal, preservation of existing bytes and IP socket decisions. |
| Automated failure tests | Unsupported modes, missing network features, malformed input, unsafe paths, changed files, failed compilation, failed reload, incomplete recovery and authorization outcomes. |

The host lacked active AppArmor. Kernel checks used a separate guest with no external network. The graphical polkit prompt and additional distributions still need direct desktop testing. A successful compile alone does not prove a rule's effect.

## Repeat the privileged checks in a disposable VM

Use an isolated AppArmor-enabled Linux guest with a fresh snapshot and no user data. Never replace a system utility's profile on a working machine. Use a dedicated copy of a small test program with its own path and profile.

1. Prepare two readable sample files. Load a single enforcing profile for the test program with its loader, libraries, the first file and a final matching optional local include. Confirm the program can read the first file and receives a permission error on the second.
2. In Palladium, allow reading the second file. Confirm that both reads succeed. Refresh another window, edit in the first, then try to apply the stale draft in the other. It must fail without losing the newer change.
3. Block the first file. Verify the first read fails and the second succeeds. Remove all managed rules. Confirm the starting behavior and absence of a newly created local file. Repeat with a pre-existing administrator comment and grant, then compare the resulting file byte for byte.
4. For a separate confined probe that calls `socket(AF_INET, SOCK_STREAM, 0)` and `socket(AF_INET6, SOCK_STREAM, 0)`, check both decisions. With no initial grants, the observed successful call counts were **0, 2, 0, 0** for baseline, Allow, Block and removal. No outbound connection is required.
5. Test a directory containing one file and a subfolder with a second file. Verify listing, immediate read, nested listing and nested read for each scope, a private subfolder exception, an individually granted child and restoration. On a separate file initially granted read, write and lock, check actual reads, writes, append opens and locks under Read Only, Block and restoration. These cases passed 44 kernel checks.
6. On a graphical guest, cancel the authorization prompt, verify the draft is still visible and the local file unchanged, then authorize a reviewed change and confirm the result with a fresh process. Revert the VM snapshot afterwards.
