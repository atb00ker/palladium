# palladiumctl

The engine without a window. It reads and writes JSON, so the desktop and scripts use the same checks. It runs as your normal user. Only `apply` and `change` ask for authorization.

| Command | Input | Output |
| --- | --- | --- |
| `list` | | Every profile, and why this machine cannot apply changes, if so |
| `show FILENAME` | | One profile with its rules, revision, explanation and source text |
| `features` | | What the running kernel can enforce |
| `review` | A list of rules | The policy text, and each rule's title, effect and impact |
| `check` | A request | Nothing when the change compiles. Loads nothing |
| `apply` | A request | The profile as it is after the change |
| `apps` | | Menu applications without limits, and the name and origin (`user` or `system`) of each profile's program |
| `sets` | | The rule sets that apps can share |
| `activity` | | What AppArmor blocked in the last day with rules that would allow it. `log_problem` explains unavailable or incomplete journal history. Also the profiles of apps that have to restart |
| `setup` | | What has to be in place before rules have an effect |
| `change` | A change | Nothing |
| `mcp` | MCP messages | MCP messages. Lets [AI apps](mcp.md) read rules and propose changes |

A refused command prints the reason to standard error and exits with 1.

## Apply a Rule

1. Read the profile's `revision` and current `rules`.

   ```sh
   palladiumctl show usr.bin.example
   ```

2. Write `change.json` with every rule the profile should have. Rules you leave out are removed.

   ```json
   {
     "filename": "usr.bin.example",
     "revision": "the revision from step 1",
     "rules": [
       {"kind": "file", "path": "/srv/report", "access": "read"},
       {"kind": "execute", "path": "/usr/bin/convert", "transition": "inherit"}
     ]
   }
   ```

3. Check it, then apply it. Add `"accept_high_impact": true` only after reading what `review` says about a rule marked `high`.

   ```sh
   palladiumctl check < change.json
   palladiumctl apply < change.json
   ```

## Add Apps and Share Rules

`change` takes one of these. `rules` are the same as in a request, and `accept_high_impact` works the same way.

| Change | Effect |
| --- | --- |
| `{"add": {"paths": ["/home/alex/Editor.AppImage"], "rules": []}}` | Gives up to 50 programs a profile that allows everything except what the rules block. Shells, sign-in and session programs and Palladium itself are refused |
| `{"remove": {"filename": "", "revision": ""}}` | Removes a profile that Palladium added |
| `{"save_set": {"set": {"name": "No Internet", "is_default": true, "rules": []}, "revision": null}}` | Creates a rule set, or changes the one with that name when `revision` names what you read. Every app that uses it is reloaded |
| `{"remove_set": {"filename": "no-internet", "revision": ""}}` | Removes a rule set that no app uses |
| `{"switch": {"filename": "", "revision": "", "mode": "watch"}}` | Turns the limits of an app on (`enforce`), only logs what they would block (`watch`) or turns them `off`. The last two need `accept_high_impact` |

An app uses a rule set through the rule `{"kind": "set", "name": "No Internet"}`. Before an edit or addition, read `palladiumctl sets` and review each set in the proposed rules. Include `"set_revisions": {"No Internet": "the revision shown by sets"}` alongside `rules`. The helper asks for a new review if one of those sets has changed.

## Rules

`access` is `allow` or `block` unless the table says otherwise. Values are literal. Wildcards, quotes and variables are refused.

| `kind` | Fields |
| --- | --- |
| `file`, `directory`, `children`, `folder` | `path`, `access` (`read`, `readonly`, `write`, `block`), optional `owner` |
| `execute` | `path`, `transition` (`inherit`, `profile`, `unconfined`, `block`), optional `profile` with `profile` |
| `network` | Optional `family` (`inet`, `inet6`), optional `transport` (`stream`, `dgram`, `raw`), `access` |
| `unix` | `action` (`connect`, `listen`), `name` without `@`. Always an allow |
| `dbus` | `bus` (`system`, `session`), `action` (`call`, `receive`, `own`), `name`, `path`, `interface`, `member`, `access`. A call and a name to own need `name`, receiving needs `interface` |
| `signal` | `action` (`send`, `receive`), optional `signal` such as `term`, `peer`, `access` |
| `ptrace` | `action` (`read`, `trace`, `readby`, `tracedby`), `peer`, `access` |
| `capability` | `name` such as `net_bind_service`, `access` |
| `mount` | `filesystem`, `source`, `target`, `access` |
| `bind` | `source`, `target`, `access` |
| `unmount` | `target`, `access` |
| `userns` | `access` |
| `io_uring` | `action` (`sqpoll`, `override_creds`), `access` |
| `limit` | `resource` such as `nofile`, `value` in seconds for `cpu`, bytes for sizes or a count |
| `abstraction` | `name` such as `fonts` |
| `set` | `name` of a rule set |

The [coverage matrix](coverage.md) explains the effect and the support each kind needs.
