# Standalone Firewall Web Access

The native Palladium package includes an optional Linux web service for
headless machines. The service runs under its own unprivileged account.
The local firewall service remains responsible for policy, trial deadlines,
rollback and retained Activity. No hub or external account is needed.

## Start Locally

Enable the firewall service on the managed machine, then enable web access.

```sh
sudo palladium-firewalld enable
sudo palladium-firewall-web enable
```

Save the administrator access key shown the first time. Open
`http://127.0.0.1:24817/` on the machine, or use SSH forwarding from
your workstation.

```sh
ssh -N -L 24817:127.0.0.1:24817 administrator@managed-host
```

Create or revoke a reader key from the managed machine. A reader can see
status, redacted rules and retained Activity. Use a distinct name per reader.

```sh
sudo palladium-firewall-web grant-reader review
sudo palladium-firewall-web revoke-reader review
```

Use `sudo palladium-firewall-web recover` to replace the administrator key and reopen web access.
The prior key and its sessions become invalid. Use
`sudo palladium-firewall-web status` for current availability.

## HTTPS and a Base Path

For an explicit HTTPS listener, install a certificate chain and its private
key readable by the `palladium-web` account. Keep both files owned by root,
with the private key readable only by root and the service group. This
example serves `https://firewall.example.test:8443/palladium/`.

```json
{
  "bind": "192.0.2.10:8443",
  "origin": "https://firewall.example.test:8443",
  "base": "/palladium",
  "tls": {
    "certificate": "/etc/palladium/web.crt",
    "private_key": "/etc/palladium/web.key"
  }
}
```

Save the configuration at `/etc/palladium/firewall-web.json`. Restart
`palladium-firewall-web.service` after updating it. Use the configured
origin exactly. Remote listeners require HTTPS. The default local HTTP
listener is suitable for the local machine and an SSH tunnel.

## API

Requests start at the configured base path. To sign in, POST a JSON
`token` to `/api/v1/auth/login`, with the configured `Origin` header
and `X-Palladium-CSRF: login`. Keep the returned same-origin session cookie
and use the returned `csrf` value on later POST requests. Session cookies
use HttpOnly and SameSite Strict. HTTPS adds the Secure attribute.
A session expires within 30 minutes. POST to `/api/v1/auth/logout` to
end it.

| Method | Path after the base |
| --- | --- |
| GET | `/api/v1/firewall/capabilities` |
| GET | `/api/v1/firewall/status` |
| GET | `/api/v1/firewall/workloads` |
| GET | `/api/v1/firewall/rules` |
| GET | `/api/v1/firewall/export` |
| GET | `/api/v1/firewall/activity-settings` |
| POST | `/api/v1/firewall/activity` |
| POST | `/api/v1/firewall/activity-changes` |
| POST | `/api/v1/firewall/activity-settings` |
| POST | `/api/v1/firewall/clear-activity` |
| POST | `/api/v1/firewall/validate` |
| POST | `/api/v1/firewall/validate-replace` |
| POST | `/api/v1/firewall/apply` |
| POST | `/api/v1/firewall/remove` |
| POST | `/api/v1/firewall/replace` |
| POST | `/api/v1/firewall/switch` |
| POST | `/api/v1/firewall/confirm` |
| POST | `/api/v1/firewall/rollback` |

Send the operation fields from the [local firewall contract](firewall-local-api.md)
in each POST body, including `op`. The web service attaches the authorized
device-side session. For example, an Activity read uses
`{"op":"activity","limit":40}`. Put search terms and destinations in JSON
bodies. The web service rejects query parameters.

GET responses contain the same authorized result objects as the local API.
Reader sessions cannot manage policy or access rules-only exports. Read the
current revision before editing. A remote trial must be confirmed from the
same session before its device-owned deadline. Responses use
`Cache-Control: no-store`. The web daemon may reuse an authorized volatile
read while its session and relevant revisions are current. Add the
`X-Palladium-Refresh: 1` header to bypass reuse. Activity pages and cursor
updates are delivered from the live device. The device remains the only
durable Activity store.

## Stop Web Access

An administrator can disable web access from the browser. Confirming closes
the web sessions, attempts to roll back their pending trials, and persists the
disabled state. The same action is available to authorized API clients at
`POST /api/v1/auth/disable` with `{"confirm":true}`. If the firewall daemon
is unavailable during shutdown, its pending-change deadline remains the
recovery boundary.

Run `sudo palladium-firewall-web disable` to close access locally. The
firewall service and CLI remain available. Run
`sudo palladium-firewall-web enable` on the managed machine to reopen web access.
