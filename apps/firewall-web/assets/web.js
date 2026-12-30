const byId = (id) => document.getElementById(id);
let session = null;
let disabled = false;
let refreshing = null;
let authVersion = 0;
const authChannel =
  typeof BroadcastChannel === "function" ? new BroadcastChannel("palladium-firewall-auth") : null;
const sessionEnded = "Connection ended. Sign in to reload firewall status.";
const activityPanel = byId("activity");
let activityAccess = null;
let activityDiscovery = null;
let activityChecked = false;
let activity = null;
let activityAction = null;
let clearGeneration = null;

async function request(path, data, csrf, refresh = false, signal) {
  const options = { cache: "no-store", credentials: "same-origin", signal };
  if (refresh) options.headers = { "X-Palladium-Refresh": "1" };
  if (data !== undefined) {
    options.method = "POST";
    options.headers = { "Content-Type": "application/json", "X-Palladium-CSRF": csrf };
    options.body = JSON.stringify(data);
  }
  const response = await fetch(`./api/v1/${path}`, options);
  const body = await response.json();
  if (!response.ok) {
    throw Object.assign(new Error(body.error?.code || "request_failed"), {
      status: response.status,
    });
  }
  return body;
}

function view(current, message = "") {
  const changed = session !== current;
  if (changed || !current) {
    authVersion += 1;
    suspendActivity();
    const shutdown = byId("shutdown");
    if (shutdown.open) shutdown.close();
  }
  session = current;
  byId("sign-in").hidden = Boolean(current) || disabled;
  byId("device").hidden = !current;
  byId("logout").hidden = !current;
  byId("disable").hidden = current?.role !== "administrator";
  byId("message").textContent = message;
  if (!current) byId("status").textContent = "Checking Firewall";
}

function resetActivityAccess() {
  activityDiscovery?.abort();
  activityDiscovery = null;
  activityChecked = false;
  activityAccess = null;
  resetActivityActions();
  clearActivity();
  activityPanel.open = false;
  activityPanel.hidden = true;
  byId("activity-filters").reset();
}

async function findActivity(current) {
  if (activityChecked || activityDiscovery || document.hidden) return;
  const controller = new AbortController();
  activityDiscovery = controller;
  try {
    const { operations, permissions } = await request(
      "firewall/capabilities",
      undefined,
      undefined,
      false,
      controller.signal
    );
    if (activityDiscovery !== controller || session !== current) return;
    if (!Array.isArray(permissions) || !Array.isArray(operations)) return;
    activityChecked = true;
    if (!permissions.includes("activity.read") || !operations.includes("activity")) return;
    activityAccess = {
      destinations: permissions.includes("destinations.read"),
      changes: operations.includes("activity_changes"),
      settings:
        permissions.includes("activity.manage") &&
        operations.includes("activity_settings") &&
        operations.includes("set_activity"),
      clear: permissions.includes("activity.manage") && operations.includes("clear_activity"),
    };
    byId("open-activity-settings").hidden = !activityAccess.settings;
    byId("clear-activity").hidden = !activityAccess.clear;
    byId("activity-actions").hidden = !activityAccess.settings && !activityAccess.clear;
    activityPanel.hidden = false;
  } catch {
    // Retry discovery during the next authenticated status refresh.
  } finally {
    if (activityDiscovery === controller) activityDiscovery = null;
  }
}

const activityChanges = {
  network: "Network Changed",
  vpn_up: "VPN Connected",
  vpn_down: "VPN Disconnected",
  rules: "Firewall Rules Changed",
  firewall_on: "Firewall Turned On",
  firewall_off: "Firewall Turned Off",
};

function displayableActivity(entry) {
  return (
    entry.kind === "change" ||
    ((entry.kind === "allowed" || entry.kind === "blocked") && entry.target?.kind === "application")
  );
}

function activityRow(entry, destinations) {
  const row = document.createElement("li");
  const title = document.createElement("div");
  title.className = "activity-title";
  const event = document.createElement("strong");
  if (entry.kind === "change") {
    event.textContent = Object.hasOwn(activityChanges, entry.change)
      ? activityChanges[entry.change]
      : "Firewall Changed";
  } else {
    event.textContent = entry.kind === "blocked" ? "Blocked" : "Allowed";
    if (entry.kind === "blocked") event.className = "activity-blocked";
  }
  title.append(event);
  if (entry.kind !== "change") {
    const app = document.createElement("span");
    app.textContent = ` · ${entry.target.id}`;
    title.append(app);
    const destination = destinations && (entry.domain || entry.destination);
    if (destination) {
      const location = document.createElement("span");
      location.className = "activity-destination";
      location.textContent = destination;
      title.append(location);
    }
  }
  const metadata = document.createElement("div");
  metadata.className = "activity-meta";
  const when = new Date(entry.last * 1000);
  if (Number.isFinite(when.valueOf())) {
    const time = document.createElement("time");
    time.dateTime = when.toISOString();
    time.textContent = when.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
    metadata.append(time);
  }
  if (entry.count > 1) {
    const count = document.createElement("span");
    const unit = { allowed: "connections", blocked: "attempts", change: "changes" }[entry.kind];
    count.textContent = ` · ${entry.count} ${unit}`;
    metadata.append(count);
  }
  row.append(title, metadata);
  return row;
}

function clearActivity() {
  activity?.controller.abort();
  activity = null;
  byId("activity-entries").replaceChildren();
  byId("activity-message").textContent = "";
  byId("activity-refresh").disabled = false;
  byId("activity-older").removeAttribute("aria-disabled");
  byId("activity-older").hidden = true;
  byId("clear-activity").disabled = true;
}

function startActivity(filter = {}, olderExpired = false) {
  if (!session || !activityAccess || !activityPanel.open) return;
  if (filter.search && new TextEncoder().encode(filter.search).length > 256) {
    byId("activity-message").textContent = "Use a shorter search.";
    return;
  }
  clearActivity();
  const current = {
    session,
    access: activityAccess,
    filter,
    entries: new Map(),
    changed: new Set(),
    controller: new AbortController(),
    busy: false,
    loadOlder: false,
    olderExpired,
    generation: null,
    older: null,
    cursor: null,
  };
  activity = current;
  byId("activity-message").textContent = "Loading activity…";
  void loadActivity(current, "initial");
}

function activityRequest(current, path, data) {
  return request(`firewall/${path}`, data, current.session.csrf, false, current.controller.signal);
}

async function activityPage(current, mode) {
  const page = await activityRequest(current, "activity", {
    op: "activity",
    filter: current.filter,
    before: mode === "older" ? current.older : null,
    limit: 24,
  });
  if (activity !== current) return;
  if (mode === "initial") {
    current.generation = page.generation;
    current.cursor = current.access.changes ? page.changes_cursor : null;
  } else if (page.generation !== current.generation) {
    throw new Error("cursor_reset");
  }
  current.older = page.older_cursor;
  for (const entry of page.entries) {
    if (displayableActivity(entry) && !current.changed.has(entry.id))
      current.entries.set(entry.id, entry);
  }
  if (!current.older) current.changed.clear();
}

function applyActivityChanges(current, changes) {
  let updated = false;
  // Newer journal changes take precedence over rows from older snapshot pages.
  for (const entry of changes.upserts) {
    if (!displayableActivity(entry)) continue;
    if (current.older) current.changed.add(entry.id);
    current.entries.set(entry.id, entry);
    updated = true;
  }
  for (const id of changes.deleted) {
    if (current.older) current.changed.add(id);
    if (current.entries.delete(id)) updated = true;
  }
  return updated;
}

async function refreshActivityRows(current) {
  let updated = false;
  for (let batch = 0; batch < 4; batch += 1) {
    const previous = current.cursor;
    const changes = await activityRequest(current, "activity-changes", {
      op: "activity_changes",
      cursor: previous,
      limit: 128,
    });
    if (activity !== current) return;
    if (
      changes.generation !== current.generation ||
      !changes.changes_cursor ||
      (changes.has_more && changes.changes_cursor === previous)
    ) {
      throw new Error("cursor_reset");
    }
    updated = applyActivityChanges(current, changes) || updated;
    current.cursor = changes.changes_cursor;
    if (!changes.has_more) break;
  }
  return updated;
}

function renderActivity(current, mode) {
  const entries = Array.from(current.entries.values()).sort(
    (left, right) => right.last - left.last
  );
  byId("activity-entries").replaceChildren(
    ...entries.map((entry) => activityRow(entry, current.access.destinations))
  );
  const message = byId("activity-message");
  message.textContent = entries.length || current.older ? "" : "No matching activity.";
  if (mode === "older" && !current.older && entries.length) {
    message.textContent = "All matching activity is loaded.";
  }
  if (mode === "initial" && current.olderExpired && current.older) {
    message.textContent = "Activity refreshed. Load older entries again.";
  }
  const older = byId("activity-older");
  if (!current.older && document.activeElement === older) {
    byId("activity-refresh").disabled = false;
    byId("activity-refresh").focus();
  }
  older.hidden = !current.older;
  byId("clear-activity").disabled = Boolean(activityAction) || !current.generation;
}

function handleActivityError(current, mode, error) {
  if (error.message === "cursor_reset" && mode !== "initial") {
    startActivity(current.filter, mode === "older");
  } else if (
    !error.status ||
    [401, 403].includes(error.status) ||
    error.message === "firewall_unavailable"
  ) {
    view(null, sessionEnded);
  } else {
    clearActivity();
    byId("activity-message").textContent = "Could not load activity. Refresh to try again.";
  }
}

async function loadActivity(current, mode, background = false) {
  if (current.busy) return;
  current.busy = true;
  if (!background) {
    byId("activity-refresh").disabled = true;
    byId("activity-older").setAttribute("aria-disabled", "true");
  }
  try {
    if (mode === "changes") {
      if (!(await refreshActivityRows(current))) return;
    } else {
      await activityPage(current, mode);
    }
    if (activity !== current) return;
    renderActivity(current, mode);
  } catch (error) {
    if (activity !== current) return;
    handleActivityError(current, mode, error);
  } finally {
    if (activity === current) {
      current.busy = false;
      byId("activity-refresh").disabled = false;
      byId("activity-older").removeAttribute("aria-disabled");
      if (current.loadOlder) {
        current.loadOlder = false;
        void loadActivity(current, "older");
      }
    }
  }
}

function activityFilter() {
  const kind = byId("activity-kind").value;
  const search = byId("activity-search").value.trim();
  const filter = {};
  if (kind) filter.kind = kind;
  if (search) filter.search = search;
  return filter;
}

activityPanel.addEventListener("toggle", () => {
  if (activityPanel.open) startActivity(activityFilter());
  else {
    resetActivityActions();
    clearActivity();
  }
});
byId("activity-filters").addEventListener("submit", (event) => {
  event.preventDefault();
  startActivity(activityFilter());
});
byId("activity-refresh").addEventListener("click", () => {
  if (activity?.cursor) void loadActivity(activity, "changes");
  else startActivity(activity?.filter || activityFilter());
});
byId("activity-older").addEventListener("click", () => {
  if (!activity?.older || byId("activity-older").getAttribute("aria-disabled") === "true") return;
  if (activity.busy) activity.loadOlder = true;
  else void loadActivity(activity, "older");
});

function resetActivityActions() {
  activityAction?.abort();
  activityAction = null;
  clearGeneration = null;
  byId("activity-action-message").textContent = "";
  byId("open-activity-settings").disabled = false;
  byId("clear-activity").disabled = !activity?.generation;
  byId("save-activity-settings").disabled = false;
  byId("confirm-activity-clear").disabled = false;
  byId("activity-settings-form").reset();
  for (const id of ["activity-settings", "activity-clear"]) {
    if (byId(id).open) byId(id).close();
  }
}

async function runActivityAction(button, path, data, complete) {
  if (!session || activityAction || !activityPanel.open || document.hidden) return;
  const controller = new AbortController();
  activityAction = controller;
  button.disabled = true;
  byId("clear-activity").disabled = true;
  const message = byId("activity-action-message");
  message.textContent = "";
  try {
    const result = await request(`firewall/${path}`, data, session.csrf, true, controller.signal);
    if (activityAction === controller) complete(result);
  } catch (error) {
    if (activityAction !== controller) return;
    if (
      !error.status ||
      [401, 403].includes(error.status) ||
      error.message === "firewall_unavailable"
    ) {
      view(null, sessionEnded);
      return;
    }
    resetActivityActions();
    if (error.message === "stale_revision") {
      startActivity(activity?.filter || {});
      message.textContent = "Activity changed. Review it before clearing again.";
    } else {
      message.textContent = "Could not complete the Activity request. Refresh before retrying.";
    }
  } finally {
    if (activityAction === controller) {
      activityAction = null;
      button.disabled = false;
      byId("clear-activity").disabled = !activity?.generation;
    }
  }
}

byId("open-activity-settings").addEventListener("click", (event) => {
  if (!activityAccess?.settings) return;
  void runActivityAction(event.currentTarget, "activity-settings", undefined, ({ settings }) => {
    byId("activity-retention").value = settings.retention_days;
    byId("activity-allowed").checked = settings.allowed;
    byId("activity-settings").showModal();
  });
});
byId("activity-settings-form").addEventListener("submit", (event) => {
  event.preventDefault();
  if (!activityAccess?.settings || !byId("activity-settings").open) return;
  const settings = {
    retention_days: byId("activity-retention").valueAsNumber,
    allowed: byId("activity-allowed").checked,
  };
  void runActivityAction(
    byId("save-activity-settings"),
    "activity-settings",
    { op: "set_activity", settings },
    () => {
      byId("activity-settings").close();
      startActivity(activity?.filter || {});
      byId("activity-action-message").textContent = "Activity settings saved.";
    }
  );
});
byId("cancel-activity-settings").addEventListener("click", () => {
  if (!activityAction) byId("activity-settings").close();
});
byId("clear-activity").addEventListener("click", () => {
  if (activityAction || !activityAccess?.clear || !activity?.generation) return;
  clearGeneration = activity.generation;
  byId("activity-clear").showModal();
});
byId("confirm-activity-clear").addEventListener("click", (event) => {
  if (!activityAccess?.clear || !clearGeneration || !byId("activity-clear").open) return;
  const data = { op: "clear_activity", expected_generation: clearGeneration, confirm: true };
  void runActivityAction(event.currentTarget, "clear-activity", data, () => {
    clearGeneration = null;
    byId("activity-clear").close();
    startActivity(activity?.filter || {});
    byId("activity-action-message").textContent = "Activity cleared.";
  });
});
byId("cancel-activity-clear").addEventListener("click", () => {
  if (!activityAction) byId("activity-clear").close();
});
for (const id of ["activity-settings", "activity-clear"]) {
  byId(id).addEventListener("cancel", (event) => {
    if (activityAction) event.preventDefault();
  });
}

function pollActivity() {
  if (!document.hidden && activityPanel.open && activity?.cursor)
    void loadActivity(activity, "changes", true);
}

document.addEventListener("visibilitychange", () => {
  if (document.hidden) suspendActivity();
  else void refresh();
});
window.addEventListener("offline", () => {
  if (session) view(null, sessionEnded);
});
function suspendActivity() {
  refreshing?.abort();
  refreshing = null;
  resetActivityAccess();
}

window.addEventListener("pagehide", suspendActivity);
window.addEventListener("pageshow", (event) => {
  if (event.persisted) void refresh();
});
if (authChannel) authChannel.onmessage = () => view(null, sessionEnded);

function showStatusError(error) {
  if (error.message === "stale_revision") {
    byId("status").textContent = "Checking Firewall";
    byId("message").textContent = "Firewall state changed. Refresh to try again.";
    return;
  }
  view(
    null,
    error.message === "firewall_unavailable"
      ? "The local firewall service is unavailable. Sign in again when it returns."
      : sessionEnded
  );
}

async function refresh(manual = false) {
  if (!session || refreshing || document.hidden) return;
  const current = session;
  const controller = new AbortController();
  refreshing = controller;
  try {
    const confirmed = await request("auth/session", undefined, undefined, false, controller.signal);
    if (refreshing !== controller) return;
    if (confirmed.csrf !== current.csrf || confirmed.role !== current.role) {
      view(null, sessionEnded);
      return;
    }
    const status = await request(
      "firewall/status",
      undefined,
      undefined,
      manual,
      controller.signal
    );
    if (refreshing !== controller || document.hidden) return;
    const statusText = status.enforcing ? "Firewall On" : "Enforcement Unavailable";
    byId("status").textContent = status.on ? statusText : "Firewall Off";
    byId("message").textContent = "";
    void findActivity(current);
    pollActivity();
  } catch (error) {
    if (refreshing !== controller) return;
    showStatusError(error);
  } finally {
    if (refreshing === controller) refreshing = null;
  }
}

byId("login").addEventListener("submit", async (event) => {
  event.preventDefault();
  const submit = byId("login").querySelector("button");
  if (submit.disabled) return;
  submit.disabled = true;
  const token = byId("token").value;
  byId("token").value = "";
  try {
    const current = await request("auth/login", { token }, "login");
    authChannel?.postMessage("session-changed");
    view(current);
    await refresh();
  } catch (error) {
    view(
      null,
      error.message === "invalid_credentials"
        ? "Access key rejected."
        : "Palladium could not open a session."
    );
  } finally {
    submit.disabled = false;
  }
});

byId("refresh").addEventListener("click", () => void refresh(true));
byId("logout").addEventListener("click", async () => {
  if (!session) return;
  const current = session;
  view(null, "Signing out…");
  byId("sign-in").hidden = true;
  try {
    await request("auth/logout", {}, current.csrf);
    authChannel?.postMessage("session-changed");
    view(null);
  } catch {
    view(
      null,
      "Sign-out could not be confirmed. Close this browser session or sign in again to retry."
    );
  }
});
byId("disable").addEventListener("click", () => byId("shutdown").showModal());
byId("cancel").addEventListener("click", () => byId("shutdown").close());
byId("confirm").addEventListener("click", async () => {
  if (!session) return;
  byId("confirm").disabled = true;
  try {
    const result = await request("auth/disable", { confirm: true }, session.csrf);
    disabled = result.disabled;
    authChannel?.postMessage("session-changed");
    byId("shutdown").close();
    view(
      null,
      result.rollback_checked
        ? "Web access is disabled. Manage the firewall locally."
        : "Web access is disabled. Any unresolved firewall trial will expire on the device."
    );
  } catch {
    byId("message").textContent = "Could not verify shutdown. Check web access from this machine.";
    byId("shutdown").close();
  } finally {
    byId("confirm").disabled = false;
  }
});

const initialAuthVersion = authVersion;
request("auth/session").then(
  (current) => {
    if (authVersion !== initialAuthVersion) return;
    view(current);
    void refresh();
  },
  () => {
    if (authVersion === initialAuthVersion) view(null);
  }
);
setInterval(() => void refresh(), 5000);
