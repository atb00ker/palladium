const byId = (id) => document.getElementById(id);
let session = null;
let disabled = false;
let refreshing = null;
let authVersion = 0;
const authChannel =
  typeof BroadcastChannel === "function" ? new BroadcastChannel("palladium-firewall-auth") : null;
const sessionEnded = "Connection ended. Sign in to reload firewall status.";
const rulesPanel = byId("rules");
const activityPanel = byId("activity");
let accessDiscovery = null;
let accessChecked = false;
let rulesLoad = null;
let visibleRulesStamp = null;
let visibleRuleStatus = null;
let applicationTargets = null;
let canManageRules = false;
let ruleDraft = null;
let ruleAction = null;
let ruleReceipt = null;
let activityAccess = null;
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

function connectionEnded(error) {
  return (
    !error.status || [401, 403].includes(error.status) || error.message === "firewall_unavailable"
  );
}

function view(current, message = "") {
  const changed = session !== current;
  if (changed || !current) {
    authVersion += 1;
    ruleReceipt = null;
    suspendReads();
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

function resetReadAccess() {
  accessDiscovery?.abort();
  accessDiscovery = null;
  accessChecked = false;
  canManageRules = false;
  abortRuleAction();
  byId("rule-notice").textContent = "";
  clearRules();
  rulesPanel.open = false;
  rulesPanel.hidden = true;
  activityAccess = null;
  resetActivityActions();
  clearActivity();
  activityPanel.open = false;
  activityPanel.hidden = true;
  byId("activity-filters").reset();
}

function rulesManagementAllowed(current, permissions, operations) {
  return (
    !rulesPanel.hidden &&
    current.role === "administrator" &&
    permissions.includes("policy.manage") &&
    permissions.includes("destinations.read") &&
    ["validate", "apply", "remove", "confirm", "rollback"].every((op) => operations.includes(op))
  );
}

async function findReadAccess(current) {
  if (accessChecked || accessDiscovery || document.hidden) return;
  const controller = new AbortController();
  accessDiscovery = controller;
  try {
    const { operations, permissions } = await request(
      "firewall/capabilities",
      undefined,
      undefined,
      false,
      controller.signal
    );
    if (accessDiscovery !== controller || session !== current || document.hidden) return;
    if (!Array.isArray(permissions) || !Array.isArray(operations)) return;
    accessChecked = true;
    rulesPanel.hidden = !(
      permissions.includes("policy.read") &&
      permissions.includes("status.read") &&
      operations.includes("rules") &&
      operations.includes("status")
    );
    canManageRules = rulesManagementAllowed(current, permissions, operations);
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
    if (accessDiscovery === controller) accessDiscovery = null;
  }
}

const ruleModes = {
  allow: "Allow Everything",
  block: "Block Everything",
  limit: "Only These Sites",
  except: "Everything Except These Sites",
};

function rulesStamp(snapshot) {
  const revisions = [snapshot?.rules_revision, snapshot?.status_revision];
  return revisions.every((revision) => typeof revision === "string" && revision)
    ? JSON.stringify(revisions)
    : null;
}

function ruleMode(mode, empty) {
  if (mode === null) return empty;
  return Object.hasOwn(ruleModes, mode) ? ruleModes[mode] : "Unavailable";
}

function effectiveRuleMode(entry, status) {
  if (status.on === false || entry.coverage === "inactive") return "Inactive";
  if (status.on !== true || status.enforcing !== true || entry.coverage !== "active") {
    return "Unavailable";
  }
  return ruleMode(entry.effective_mode, "Inactive");
}

function ruleStatusValid(status) {
  return (
    rulesStamp(status) && typeof status.on === "boolean" && typeof status.enforcing === "boolean"
  );
}

function ruleIdle(status) {
  return ruleStatusValid(status) && status.pending === undefined && status.reason === undefined;
}

function pendingRule(pending) {
  if (
    typeof pending?.revision !== "string" ||
    !pending.revision ||
    typeof pending.effective !== "boolean" ||
    typeof pending.deadline !== "string"
  )
    return null;
  const deadline = new Date(pending.deadline);
  return Number.isFinite(deadline.valueOf()) &&
    deadline.toISOString().replace(".000Z", "Z") === pending.deadline
    ? pending
    : null;
}

function ownedRuleTrial(status) {
  if (!ruleStatusValid(status) || !canManageRules || ruleReceipt?.session !== session) return null;
  const pending = pendingRule(status.pending);
  return pending?.revision === ruleReceipt.revision &&
    pending.deadline === ruleReceipt.deadline &&
    typeof pending.confirmable === "boolean"
    ? pending
    : null;
}

function renderRuleTrial(status) {
  const owned = ownedRuleTrial(status);
  const deadline = byId("rules-deadline");
  const busy = Boolean(status && !ruleIdle(status));
  byId("rules-trial").hidden = !busy;
  byId("rules-trial-actions").hidden = !owned;
  byId("confirm-rule").disabled = !owned?.confirmable || Boolean(ruleAction);
  byId("rollback-rule").disabled = !owned || Boolean(ruleAction);
  byId("rules-trial-message").textContent = owned
    ? "Keep or roll back your trial. Firewall deadline:"
    : "A firewall change is pending or being restored.";
  deadline.dateTime = owned?.deadline || "";
  deadline.textContent = owned ? owned.deadline.replace("T", " ").replace("Z", " UTC") : "";
}

function usesSites(mode) {
  return mode === "limit" || mode === "except";
}

function editableRule(entry) {
  return (
    entry.pending === false &&
    typeof entry.saved_mode === "string" &&
    Object.hasOwn(ruleModes, entry.saved_mode) &&
    Array.isArray(entry.sites) &&
    entry.sites.every((site) => typeof site === "string" && site) &&
    usesSites(entry.saved_mode) === Boolean(entry.sites.length)
  );
}

function addRuleEditor(row, entry, status) {
  if (!editableRule(entry)) return;
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = "Edit Rule";
  button.setAttribute("aria-label", `Edit Rule for ${entry.target.id}`);
  const selected = {
    id: entry.target.id,
    mode: entry.saved_mode,
    sites: entry.sites,
    stamp: rulesStamp(status),
    revision: status.rules_revision,
  };
  button.addEventListener("click", () => openRuleEditor(selected));
  row.append(button);
}

function savedPolicyVersion(snapshot) {
  const version = snapshot?.saved_policy_version;
  return (version === 1 || version === 2) && snapshot.policy_version === version ? version : null;
}

function savedApplicationTargets(snapshot, status) {
  const version = savedPolicyVersion(snapshot);
  if (!version || savedPolicyVersion(status) !== version) return null;
  const ids = new Set();
  for (const entry of snapshot.rules) {
    const target = entry?.target;
    if (target?.kind === "container") continue;
    if (
      target?.kind !== "application" ||
      !validApplicationId(target.id) ||
      !editableRule(entry) ||
      ids.has(target.id)
    )
      return null;
    ids.add(target.id);
  }
  // The Linux daemon uses exact application IDs for saved rules in both policy versions.
  return { version, ids };
}

function renderRules(snapshot, status) {
  const rows = [];
  const canEdit =
    canManageRules && ruleIdle(status) && !snapshot.rules.some((entry) => entry?.pending === true);
  applicationTargets = canEdit ? savedApplicationTargets(snapshot, status) : null;
  byId("add-rule").hidden = !applicationTargets;
  for (const entry of snapshot.rules) {
    const target = entry?.target;
    if (target?.kind !== "application" || typeof target.id !== "string" || !target.id) continue;
    const row = document.createElement("li");
    const app = document.createElement("strong");
    app.textContent = target.id;
    const details = document.createElement("span");
    details.className = "rule-details";
    const saved = ruleMode(entry.saved_mode, "None");
    const effective = effectiveRuleMode(entry, status);
    details.textContent = `Saved: ${saved} · Effective: ${effective}${entry.pending === true ? " · Pending Change" : ""}`;
    row.append(app, details);
    if (canEdit) addRuleEditor(row, entry, status);
    rows.push(row);
  }
  byId("rules-entries").replaceChildren(...rows);
  byId("rules-message").textContent = rows.length ? "" : "No application rules.";
}

function clearRules(message = "") {
  rulesLoad?.controller.abort();
  rulesLoad = null;
  visibleRulesStamp = null;
  visibleRuleStatus = null;
  applicationTargets = null;
  byId("add-rule").hidden = true;
  closeRuleEditor();
  renderRuleTrial(null);
  byId("rules-entries").replaceChildren();
  byId("rules-message").textContent = message;
}

function rulesOpen() {
  return rulesPanel.open && !rulesPanel.hidden && !document.hidden;
}

function refreshRules(current, status, manual) {
  if (!rulesOpen()) return;
  const stamp = rulesStamp(status);
  if (!ruleStatusValid(status)) {
    clearRules("Could not verify the current application rules.");
    return;
  }
  if (!manual && visibleRulesStamp === stamp) {
    updateRuleStatus(status);
    return;
  }
  if (rulesLoad?.stamp === stamp) return;
  clearRules("Loading application rules…");
  const load = { stamp, controller: new AbortController() };
  rulesLoad = load;
  void loadRules(current, status, manual, load);
}

async function loadRules(current, status, manual, load) {
  const { stamp, controller } = load;
  const currentLoad = () => rulesLoad === load && session === current && rulesOpen();
  try {
    const snapshot = await request(
      "firewall/rules",
      undefined,
      undefined,
      manual,
      controller.signal
    );
    if (!currentLoad()) return;
    if (rulesStamp(snapshot) !== stamp || !Array.isArray(snapshot.rules)) {
      clearRules("Rules changed or could not be verified. Retrying…");
      return;
    }
    const confirmed = await request("auth/session", undefined, undefined, false, controller.signal);
    if (!currentLoad()) return;
    if (!sameSession(current, confirmed)) {
      view(null, sessionEnded);
      return;
    }
    visibleRulesStamp = stamp;
    updateRuleStatus(status);
    renderRules(snapshot, status);
  } catch (error) {
    if (!currentLoad()) return;
    if (connectionEnded(error)) {
      view(null, sessionEnded);
    } else {
      clearRules("Could not load application rules. Retrying…");
    }
  } finally {
    if (rulesLoad === load) rulesLoad = null;
  }
}

rulesPanel.addEventListener("toggle", () => {
  if (rulesOpen()) {
    byId("rules-message").textContent = "Loading application rules…";
    void refresh();
  } else {
    abortRuleAction();
    clearRules();
    byId("rule-notice").textContent = "";
  }
});

function updateRuleStatus(status) {
  visibleRuleStatus = status;
  byId("add-rule").hidden =
    !applicationTargets ||
    !ruleIdle(status) ||
    applicationTargets.version !== savedPolicyVersion(status);
  const pending = pendingRule(status.pending);
  if (
    ruleReceipt &&
    (ruleIdle(status) ||
      (pending &&
        (pending.revision !== ruleReceipt.revision || pending.deadline !== ruleReceipt.deadline)))
  ) {
    ruleReceipt = null;
    byId("rule-notice").textContent =
      "The previous trial is no longer available here. Review the current rules.";
  }
  renderRuleTrial(status);
}

function closeRuleEditor() {
  ruleDraft = null;
  const editor = byId("rule-editor");
  if (editor.open) editor.close();
  byId("rule-form").reset();
  byId("rule-application").value = "";
  byId("rule-target").textContent = "";
  byId("rule-editor-message").textContent = "";
  byId("apply-rule").disabled = true;
}

function abortRuleAction() {
  ruleAction?.controller.abort();
  ruleAction = null;
}

function reviewRuleInput() {
  if (!ruleDraft) return;
  ruleDraft.preview = null;
  const sitesVisible = usesSites(byId("rule-mode").value);
  byId("rule-sites-label").hidden = !sitesVisible;
  byId("rule-sites").hidden = !sitesVisible;
  byId("rule-sites").required = sitesVisible;
  byId("rule-editor-message").textContent = "";
  updateRuleButtons();
}

function openRuleEditor(selected) {
  if (
    !rulesOpen() ||
    !canManageRules ||
    ruleAction ||
    ruleDraft ||
    !ruleIdle(visibleRuleStatus) ||
    selected.stamp !== visibleRulesStamp
  )
    return;
  const adding = selected.id === null;
  ruleDraft = { ...selected, preview: null };
  byId("rule-editor-heading").textContent = adding
    ? "Add Application Rule"
    : "Edit Application Rule";
  byId("rule-target").textContent = selected.id ?? "";
  byId("rule-target").hidden = adding;
  byId("rule-application-fields").hidden = !adding;
  byId("rule-application").required = adding;
  byId("remove-rule").hidden = adding;
  byId("rule-mode").value = selected.mode;
  byId("rule-sites").value = selected.sites.join("\n");
  byId("rule-notice").textContent = "";
  reviewRuleInput();
  byId("rule-editor").showModal();
  if (adding) byId("rule-application").focus();
}

function validApplicationId(id) {
  if (
    typeof id !== "string" ||
    !id ||
    /\p{Cc}/u.test(id) ||
    new TextEncoder().encode(id).length > 255
  )
    return false;
  if (id.startsWith("/"))
    return !id.endsWith("/") && !id.split("/").some((part) => part === "." || part === "..");
  return /^[A-Za-z0-9_][A-Za-z0-9._-]*$/.test(id);
}

function addApplicationRule() {
  if (!applicationTargets || savedPolicyVersion(visibleRuleStatus) !== applicationTargets.version)
    return;
  openRuleEditor({
    id: null,
    mode: "",
    sites: [],
    stamp: visibleRulesStamp,
    revision: visibleRuleStatus.rules_revision,
    targets: applicationTargets,
  });
}

function draftApplication(draft) {
  return draft.id ?? byId("rule-application").value;
}

function newTargetAllowed(draft, id, status) {
  return (
    draft.targets === applicationTargets &&
    savedPolicyVersion(status) === draft.targets.version &&
    validApplicationId(id) &&
    !draft.targets.ids.has(id)
  );
}

function readRuleInput() {
  const mode = byId("rule-mode").value;
  const sites = usesSites(mode)
    ? byId("rule-sites")
        .value.split("\n")
        .map((site) => site.trim())
        .filter(Boolean)
    : [];
  return { mode, sites };
}

function updateRuleButtons() {
  for (const id of [
    "preview-rule",
    "remove-rule",
    "cancel-rule",
    "rule-application",
    "rule-mode",
    "rule-sites",
  ]) {
    byId(id).disabled = Boolean(ruleAction);
  }
  byId("apply-rule").disabled = Boolean(ruleAction) || !ruleDraft?.preview;
}

function reconcileRules(message) {
  refreshing?.abort();
  refreshing = null;
  clearRules("Checking application rules…");
  byId("rule-notice").textContent = message;
  byId("rules-summary").focus();
  void refresh(true);
}

async function runRuleAction(op, fields, allows, accept) {
  if (!rulesOpen() || !canManageRules || !session || ruleAction) return;
  const current = session;
  const controller = new AbortController();
  const action = { controller };
  const active = () => ruleAction === action && session === current && rulesOpen();
  ruleAction = action;
  updateRuleButtons();
  renderRuleTrial(visibleRuleStatus);
  try {
    const confirmed = await request("auth/session", undefined, undefined, false, controller.signal);
    if (!active()) return;
    if (!sameSession(current, confirmed)) {
      view(null, sessionEnded);
      return;
    }
    const status = await request("firewall/status", undefined, undefined, true, controller.signal);
    if (!active()) return;
    if (!allows(status)) {
      reconcileRules("The firewall changed. Review the current rules before trying again.");
      return;
    }
    const result = await request(
      `firewall/${op}`,
      { op, ...fields },
      current.csrf,
      true,
      controller.signal
    );
    if (active()) accept(result, current, status);
  } catch (error) {
    if (active()) handleRuleError(error);
  } finally {
    if (ruleAction === action) {
      ruleAction = null;
      updateRuleButtons();
      renderRuleTrial(visibleRuleStatus);
    }
  }
}

function handleRuleError(error) {
  if (connectionEnded(error)) {
    view(null, sessionEnded);
  } else if (error.message === "invalid_request" && ruleDraft) {
    ruleDraft.preview = null;
    byId("rule-editor-message").textContent =
      "The firewall rejected the rule. Check its access and destinations.";
  } else {
    reconcileRules("The request could not be completed. Review the current firewall rules.");
  }
}

function ruleDraftFields(draft, op) {
  const id = draftApplication(draft);
  if (draft.targets && (op === "remove" || !newTargetAllowed(draft, id, visibleRuleStatus))) {
    if (op !== "remove") {
      byId("rule-editor-message").textContent = draft.targets.ids.has(id)
        ? "This application already has a rule. Open its Edit Rule button."
        : "Enter the exact desktop ID or absolute executable path.";
    }
    return null;
  }
  const fields = {
    target: { kind: "application", id },
    expected_revision: draft.revision,
    expected_incarnation: null,
  };
  if (op !== "remove") {
    fields.rule = readRuleInput();
    if (!Object.hasOwn(ruleModes, fields.rule.mode)) return null;
  }
  return fields;
}

function editRule(op) {
  const draft = ruleDraft;
  if (!draft || !ruleIdle(visibleRuleStatus) || draft.stamp !== visibleRulesStamp) return;
  const fields = ruleDraftFields(draft, op);
  if (!fields) return;
  const candidate = JSON.stringify([fields.target.id, fields.rule]);
  if (op === "apply" && (!draft.preview || draft.preview !== candidate)) return;
  if (op === "validate") draft.preview = null;
  const allows = (status) =>
    ruleDraft === draft &&
    ruleIdle(status) &&
    rulesStamp(status) === draft.stamp &&
    (!draft.targets || newTargetAllowed(draft, fields.target.id, status));
  void runRuleAction(op, fields, allows, (result, current, before) => {
    if (op === "validate") {
      if (ruleDraft !== draft) return;
      const validated =
        result?.can_activate === true &&
        JSON.stringify([draftApplication(draft), readRuleInput()]) === candidate;
      draft.preview = validated ? candidate : null;
      byId("rule-editor-message").textContent = validated
        ? "The firewall can try this rule. Keep the trial before its deadline to save the change."
        : "The firewall did not approve this rule.";
      return;
    }
    const pending = pendingRule(result?.pending);
    if (
      !rulesStamp(result) ||
      !pending ||
      result.rules_revision !== before.rules_revision ||
      result.status_revision === before.status_revision
    ) {
      reconcileRules(
        "Could not verify whether a trial started. Review the current firewall rules."
      );
      return;
    }
    ruleReceipt = { session: current, revision: pending.revision, deadline: pending.deadline };
    reconcileRules("");
  });
}

function finishRule(op) {
  const pending = ownedRuleTrial(visibleRuleStatus);
  if (!pending || (op === "confirm" && !pending.confirmable)) return;
  const allows = (status) => {
    const latest = ownedRuleTrial(status);
    return latest?.revision === pending.revision && (op === "rollback" || latest.confirmable);
  };
  void runRuleAction(
    op,
    { pending_revision: pending.revision },
    allows,
    (result, _current, before) => {
      if (
        !rulesStamp(result) ||
        result.pending !== undefined ||
        result.rules_revision === before.rules_revision ||
        result.status_revision === before.status_revision
      ) {
        reconcileRules("Could not verify the trial outcome. Review the current firewall rules.");
        return;
      }
      ruleReceipt = null;
      reconcileRules(
        op === "confirm" ? "Application rule saved." : "Application rule trial rolled back."
      );
    }
  );
}

byId("rule-mode").addEventListener("change", reviewRuleInput);
byId("rule-application").addEventListener("input", reviewRuleInput);
byId("add-rule").addEventListener("click", addApplicationRule);
byId("rule-sites").addEventListener("input", reviewRuleInput);
byId("rule-form").addEventListener("submit", (event) => {
  event.preventDefault();
  editRule("validate");
});
byId("rule-editor").addEventListener("cancel", (event) => {
  event.preventDefault();
  if (!ruleAction) closeRuleEditor();
});
byId("cancel-rule").addEventListener("click", () => {
  if (!ruleAction) closeRuleEditor();
});
byId("apply-rule").addEventListener("click", () => editRule("apply"));
byId("remove-rule").addEventListener("click", () => editRule("remove"));
byId("confirm-rule").addEventListener("click", () => finishRule("confirm"));
byId("rollback-rule").addEventListener("click", () => finishRule("rollback"));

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
  } else if (connectionEnded(error)) {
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
    if (connectionEnded(error)) {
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
  if (document.hidden) suspendReads();
  else void refresh();
});
window.addEventListener("offline", () => {
  if (session) view(null, sessionEnded);
});
function suspendReads() {
  refreshing?.abort();
  refreshing = null;
  resetReadAccess();
}

window.addEventListener("pagehide", () => {
  ruleReceipt = null;
  suspendReads();
});
window.addEventListener("pageshow", (event) => {
  if (event.persisted) void refresh();
});
if (authChannel) authChannel.onmessage = () => view(null, sessionEnded);

function showStatusError(error) {
  if (error.message === "stale_revision") {
    if (rulesOpen()) clearRules("Rules changed. Retrying…");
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

function sameSession(current, confirmed) {
  return confirmed.csrf === current.csrf && confirmed.role === current.role;
}

async function refresh(manual = false) {
  if (!session || refreshing || document.hidden) return;
  const current = session;
  const controller = new AbortController();
  refreshing = controller;
  try {
    const confirmed = await request("auth/session", undefined, undefined, false, controller.signal);
    if (refreshing !== controller) return;
    if (!sameSession(current, confirmed)) {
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
    void findReadAccess(current);
    pollActivity();
    refreshRules(current, status, manual);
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
