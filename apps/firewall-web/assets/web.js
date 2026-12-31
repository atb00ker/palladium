const byId = (id) => document.getElementById(id);
let session = null;
let disabled = false;
let refreshing = null;
let authVersion = 0;
const authChannel =
  typeof BroadcastChannel === "function" ? new BroadcastChannel("palladium-firewall-auth") : null;
const sessionEnded = "Connection ended. Sign in to reload firewall status.";
const firewallUnavailable =
  "The local firewall service is unavailable. Sign in again when it returns.";
const rulesPanel = byId("rules");
const containersPanel = byId("containers");
const activityPanel = byId("activity");
let accessDiscovery = null;
let accessChecked = false;
let rulesLoad = null;
let visibleRulesStamp = null;
let visibleRulesInventory;
const containerRuleReasons = new Map();
let visibleRuleStatus = null;
let visibleRulesHavePendingChanges = false;
let applicationTargets = null;
let canManageRules = false;
let canSwitchFirewall = false;
let canExportRules = false;
let canImportRules = false;
let importDraft = null;
let rulesExport = null;
let exportDownload = null;
let ruleDraft = null;
let ruleAction = null;
let ruleReceipt = null;
let containersLoad = null;
let containersExpiry = null;
let containersStatusStamp = null;
let renderedInventoryRevision = null;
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
  canSwitchFirewall = false;
  canExportRules = false;
  canImportRules = false;
  byId("export-rules").hidden = true;
  stopRulesExport();
  abortRuleAction();
  byId("rule-notice").textContent = "";
  clearRules();
  rulesPanel.open = false;
  rulesPanel.hidden = true;
  containersPanel.open = false;
  containersPanel.hidden = true;
  containersStatusStamp = null;
  stopContainerRead();
  activityAccess = null;
  resetActivityActions();
  clearActivity();
  activityPanel.open = false;
  activityPanel.hidden = true;
  byId("activity-filters").reset();
}

function showRulesAccess(current, permissions, operations) {
  rulesPanel.hidden = !(
    permissions.includes("policy.read") &&
    permissions.includes("status.read") &&
    operations.includes("rules") &&
    operations.includes("status")
  );
  const canWrite =
    !rulesPanel.hidden && current.role === "administrator" && permissions.includes("policy.manage");
  const canWriteRules = canWrite && permissions.includes("destinations.read");
  canSwitchFirewall =
    canWrite && ["switch", "confirm", "rollback"].every((op) => operations.includes(op));
  canManageRules =
    canWriteRules &&
    ["validate", "apply", "remove", "confirm", "rollback"].every((op) => operations.includes(op));
  canImportRules =
    canWriteRules &&
    ["export", "validate_replace", "replace", "confirm", "rollback"].every((op) =>
      operations.includes(op)
    );
  canExportRules =
    !rulesPanel.hidden &&
    permissions.includes("destinations.read") &&
    operations.includes("export");
  byId("export-rules").hidden = !canExportRules;
}

async function findReadAccess(current) {
  if (accessChecked || accessDiscovery || document.hidden) return;
  const controller = new AbortController();
  accessDiscovery = controller;
  try {
    const capabilities = await request(
      "firewall/capabilities",
      undefined,
      undefined,
      false,
      controller.signal
    );
    if (accessDiscovery !== controller || session !== current || document.hidden) return;
    const { operations, permissions } = capabilities;
    if (!Array.isArray(permissions) || !Array.isArray(operations)) return;
    accessChecked = true;
    showRulesAccess(current, permissions, operations);
    containersPanel.hidden = !canReadContainers(capabilities);
    if (window.location.hash === "#containers") followContainerLink();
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

const containersUnavailable = "Container inventory is unavailable.";
const containerMaxAge = 10_000;
const containerRuntimes = new Map([
  ["docker", "Docker"],
  ["podman", "Podman"],
]);
const containerReasons = new Map([
  ["container_stopped", "Container stopped"],
  ["first_packet_unverified", "First packet protection unverified"],
  ["missing_container", "Container missing"],
  ["repair_binding", "Binding needs attention"],
  ["runtime_offline", "Runtime unavailable"],
  ["unbound", "Container has no binding"],
]);

function canReadContainers(capabilities) {
  return (
    Array.isArray(capabilities?.permissions) &&
    capabilities.permissions.includes("policy.read") &&
    Array.isArray(capabilities.operations) &&
    capabilities.operations.includes("workloads")
  );
}

function containerCoverage(coverage, reason) {
  if (coverage === "offline" && reason !== "first_packet_unverified") return "Offline";
  if (coverage === "unsupported" && (reason === "first_packet_unverified" || reason === "unbound"))
    return "Unsupported";
  return null;
}

function projectContainer(row) {
  const { display_name: name, target, owner_uid: owner, instance, reason, coverage } = row;
  const id = target.id;
  const runtime = containerRuntimes.get(row.runtime);
  const status = containerCoverage(coverage, reason);
  const description = containerReasons.get(reason);
  if (
    typeof id !== "string" ||
    id.length !== 64 ||
    /[^0-9a-f]/u.test(id) ||
    !runtime ||
    !status ||
    !description ||
    !Number.isInteger(owner) ||
    owner < 0 ||
    owner >= 0xffffffff ||
    typeof instance !== "string" ||
    !instance ||
    instance.length > 128 ||
    /[^A-Za-z0-9_.-]/u.test(instance) ||
    typeof name !== "string" ||
    /\p{Cc}/u.test(name) ||
    new TextEncoder().encode(name).length > 256
  )
    return null;
  return { id, name, runtime, instance, owner, status, description };
}

function validInventoryRevision(revision) {
  return (
    typeof revision === "string" &&
    revision.length === 101 &&
    /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}:[0-9a-f]{64}$/u.test(revision)
  );
}

function projectContainers(snapshot, capabilities, stamp) {
  const revision = snapshot?.inventory_revision;
  if (
    !validInventoryRevision(revision) ||
    revision !== capabilities.revisions?.inventory_revision ||
    stamp !== rulesStamp(snapshot) ||
    stamp !== rulesStamp(capabilities.revisions) ||
    !Array.isArray(capabilities.workload_kinds) ||
    !capabilities.workload_kinds.includes("container") ||
    !Array.isArray(snapshot.workloads)
  )
    return null;
  const rows = new Map();
  for (const row of snapshot.workloads) {
    if (row?.target?.kind === "application") continue;
    if (row?.target?.kind !== "container") return null;
    const container = projectContainer(row);
    if (!container || rows.has(container.id)) return null;
    rows.set(container.id, container);
  }
  return { revision, containers: [...rows.values()] };
}

function containersOpen() {
  return !document.hidden && !containersPanel.hidden && containersPanel.open;
}

function clearContainers(message = "") {
  clearTimeout(containersExpiry);
  containersExpiry = null;
  renderedInventoryRevision = null;
  byId("container-entries").replaceChildren();
  byId("containers-message").textContent = message;
}

function stopContainerRead(message) {
  clearTimeout(containersLoad?.timer);
  containersLoad?.controller.abort();
  clearContainers(message);
}

function updateContainerStatus(status) {
  const stamp = rulesStamp(status);
  if (stamp === containersStatusStamp) return;
  containersStatusStamp = stamp;
  const message = stamp ? "Loading container inventory…" : containersUnavailable;
  stopContainerRead(containersOpen() ? message : "");
}

function renderContainerRow(container) {
  const row = document.createElement("li");
  const title = document.createElement("strong");
  title.textContent = container.name || "Unnamed Container";
  row.append(title);
  for (const text of [
    `${container.runtime} · ${container.instance} · UID ${container.owner}`,
    `${container.status} · ${container.description}`,
  ]) {
    const details = document.createElement("span");
    details.className = "rule-details";
    details.textContent = text;
    row.append(details);
  }
  row.append(workloadIdDisclosure(container.id));
  return row;
}

function workloadIdDisclosure(workloadId) {
  const disclosure = document.createElement("details");
  disclosure.className = "rule-details";
  const summary = document.createElement("summary");
  summary.textContent = "Workload ID";
  const id = document.createElement("code");
  id.textContent = workloadId;
  disclosure.append(summary, id);
  return disclosure;
}

function renderContainers(inventory, remaining) {
  if (!inventory || remaining <= 0) {
    clearContainers(containersUnavailable);
    return;
  }
  // Preserve native disclosure state and focus while the verified report is unchanged.
  if (renderedInventoryRevision !== inventory.revision) {
    const rows = inventory.containers.map(renderContainerRow);
    byId("container-entries").replaceChildren(...rows);
    byId("containers-message").textContent = rows.length ? "" : "No containers discovered.";
    renderedInventoryRevision = inventory.revision;
  }
  clearTimeout(containersExpiry);
  containersExpiry = setTimeout(() => clearContainers(containersUnavailable), remaining);
}

async function refreshContainers() {
  // An aborted request occupies the slot until it settles, including across hide and reopen.
  const stamp = containersStatusStamp;
  if (!session || !stamp || !containersOpen() || containersLoad) return;
  const current = session;
  const controller = new AbortController();
  const { signal } = controller;
  const deadline = performance.now() + containerMaxAge;
  const active = () => !signal.aborted && session === current && containersOpen();
  const timer = setTimeout(() => {
    if (active()) clearContainers(containersUnavailable);
    controller.abort();
  }, containerMaxAge);
  containersLoad = { controller, timer };
  try {
    const snapshot = await request("firewall/workloads", undefined, undefined, true, signal);
    if (!active()) return;
    const capabilities = await request("firewall/capabilities", undefined, undefined, true, signal);
    if (!active()) return;
    if (!canReadContainers(capabilities)) {
      containersPanel.hidden = true;
      containersPanel.open = false;
      clearContainers();
      return;
    }
    const confirmed = await request("auth/session", undefined, undefined, false, signal);
    if (!active()) return;
    if (!sameSession(current, confirmed)) {
      view(null, sessionEnded);
      return;
    }
    renderContainers(
      projectContainers(snapshot, capabilities, stamp),
      deadline - performance.now()
    );
  } catch (error) {
    if (!active()) return;
    if (connectionEnded(error)) view(null, sessionEnded);
    else clearContainers(containersUnavailable);
  } finally {
    clearTimeout(timer);
    containersLoad = null;
    if (containersStatusStamp !== stamp) void refreshContainers();
  }
}

function followContainerLink() {
  if (window.location.hash !== "#containers") {
    containersPanel.open = false;
    stopContainerRead();
  } else if (session && !document.hidden && !containersPanel.hidden) {
    containersPanel.open = true;
    containersPanel.scrollIntoView();
    void refreshContainers();
  }
}

containersPanel.addEventListener("toggle", () => {
  if (containersOpen()) {
    if (renderedInventoryRevision === null) {
      byId("containers-message").textContent = "Loading container inventory…";
    }
    void refreshContainers();
  } else stopContainerRead();
});
window.addEventListener("hashchange", followContainerLink);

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

function firewallSwitchReady(status) {
  return (
    canSwitchFirewall &&
    ruleIdle(status) &&
    visibleRulesStamp === rulesStamp(status) &&
    !visibleRulesHavePendingChanges
  );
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
  if (
    !ruleStatusValid(status) ||
    ruleReceipt?.session !== session ||
    !canFinishRuleTrial() ||
    (ruleReceipt.on !== undefined && status.on !== ruleReceipt.on)
  )
    return null;
  const pending = pendingRule(status.pending);
  return pending?.revision === ruleReceipt.revision &&
    pending.deadline === ruleReceipt.deadline &&
    (!ruleReceipt.containerRemoval || pending.effective === false) &&
    typeof pending.confirmable === "boolean"
    ? pending
    : null;
}

function renderRuleControls(status) {
  const button = byId("switch-firewall");
  button.hidden = !firewallSwitchReady(status);
  button.disabled = Boolean(ruleAction);
  button.textContent = button.hidden
    ? ""
    : status.on
      ? "Try Turning Firewall Off"
      : "Try Turning Firewall On";
  const owned = ownedRuleTrial(status);
  const deadline = byId("rules-deadline");
  const busy = Boolean(status && !ruleIdle(status));
  byId("rules-trial").hidden = !busy;
  byId("rules-trial-actions").hidden = !owned;
  byId("confirm-rule").disabled = !owned?.confirmable || Boolean(ruleAction);
  byId("rollback-rule").disabled = !owned || Boolean(ruleAction);
  byId("rules-trial-message").textContent = owned
    ? ruleReceipt.imageChanged
      ? "Keep or roll back your trial. Current effect of image rules is unavailable. Firewall deadline:"
      : "Keep or roll back your trial. Firewall deadline:"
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
  const apps = new Map();
  let hasContainers = false;
  for (const entry of snapshot.rules) {
    const target = entry?.target;
    if (target?.kind === "container") {
      hasContainers = true;
      continue;
    }
    if (
      target?.kind !== "application" ||
      !validApplicationId(target.id) ||
      !editableRule(entry) ||
      apps.has(target.id)
    )
      return null;
    apps.set(target.id, { mode: entry.saved_mode, sites: entry.sites });
  }
  // The Linux daemon uses exact application IDs for saved rules in both policy versions.
  return { version, apps, hasContainers, images: savedImageTargets(snapshot.image_rules) };
}

function savedImageTargets(rows = []) {
  if (!Array.isArray(rows)) return null;
  const images = new Map();
  for (const entry of rows) {
    const repository = entry?.repository;
    if (!validImageRepository(repository) || !editableRule(entry) || images.has(repository)) {
      return null;
    }
    images.set(repository, { mode: entry.saved_mode, sites: entry.sites });
  }
  return images;
}

function renderRuleRow(entry, status, canEdit) {
  const target = entry?.target;
  if (typeof target?.id !== "string" || !target.id) return null;
  const container = target.kind === "container";
  if (container ? !/^[0-9a-f]{64}$/.test(target.id) : target.kind !== "application") return null;

  const row = document.createElement("li");
  const title = document.createElement("strong");
  title.textContent = container ? "Container" : target.id;
  const details = document.createElement("span");
  details.className = "rule-details";
  const saved = ruleMode(entry.saved_mode, "None");
  const showMode = (effective) => {
    details.textContent = `Saved: ${saved} · Effective: ${effective}${entry.pending === true ? " · Pending Change" : ""}`;
  };
  row.append(title, details);
  if (container) {
    const disclosure = workloadIdDisclosure(target.id);
    const removal =
      canEdit && entry.pending === false && entry.saved_mode === "allow"
        ? stoppedContainerRemoval(target.id, status, disclosure)
        : null;
    containerRuleReasons.set(target.id, (observation) => {
      const reason = observation?.reason;
      showMode(status.on ? (containerReasons.get(reason) ?? "Unavailable") : "Inactive");
      removal?.(observation);
    });
    row.append(disclosure);
  } else {
    showMode(effectiveRuleMode(entry, status));
    if (canEdit) addRuleEditor(row, entry, status);
  }
  return row;
}

function stoppedContainerRemoval(id, status, disclosure) {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = "Try Removing Saved Rule";
  button.className = "legacy-rule-removal";
  button.hidden = true;
  const stamp = rulesStamp(status);
  let inventory = null;
  button.addEventListener("click", () => {
    const reviewedInventory = inventory;
    if (
      !reviewedInventory ||
      reviewedInventory !== visibleRulesInventory ||
      stamp !== visibleRulesStamp ||
      ruleDraft ||
      importDraft ||
      !ruleIdle(visibleRuleStatus)
    )
      return;
    void runRuleAction(
      "remove",
      {
        target: { kind: "container", id },
        expected_revision: status.rules_revision,
        expected_incarnation: null,
      },
      (latest) =>
        inventory === reviewedInventory &&
        visibleRulesStamp === stamp &&
        ruleIdle(latest) &&
        rulesStamp(latest) === stamp &&
        latest.inventory_revision === reviewedInventory,
      (result, current, before) =>
        acknowledgeRuleTrial(result, current, before, { containerRemoval: true })
    );
  });
  disclosure.append(button);
  return (entry) => {
    inventory =
      entry?.saved_mode === "allow" &&
      entry.pending === false &&
      entry.coverage === "offline" &&
      (entry.reason === "container_stopped" || entry.reason === "missing_container") &&
      validInventoryRevision(visibleRulesInventory)
        ? visibleRulesInventory
        : null;
    button.hidden = !inventory;
  };
}

function showContainerRuleReasons(snapshot) {
  for (const show of containerRuleReasons.values()) show();
  if (!snapshot?.inventory_revision) return;
  const seen = new Set();
  for (const entry of snapshot.rules) {
    if (entry?.target?.kind !== "container") continue;
    const id = entry.target.id;
    containerRuleReasons.get(id)?.(seen.has(id) ? undefined : entry);
    seen.add(id);
  }
}

function validImageRepository(repository) {
  return (
    typeof repository === "string" &&
    repository.length <= 512 &&
    repository.includes("/") &&
    !/\p{Cc}/u.test(repository)
  );
}

function renderImageRuleRow(entry, status) {
  const repository = entry?.repository;
  if (!validImageRepository(repository)) return null;
  const row = document.createElement("li");
  const title = document.createElement("strong");
  title.textContent = repository;
  const details = document.createElement("span");
  details.className = "rule-details";
  const saved = ruleMode(entry.saved_mode, "None");
  const effective = status.on ? "Unavailable" : "Inactive";
  details.textContent = `Saved: ${saved} · Effective: ${effective}${entry.pending === true ? " · Pending Change" : ""}`;
  row.append(title, details);
  if (importReady(status) && applicationTargets.images.has(repository)) {
    const edit = document.createElement("button");
    edit.type = "button";
    edit.textContent = "Edit";
    edit.setAttribute("aria-label", `Edit image rule for ${repository}`);
    edit.addEventListener("click", () => openImageRule(repository));
    row.append(edit);
  }
  return row;
}

function renderRules(snapshot, status) {
  const canEdit = ruleIdle(status) && !visibleRulesHavePendingChanges;
  applicationTargets =
    canEdit && (canManageRules || canImportRules)
      ? savedApplicationTargets(snapshot, status)
      : null;
  byId("add-rule").hidden = !canManageRules || !applicationTargets;
  byId("add-image-rule").hidden = !importReady(status);
  byId("import-rules").hidden = !importReady(status);
  containerRuleReasons.clear();
  const rows = snapshot.rules
    .map((entry) => renderRuleRow(entry, status, canEdit && canManageRules))
    .filter(Boolean);
  if (Array.isArray(snapshot.image_rules)) {
    for (const entry of snapshot.image_rules) {
      const row = renderImageRuleRow(entry, status);
      if (row) rows.push(row);
    }
  }
  byId("rules-entries").replaceChildren(...rows);
  byId("rules-message").textContent = rows.length ? "" : "No firewall rules.";
  showContainerRuleReasons(snapshot);
}

function clearRules(message = "") {
  rulesLoad?.controller.abort();
  rulesLoad = null;
  visibleRulesStamp = null;
  visibleRulesInventory = undefined;
  containerRuleReasons.clear();
  visibleRuleStatus = null;
  visibleRulesHavePendingChanges = false;
  applicationTargets = null;
  byId("add-rule").hidden = true;
  byId("add-image-rule").hidden = true;
  byId("import-rules").hidden = true;
  closeRuleEditor();
  closeRulesImport();
  renderRuleControls(null);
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
  const inventory = status.inventory_revision ?? null;
  if (rulesLoad?.stamp === stamp && rulesLoad.inventory === inventory) return;
  if (!manual && visibleRulesStamp === stamp) {
    updateRuleStatus(status);
    if (visibleRulesInventory === inventory || !containerRuleReasons.size) return;
    rulesLoad?.controller.abort();
    visibleRulesInventory = undefined;
    showContainerRuleReasons();
  } else {
    clearRules("Loading firewall rules…");
  }
  const load = { stamp, inventory, controller: new AbortController() };
  rulesLoad = load;
  void loadRules(current, status, manual, load);
}

function applyRulesSnapshot(snapshot, status, stamp, inventory) {
  visibleRulesInventory = inventory;
  if (visibleRulesStamp === stamp) {
    showContainerRuleReasons(snapshot);
    return;
  }
  visibleRulesStamp = stamp;
  visibleRulesHavePendingChanges = snapshot.rules.some((entry) => entry?.pending === true);
  updateRuleStatus(status);
  renderRules(snapshot, status);
}

async function loadRules(current, status, manual, load) {
  const { stamp, inventory, controller } = load;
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
    if ((snapshot.inventory_revision ?? null) !== inventory) return;
    const confirmed = await request("auth/session", undefined, undefined, false, controller.signal);
    if (!currentLoad()) return;
    if (!sameSession(current, confirmed)) {
      view(null, sessionEnded);
      return;
    }
    applyRulesSnapshot(snapshot, status, stamp, inventory);
  } catch (error) {
    if (!currentLoad()) return;
    if (connectionEnded(error)) {
      view(null, sessionEnded);
    } else {
      clearRules("Could not load firewall rules. Retrying…");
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
    stopRulesExport();
    clearRules();
    byId("rule-notice").textContent = "";
  }
});

function backupRule(rule) {
  if (typeof rule?.mode !== "string" || !Object.hasOwn(ruleModes, rule.mode)) return null;
  const { mode, sites = [] } = rule;
  // Keep the daemon's exact site spellings, including CIDRs with leading zeroes in the prefix.
  if (
    !Array.isArray(sites) ||
    usesSites(mode) !== Boolean(sites.length) ||
    !sites.every((site) => typeof site === "string" && site && !/\p{Cc}/u.test(site))
  )
    return null;
  return rule.sites === undefined ? { mode } : { mode, sites };
}

function backupApplication(entry) {
  if (!validApplicationId(entry?.app)) return null;
  const rule = backupRule(entry);
  if (!rule) return null;
  const app = { app: entry.app, ...rule };
  if (entry.networks !== undefined) {
    if (typeof entry.networks?.wifi !== "boolean" || typeof entry.networks?.mobile !== "boolean")
      return null;
    app.networks = { wifi: entry.networks.wifi, mobile: entry.networks.mobile };
  }
  if (entry.skip_exit !== undefined) {
    if (typeof entry.skip_exit !== "boolean") return null;
    app.skip_exit = entry.skip_exit;
  }
  return app;
}

function backupContainer(entry) {
  const rule = backupRule(entry?.rule);
  if (
    typeof entry?.id !== "string" ||
    entry.id.length !== 64 ||
    /[^0-9a-f]/u.test(entry.id) ||
    rule?.mode !== "allow"
  )
    return null;
  return { id: entry.id, rule };
}

function backupImagePolicy(policy) {
  if (
    policy?.version !== 1 ||
    !policy.image_rules ||
    typeof policy.image_rules !== "object" ||
    Array.isArray(policy.image_rules)
  )
    return null;
  const entries = [];
  for (const [repository, value] of Object.entries(policy.image_rules)) {
    const rule = backupRule(value);
    if (!rule || !validImageRepository(repository)) return null;
    entries.push([repository, rule]);
  }
  return { version: 1, image_rules: Object.fromEntries(entries) };
}

function rulesOnlyBackup(payload) {
  if (
    payload?.version !== 2 ||
    !Array.isArray(payload.policy?.apps) ||
    !Array.isArray(payload.containers)
  )
    return null;
  const { version } = payload.policy;
  if (version !== undefined && version !== 1 && version !== 2) return null;
  const apps = payload.policy.apps.map(backupApplication);
  const containers = payload.containers.map(backupContainer);
  if (
    apps.includes(null) ||
    containers.includes(null) ||
    new Set(apps.map((entry) => entry.app)).size !== apps.length ||
    new Set(containers.map((entry) => entry.id)).size !== containers.length
  )
    return null;
  const backup = {
    version: 2,
    policy: version === undefined ? { apps } : { version, apps },
    containers,
  };
  if (payload.image_policy !== undefined) {
    const imagePolicy = backupImagePolicy(payload.image_policy);
    if (!imagePolicy) return null;
    backup.image_policy = imagePolicy;
  }
  return backup;
}

function revokeRulesDownload() {
  if (!exportDownload) return;
  clearTimeout(exportDownload.timer);
  URL.revokeObjectURL(exportDownload.url);
  exportDownload = null;
}

function stopRulesExport() {
  rulesExport?.abort();
  rulesExport = null;
  revokeRulesDownload();
  byId("export-rules").disabled = false;
  byId("rules-export-message").textContent = "";
}

function downloadRules(backup) {
  revokeRulesDownload();
  const url = URL.createObjectURL(new Blob([JSON.stringify(backup)], { type: "application/json" }));
  exportDownload = { url, timer: setTimeout(revokeRulesDownload, 1000) };
  const link = document.createElement("a");
  link.href = url;
  link.download = "palladium-rules.json";
  document.body.append(link);
  try {
    link.click();
  } finally {
    link.remove();
  }
}

async function exportRules() {
  if (!session || !canExportRules || rulesExport || !rulesOpen()) return;
  const current = session;
  const controller = new AbortController();
  const active = () => rulesExport === controller && session === current && rulesOpen();
  const button = byId("export-rules");
  const message = byId("rules-export-message");
  rulesExport = controller;
  button.disabled = true;
  message.textContent = "";
  try {
    const payload = await request("firewall/export", undefined, undefined, true, controller.signal);
    if (!active()) return;
    const backup = rulesOnlyBackup(payload);
    if (!backup) {
      message.textContent = "The firewall returned an invalid rules backup.";
      return;
    }
    const confirmed = await request("auth/session", undefined, undefined, false, controller.signal);
    if (!active()) return;
    if (!sameSession(current, confirmed)) {
      view(null, sessionEnded);
      return;
    }
    downloadRules(backup);
    message.textContent = "Rules download started.";
  } catch (error) {
    if (!active()) return;
    if (connectionEnded(error)) view(null, sessionEnded);
    else message.textContent = "Could not export firewall rules.";
  } finally {
    if (rulesExport === controller) {
      rulesExport = null;
      button.disabled = false;
    }
  }
}

byId("export-rules").addEventListener("click", () => void exportRules());

// Match the firewall HTTP and Unix bounds, including the adapter's UUID session field.
const maxRulesRequest = 1 << 20;

function importReady(status) {
  return (
    canImportRules &&
    ruleIdle(status) &&
    applicationTargets?.images &&
    !applicationTargets.hasContainers &&
    applicationTargets.version === savedPolicyVersion(status)
  );
}

function openRulesImport() {
  openRulesReplacement(null);
}

function openImageRule(repository = null) {
  const rule = applicationTargets?.images?.get(repository);
  if (repository !== null && !rule) return;
  openRulesReplacement({ repository, rule });
}

function openRulesReplacement(image) {
  if (!rulesOpen() || !importReady(visibleRuleStatus) || ruleAction || ruleDraft || importDraft)
    return;
  importDraft = {
    targets: applicationTargets,
    stamp: visibleRulesStamp,
    revision: visibleRuleStatus.rules_revision,
    preview: null,
    reading: null,
    image,
  };
  byId("rules-import-heading").textContent = image
    ? image.repository === null
      ? "Add Image Rule"
      : "Edit Image Rule"
    : "Import Rules";
  byId("rules-import-file-fields").hidden = Boolean(image);
  byId("image-rule-fields").hidden = !image;
  byId("image-rule-repository").value = image?.repository ?? "";
  byId("image-rule-repository").readOnly = Boolean(image?.repository);
  byId("image-rule-mode").value = image?.rule?.mode ?? "";
  byId("image-rule-sites").value = image?.rule?.sites.join("\n") ?? "";
  byId("remove-image-rule").hidden = !image?.repository;
  byId("preview-import").textContent = image ? "Preview" : "Preview Import";
  byId("try-import").textContent = image ? "Try Change" : "Try Import";
  updateImportButtons();
  byId("rules-import").showModal();
}

function clearImportPreview(message = "") {
  if (importDraft) importDraft.preview = null;
  byId("rules-import-summary").replaceChildren();
  byId("rules-import-message").textContent = message;
  updateImportButtons();
}

function closeRulesImport() {
  importDraft?.reading?.abort();
  importDraft = null;
  const dialog = byId("rules-import");
  if (dialog.open) dialog.close();
  byId("rules-import-file").value = "";
  clearImportPreview();
}

function updateImportButtons() {
  const busy = Boolean(ruleAction || importDraft?.reading);
  const image = Boolean(importDraft?.image);
  const usingSites = image && usesSites(byId("image-rule-mode").value);
  byId("rules-import-file").disabled = busy || image;
  byId("image-rule-repository").disabled = busy || !image;
  byId("image-rule-mode").disabled = busy || !image;
  byId("image-rule-sites-label").hidden = !usingSites;
  byId("image-rule-sites").hidden = !usingSites;
  byId("image-rule-sites").required = usingSites;
  byId("image-rule-sites").disabled = busy || !usingSites;
  byId("remove-image-rule").disabled = busy;
  byId("preview-import").disabled = busy;
  byId("cancel-import").disabled = ruleAction?.op === "replace";
  byId("try-import").disabled = busy || !importDraft?.preview;
}

function importCurrent(draft, status) {
  return (
    importDraft === draft &&
    rulesOpen() &&
    importReady(status) &&
    applicationTargets === draft.targets &&
    rulesStamp(status) === draft.stamp
  );
}

function sameBackupValues(left, right) {
  if (left === right) return true;
  if (
    !left ||
    !right ||
    typeof left !== "object" ||
    typeof right !== "object" ||
    Array.isArray(left) !== Array.isArray(right)
  )
    return false;
  const keys = Object.keys(right);
  return (
    keys.length === Object.keys(left).length &&
    keys.every((key) => Object.hasOwn(left, key) && sameBackupValues(left[key], right[key]))
  );
}

function jsonStringEnd(text, start) {
  let end = start + 1;
  while (end < text.length && text[end] !== '"') end += text[end] === "\\" ? 2 : 1;
  return end;
}

function hasDuplicateJsonKeys(text) {
  // JSON.parse has checked the syntax. Every colon outside a string follows an object key.
  const objects = [];
  let start = 0;
  let end = 0;
  for (let index = 0; index < text.length; index += 1) {
    switch (text[index]) {
      case "{":
        objects.push(new Set());
        break;
      case "}":
        objects.pop();
        break;
      case '"':
        start = index;
        end = jsonStringEnd(text, start);
        index = end;
        break;
      case ":": {
        const keys = objects.at(-1);
        const key = JSON.parse(text.slice(start, end + 1));
        if (keys.has(key)) return true;
        keys.add(key);
        break;
      }
    }
  }
  return false;
}

async function selectedRuleBackup(file) {
  if (!file || file.size >= maxRulesRequest) return null;
  try {
    const bytes = await file.arrayBuffer();
    if (bytes.byteLength >= maxRulesRequest) return null;
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    const parsed = JSON.parse(text);
    if (hasDuplicateJsonKeys(text)) return null;
    const backup = rulesOnlyBackup(parsed);
    return backup && !backup.containers.length && sameBackupValues(parsed, backup) ? backup : null;
  } catch {
    return null;
  }
}

function importFits(fields) {
  // validate_replace is the longer of the two operation names.
  const wire = { version: 2, session: "0".repeat(36), op: "validate_replace", ...fields };
  return new TextEncoder().encode(JSON.stringify(wire)).length < maxRulesRequest;
}

function matchesSavedApplications(backup, targets) {
  return (
    backup &&
    !backup.containers.length &&
    (backup.policy.version ?? 1) === targets.version &&
    backup.policy.apps.length === targets.apps.size &&
    backup.policy.apps.every((app) => {
      const saved = targets.apps.get(app.app);
      return saved?.mode === app.mode && sameBackupValues(saved.sites, app.sites ?? []);
    })
  );
}

function imageBackupRules(backup) {
  return new Map(
    Object.entries(backup.image_policy?.image_rules ?? {}).map(([repository, rule]) => [
      repository,
      { mode: rule.mode, sites: rule.sites ?? [] },
    ])
  );
}

function matchesSavedImages(backup, saved) {
  const images = imageBackupRules(backup);
  return (
    images.size === saved.size &&
    [...images].every(([repository, rule]) => sameBackupValues(saved.get(repository), rule))
  );
}

async function readImportFile(file, draft) {
  const backup = await selectedRuleBackup(file);
  if (!importCurrent(draft, visibleRuleStatus)) return null;
  if (!backup || !importFits({ expected_revision: draft.revision, backup })) {
    clearImportPreview("Choose a valid versioned rules backup smaller than 1 MiB.");
    return null;
  }
  if (draft.targets.images.size && !backup.image_policy) {
    clearImportPreview("Include the image policy explicitly to replace saved image rules.");
    return null;
  }
  return backup;
}

async function exportForReplacement(draft, signal) {
  // Export lacks revision fields, so compare it to the reviewed Rules projection.
  const exported = await request("firewall/export", undefined, undefined, true, signal);
  if (!importCurrent(draft, visibleRuleStatus)) return null;
  const before = rulesOnlyBackup(exported);
  if (!matchesSavedApplications(before, draft.targets)) {
    reconcileRules("Could not verify the saved application rules. Review the current rules.");
    return null;
  }
  if (!matchesSavedImages(before, draft.targets.images)) {
    reconcileRules("Could not verify the saved image rules. Review the current rules.");
    return null;
  }
  return before;
}

function editImageBackup(before, { repository, rule }) {
  const rules = new Map(Object.entries(before.image_policy?.image_rules ?? {}));
  if (rule) rules.set(repository, rule);
  else rules.delete(repository);
  return { ...before, image_policy: { version: 1, image_rules: Object.fromEntries(rules) } };
}

async function previewRulesReplacement(file, imageEdit = null) {
  const draft = importDraft;
  if (!draft || ruleAction || draft.reading || !importCurrent(draft, visibleRuleStatus)) return;
  clearImportPreview();
  byId("rules-import-file").value = "";
  const controller = new AbortController();
  draft.reading = controller;
  updateImportButtons();
  try {
    const imported = imageEdit ? null : await readImportFile(file, draft);
    if (!imageEdit && !imported) return;
    const before = await exportForReplacement(draft, controller.signal);
    if (!before) return;
    const backup = imageEdit ? editImageBackup(before, imageEdit) : imported;
    const fields = { expected_revision: draft.revision, backup };
    if (!importFits(fields)) {
      clearImportPreview("The revised rules exceed the firewall request limit.");
      return;
    }
    draft.reading = null;
    void runRuleAction(
      "validate_replace",
      fields,
      (status) => importCurrent(draft, status),
      (result) => {
        showImportPreview(draft, fields, before, result);
      }
    );
  } catch (error) {
    if (importCurrent(draft, visibleRuleStatus)) handleRuleError(error);
  } finally {
    if (draft.reading === controller) {
      draft.reading = null;
      updateImportButtons();
    }
  }
}

function previewImageRule(remove = false) {
  const image = importDraft?.image;
  if (!image) return;
  const repository = image.repository ?? byId("image-rule-repository").value.trim();
  if (
    !validImageRepository(repository) ||
    (remove && !image.repository) ||
    (!image.repository && importDraft.targets.images.has(repository))
  ) {
    clearImportPreview("Choose a new repository or edit its saved rule.");
    return;
  }
  const rule = remove ? null : backupRule(readRuleInput("image-rule"));
  if (!remove && !rule) {
    clearImportPreview("Choose access and enter destinations if the rule needs them.");
    return;
  }
  void previewRulesReplacement(null, { repository, rule });
}

function importDiff(before, after) {
  const names = [...after.keys()];
  return [
    ["Added", names.filter((name) => !before.has(name))],
    [
      "Changed",
      names.filter(
        (name) => before.has(name) && !sameBackupValues(before.get(name), after.get(name))
      ),
    ],
    ["Removed", [...before.keys()].filter((name) => !after.has(name))],
  ];
}

function importSummary(diff, section = "") {
  return diff.map(([label, entries]) => {
    const names = entries.slice(0, 8);
    const remaining =
      entries.length > names.length ? ` and ${entries.length - names.length} more` : "";
    return `${label}${section}: ${entries.length}${names.length ? ` (${names.join(", ")}${remaining})` : ""}`;
  });
}

function siteScope(version) {
  return version === 1 ? "Public destinations only" : "Private and public destinations";
}

function verifiedMigration(changes) {
  return (
    Array.isArray(changes) &&
    changes.every(
      (change) =>
        validApplicationId(change?.application) &&
        [change.before, change.after].every(
          (side) =>
            typeof side?.rule_mode === "string" &&
            Object.hasOwn(ruleModes, side.rule_mode) &&
            typeof side.private_mode === "string" &&
            Object.hasOwn(ruleModes, side.private_mode) &&
            Array.isArray(side.dns) &&
            side.dns.every(
              (entry) => typeof entry?.address === "string" && typeof entry.allowed === "boolean"
            )
        )
    )
  );
}

function verifiedImportPreview(result, { from, to, imageChanged }) {
  const scope = to === 1 ? "legacy_public_only" : "private_and_public";
  return (
    result?.can_activate === true &&
    result.previous_policy_version === from &&
    result.policy_version === to &&
    result.destination_scope === scope &&
    (!imageChanged || result.image_policy_effective === false) &&
    (from === to || verifiedMigration(result.application_changes))
  );
}

function showImportPreview(draft, fields, before, result) {
  if (!importCurrent(draft, visibleRuleStatus)) return;
  const from = draft.targets.version;
  const to = fields.backup.policy.version ?? 1;
  const imageDiff = importDiff(imageBackupRules(before), imageBackupRules(fields.backup));
  const imageChanged = imageDiff.some(([, names]) => names.length);
  if (!verifiedImportPreview(result, { from, to, imageChanged })) {
    clearImportPreview("The firewall did not verify this replacement preview.");
    return;
  }
  const appRules = (apps) => new Map(apps.map((app) => [app.app, app]));
  const diff = importDiff(appRules(before.policy.apps), appRules(fields.backup.policy.apps));
  const summary = draft.image ? [] : importSummary(diff);
  if (imageChanged) {
    summary.push(
      ...importSummary(imageDiff, " image rules"),
      "Current effect of image rules: Unavailable."
    );
  }
  if (!draft.image)
    summary.push(
      from === to
        ? `Policy version ${to}: ${siteScope(to)}`
        : `Policy version ${from} → ${to}: ${siteScope(from)} → ${siteScope(to)}. The firewall reports ${result.application_changes.length} application changes to rule, private-network or DNS behavior.`
    );
  if (
    !diff.some(([, apps]) => apps.length) &&
    !sameBackupValues(before.policy.apps, fields.backup.policy.apps)
  ) {
    summary.push("The order or representation of the application rules changed.");
  }
  const items = summary.map((line) => {
    const item = document.createElement("li");
    item.textContent = line;
    return item;
  });
  byId("rules-import-summary").replaceChildren(...items);
  const changed =
    from !== to ||
    imageChanged ||
    diff.some(([, apps]) => apps.length) ||
    !sameBackupValues(before.policy.apps, fields.backup.policy.apps);
  byId("rules-import-message").textContent = changed
    ? "Review the changes before starting a trial."
    : before.image_policy
      ? "The backup matches the saved firewall rules."
      : "The backup matches the saved application rules.";
  draft.preview = changed ? { fields, imageChanged } : null;
}

function tryRulesImport() {
  const draft = importDraft;
  if (!draft?.preview || !importCurrent(draft, visibleRuleStatus)) return;
  const { fields, imageChanged } = draft.preview;
  void runRuleAction(
    "replace",
    fields,
    (status) => importCurrent(draft, status),
    (result, current, before) =>
      acknowledgeRuleTrial(result, current, before, {
        imported: true,
        imageChanged,
        imageEdited: Boolean(draft.image),
      })
  );
}

function cancelRulesImport() {
  if (ruleAction?.op === "replace") return;
  if (ruleAction?.op === "validate_replace") abortRuleAction();
  closeRulesImport();
}

byId("import-rules").addEventListener("click", openRulesImport);
byId("add-image-rule").addEventListener("click", () => openImageRule());
byId("remove-image-rule").addEventListener("click", () => previewImageRule(true));
byId("image-rule-fields").addEventListener("input", () => clearImportPreview());
byId("rules-import-file").addEventListener("change", () => clearImportPreview());
byId("rules-import-form").addEventListener("submit", (event) => {
  event.preventDefault();
  if (importDraft?.image) previewImageRule();
  else void previewRulesReplacement(byId("rules-import-file").files?.[0]);
});
byId("try-import").addEventListener("click", tryRulesImport);
byId("cancel-import").addEventListener("click", cancelRulesImport);
byId("rules-import").addEventListener("cancel", (event) => {
  event.preventDefault();
  cancelRulesImport();
});

function updateRuleStatus(status) {
  visibleRuleStatus = status;
  byId("add-rule").hidden =
    !canManageRules ||
    !applicationTargets ||
    !ruleIdle(status) ||
    applicationTargets.version !== savedPolicyVersion(status);
  byId("import-rules").hidden = !importReady(status);
  byId("add-image-rule").hidden = !importReady(status);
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
  renderRuleControls(status);
}

function closeRuleEditor() {
  ruleDraft = null;
  const editor = byId("rule-editor");
  if (editor.open) editor.close();
  byId("rule-form").reset();
  byId("rule-application").value = "";
  byId("rule-target").textContent = "";
  byId("rule-editor-message").textContent = "";
  byId("rule-sites-help").open = false;
  byId("apply-rule").disabled = true;
}

function abortRuleAction() {
  ruleAction?.controller.abort();
  ruleAction = null;
}

function reviewRuleInput() {
  if (!ruleDraft) return;
  ruleDraft.preview = null;
  const mode = byId("rule-mode").value;
  const sitesVisible = usesSites(mode);
  byId("rule-sites-label").hidden = !sitesVisible;
  byId("rule-sites").hidden = !sitesVisible;
  byId("rule-sites").required = sitesVisible;
  const help = byId("rule-sites-help");
  help.hidden = !sitesVisible;
  if (!sitesVisible) help.open = false;
  byId("rule-sites-help-limit").hidden = mode !== "limit";
  byId("rule-sites-help-except").hidden = mode !== "except";
  byId("rule-editor-message").textContent = "";
  updateRuleButtons();
}

function openRuleEditor(selected) {
  if (
    !rulesOpen() ||
    !canManageRules ||
    ruleAction ||
    ruleDraft ||
    importDraft ||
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
  if (
    !canManageRules ||
    !applicationTargets ||
    savedPolicyVersion(visibleRuleStatus) !== applicationTargets.version
  )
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
    !draft.targets.apps.has(id)
  );
}

function readRuleInput(prefix = "rule") {
  const mode = byId(`${prefix}-mode`).value;
  const sites = usesSites(mode)
    ? byId(`${prefix}-sites`)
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
  updateImportButtons();
}

function reconcileRules(message) {
  refreshing?.controller.abort();
  refreshing = null;
  updateContainerStatus(null);
  clearRules("Checking application rules…");
  byId("rule-notice").textContent = message;
  byId("rules-summary").focus();
  void refresh(true);
}

function canFinishRuleTrial() {
  if (!ruleReceipt) return false;
  if (ruleReceipt.on !== undefined) return canSwitchFirewall;
  return ruleReceipt.imported ? canImportRules : canManageRules;
}

function ruleActionAllowed(op) {
  if (op === "switch") return canSwitchFirewall;
  if (op === "validate_replace" || op === "replace") return canImportRules;
  if (op === "confirm" || op === "rollback") return canFinishRuleTrial();
  return canManageRules;
}

async function runRuleAction(op, fields, allows, accept) {
  if (!rulesOpen() || !ruleActionAllowed(op) || !session || ruleAction) return;
  const current = session;
  const controller = new AbortController();
  const action = { controller, op };
  const active = () => ruleAction === action && session === current && rulesOpen();
  ruleAction = action;
  updateRuleButtons();
  renderRuleControls(visibleRuleStatus);
  try {
    const confirmed = await request("auth/session", undefined, undefined, false, controller.signal);
    if (!active()) return;
    if (!sameSession(current, confirmed)) {
      view(null, sessionEnded);
      return;
    }
    const status = await request("firewall/status", undefined, undefined, true, controller.signal);
    if (!active()) return;
    if (rulesStamp(status) !== containersStatusStamp) updateContainerStatus(null);
    if (!allows(status)) {
      reconcileRules("The firewall changed. Review the current rules before trying again.");
      return;
    }
    const result = await request(
      `firewall/${op.replaceAll("_", "-")}`,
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
      renderRuleControls(visibleRuleStatus);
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
  } else if (error.message === "invalid_request" && importDraft) {
    clearImportPreview("The firewall rejected the rules backup.");
  } else {
    reconcileRules("The request could not be completed. Review the current firewall rules.");
  }
}

function switchFirewall() {
  const before = visibleRuleStatus;
  if (!firewallSwitchReady(before) || ruleDraft || importDraft) return;
  const stamp = visibleRulesStamp;
  const on = !before.on;
  void runRuleAction(
    "switch",
    { on, expected_revision: before.rules_revision },
    (status) => visibleRulesStamp === stamp && firewallSwitchReady(status) && status.on === !on,
    (result, current, status) => acknowledgeRuleTrial(result, current, status, { on })
  );
}

function ruleDraftFields(draft, op) {
  const id = draftApplication(draft);
  if (draft.targets && (op === "remove" || !newTargetAllowed(draft, id, visibleRuleStatus))) {
    if (op !== "remove") {
      byId("rule-editor-message").textContent = draft.targets.apps.has(id)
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
    acknowledgeRuleTrial(result, current, before);
  });
}

function acknowledgeRuleTrial(result, current, before, change = {}) {
  const pending = pendingRule(result?.pending);
  if (
    !rulesStamp(result) ||
    !pending ||
    (change.containerRemoval && pending.effective) ||
    result.rules_revision !== before.rules_revision ||
    result.status_revision === before.status_revision ||
    (change.on !== undefined && pending.revision !== result.status_revision)
  ) {
    reconcileRules("Could not verify whether a trial started. Review the current firewall rules.");
    return;
  }
  ruleReceipt = {
    ...change,
    session: current,
    revision: pending.revision,
    deadline: pending.deadline,
  };
  reconcileRules("");
}

function resolvedRuleMessage(op, { imported, imageChanged, imageEdited, on, containerRemoval }) {
  const outcome = (saved, rolledBack) => (op === "confirm" ? saved : rolledBack);
  if (on !== undefined) {
    return outcome(
      on ? "Firewall turned on." : "Firewall turned off.",
      "Firewall trial rolled back."
    );
  }
  if (imageEdited) return outcome("Image rule saved.", "Image rule trial rolled back.");
  if (imageChanged)
    return outcome(
      "Firewall rules imported. Current effect of image rules is unavailable.",
      "Firewall rules import rolled back."
    );
  if (imported)
    return outcome("Application rules imported.", "Application rules import rolled back.");
  if (containerRemoval)
    return outcome("Saved container rule removed.", "Container rule removal rolled back.");
  return outcome("Application rule saved.", "Application rule trial rolled back.");
}

function finishRule(op) {
  const pending = ownedRuleTrial(visibleRuleStatus);
  if (!pending || (op === "confirm" && !pending.confirmable)) return;
  const message = resolvedRuleMessage(op, ruleReceipt);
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
      reconcileRules(message);
    }
  );
}

byId("rule-mode").addEventListener("change", reviewRuleInput);
byId("rule-application").addEventListener("input", reviewRuleInput);
byId("add-rule").addEventListener("click", addApplicationRule);
byId("switch-firewall").addEventListener("click", switchFirewall);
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
  byId("activity-recovery").hidden = true;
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
    byId("activity-recovery").hidden = page.recovered !== true;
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
  refreshing?.controller.abort();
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
    updateContainerStatus(null);
    byId("status").textContent = "Checking Firewall";
    byId("message").textContent = "Firewall state changed. Refresh to try again.";
    return;
  }
  view(null, error.message === "firewall_unavailable" ? firewallUnavailable : sessionEnded);
}

function sameSession(current, confirmed) {
  return confirmed.csrf === current.csrf && confirmed.role === current.role;
}

async function refresh(manual = false) {
  if (!session || document.hidden || (refreshing && (!manual || refreshing.manual))) return;
  refreshing?.controller.abort();
  const current = session;
  const controller = new AbortController();
  const pending = { controller, manual };
  refreshing = pending;
  try {
    const confirmed = await request("auth/session", undefined, undefined, false, controller.signal);
    if (refreshing !== pending) return;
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
    if (refreshing !== pending || document.hidden) return;
    const statusText = status.enforcing ? "Firewall On" : "Enforcement Unavailable";
    byId("status").textContent = status.on ? statusText : "Firewall Off";
    byId("message").textContent = "";
    updateContainerStatus(status);
    void findReadAccess(current);
    pollActivity();
    void refreshContainers();
    refreshRules(current, status, manual);
  } catch (error) {
    if (refreshing !== pending) return;
    showStatusError(error);
  } finally {
    if (refreshing === pending) refreshing = null;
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
        : error.message === "firewall_unavailable"
          ? firewallUnavailable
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
  if (session?.role !== "administrator") return;
  const { csrf } = session;
  view(null, "Disabling Web Access…");
  byId("sign-in").hidden = true;
  const version = authVersion;
  try {
    const result = await request(
      "auth/disable",
      { confirm: true },
      csrf,
      false,
      AbortSignal.timeout(30_000)
    );
    if (version !== authVersion) return;
    if (result?.disabled !== true || typeof result.rollback_checked !== "boolean") {
      throw new Error("invalid_shutdown_result");
    }
    disabled = true;
    authChannel?.postMessage("session-changed");
    view(
      null,
      result.rollback_checked
        ? "Web access is disabled. Manage the firewall locally."
        : "Web access is disabled. Any unresolved firewall trial will expire on the device."
    );
  } catch (error) {
    if (version !== authVersion) return;
    view(
      null,
      error.message === "firewall_unavailable"
        ? firewallUnavailable
        : "Could not verify shutdown. Check web access from this machine."
    );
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
