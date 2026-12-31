import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { setImmediate } from "node:timers/promises";
import { runInNewContext } from "node:vm";

const assets = new URL("../../apps/firewall-web/assets/", import.meta.url);
const [html, script] = await Promise.all(
  ["index.html", "web.js"].map((file) => readFile(new URL(file, assets), "utf8"))
);

class Element {
  listeners = new Map();
  attributes = new Map();
  children = [];
  textContent = "";
  value = "";

  addEventListener(event, callback) {
    this.listeners.set(event, callback);
  }

  emit(event, details = {}) {
    this.listeners.get(event)?.({ preventDefault() {}, currentTarget: this, ...details });
  }

  append(...children) {
    this.children.push(...children);
  }

  replaceChildren(...children) {
    this.children = children;
  }

  setAttribute(name, value) {
    this.attributes.set(name, value);
  }

  getAttribute(name) {
    return this.attributes.get(name);
  }

  removeAttribute(name) {
    this.attributes.delete(name);
  }

  showModal() {
    this.open = true;
  }

  close() {
    this.open = false;
  }

  focus() {
    this.focused = true;
  }

  scrollIntoView() {
    this.scrolled = true;
  }

  get valueAsNumber() {
    return Number(this.value);
  }

  get text() {
    return this.textContent + this.children.map((child) => child.text).join(" ");
  }
}

const reader = { permissions: ["activity.read"], operations: ["activity", "activity_changes"] };
const generation = "device:activity:1";
const connection = (id, fields = {}) => ({
  id,
  kind: "allowed",
  target: { kind: "application", id: `/usr/bin/${id}` },
  destination: "192.0.2.1",
  domain: "example.test",
  last: 500,
  count: 1,
  ...fields,
});
const page = (entries, older = null, changes = "view:1") => ({
  generation,
  entries,
  older_cursor: older,
  changes_cursor: changes,
});

function web({
  capabilities = reader,
  role = "reader",
  api,
  auth,
  status,
  BroadcastChannel,
  hash = "",
}) {
  const elements = new Map(
    Array.from(html.matchAll(/\bid="([^"]+)"([^>]*)>/g), ([, id, attributes]) => {
      const element = new Element();
      element.hidden = /\bhidden\b/.test(attributes);
      return [id, element];
    })
  );
  const element = (id) => elements.get(id);
  element("activity-filters").reset = () => {
    element("activity-kind").value = "";
    element("activity-search").value = "";
  };
  element("activity-settings-form").reset = () => {
    element("activity-retention").value = "";
    element("activity-allowed").checked = false;
  };
  element("rule-form").reset = () => {
    element("rule-mode").value = "allow";
    element("rule-sites").value = "";
  };
  const downloads = [];
  const urls = new Map();
  const timers = new Map();
  let urlCount = 0;
  let timerCount = 0;
  let now = 0;
  const document = Object.assign(new Element(), {
    body: new Element(),
    getElementById: element,
    createElement: (tag) => {
      const child = Object.assign(new Element(), { tagName: tag.toUpperCase() });
      if (tag === "details") child.open = false;
      if (tag === "a") {
        child.click = () =>
          downloads.push({ filename: child.download, blob: urls.get(child.href) });
        child.remove = () =>
          document.body.children.splice(document.body.children.indexOf(child), 1);
      }
      return child;
    },
  });
  const window = Object.assign(new Element(), { location: { hash } });
  const requests = [];
  let tick;
  const fetch = async (url, options) => {
    assert.ok(url.startsWith("./api/v1/"));
    const path = url.slice("./api/v1/".length);
    const body = options.body && JSON.parse(options.body);
    requests.push({ path, body, options });
    const routes = {
      "auth/session": () => (auth ? auth() : { csrf: "test-csrf", role }),
      "firewall/capabilities": () =>
        typeof capabilities === "function" ? capabilities() : capabilities,
      "firewall/status": () => (status ? status() : { on: true, enforcing: true }),
    };
    const result = await (routes[path]?.() ?? api(path, body));
    return { ok: !result.http, status: result.http ?? 200, json: async () => result };
  };
  runInNewContext(script, {
    document,
    window,
    fetch,
    AbortController,
    AbortSignal,
    Blob,
    BroadcastChannel,
    TextEncoder,
    TextDecoder,
    performance: { now: () => now },
    URL: {
      createObjectURL(blob) {
        const url = `blob:fixture/${++urlCount}`;
        urls.set(url, blob);
        return url;
      },
      revokeObjectURL: (url) => urls.delete(url),
    },
    clearTimeout: (id) => timers.delete(id),
    setTimeout: (callback, milliseconds) => {
      const id = ++timerCount;
      timers.set(id, { callback, milliseconds, deadline: now + milliseconds });
      return id;
    },
    setInterval: (callback) => {
      tick = callback;
    },
  });
  const open = (id = "activity") => {
    element(id).open = true;
    element(id).emit("toggle");
  };
  return {
    element,
    document,
    window,
    requests,
    downloads,
    urls,
    timers,
    open,
    tick,
    navigate(fragment) {
      window.location.hash = fragment;
      window.emit("hashchange");
    },
    advance(milliseconds) {
      now += milliseconds;
      for (const [id, timer] of timers) {
        if (timer.deadline > now) continue;
        timers.delete(id);
        timer.callback();
      }
    },
    rows: () => element("activity-entries").text,
  };
}

const rulesAccess = {
  permissions: ["policy.read", "status.read"],
  operations: ["rules", "status"],
};
const rulesStatus = {
  rules_revision: "rules:1",
  status_revision: "status:1",
  policy_version: 1,
  saved_policy_version: 1,
  on: true,
  enforcing: true,
};

const inventoryRevision = `abcdef12-0000-0000-0000-000000000000:${"a".repeat(64)}`;
const containerAccess = {
  permissions: ["policy.read"],
  operations: ["workloads"],
  workload_kinds: ["application", "container"],
  revisions: { ...rulesStatus, inventory_revision: inventoryRevision },
};
const discoveredContainer = {
  target: { kind: "container", id: "b".repeat(64) },
  display_name: "Same <worker>",
  runtime: "podman",
  instance: "owner-a",
  owner_uid: 1201,
  coverage: "offline",
  reason: "container_stopped",
};
const sameNameContainer = {
  ...discoveredContainer,
  target: { kind: "container", id: "c".repeat(64) },
  runtime: "docker",
  instance: "system",
  owner_uid: 0,
  coverage: "unsupported",
  reason: "first_packet_unverified",
};
const containerSnapshot = (workloads = [discoveredContainer], revision = inventoryRevision) => ({
  ...rulesStatus,
  inventory_revision: revision,
  workloads,
});

async function containerBrowser({ state = {}, hash = "#containers" } = {}) {
  const ui = web({
    hash,
    capabilities: () => state.access ?? containerAccess,
    auth: () => state.auth?.() ?? { csrf: state.csrf ?? "test-csrf", role: "reader" },
    status: () => state.status ?? rulesStatus,
    api(path) {
      assert.equal(path, "firewall/workloads");
      return state.workloads?.() ?? containerSnapshot();
    },
  });
  await setImmediate();
  return {
    ...ui,
    rows: () => ui.element("container-entries").children,
    workloadReads: () => ui.requests.filter(({ path }) => path === "firewall/workloads"),
  };
}

test("the scoped container deep link projects distinct same-name rows and no other fields", async () => {
  const ui = await containerBrowser({
    state: {
      workloads: () =>
        containerSnapshot([
          { target: { kind: "application", id: "/private/application" } },
          {
            ...discoveredContainer,
            socket: "/run/user/1201/private.sock",
            labels: ["private-label"],
          },
          { ...sameNameContainer, incarnation: "private-incarnation" },
        ]),
    },
    hash: "#activity",
  });
  assert.equal(ui.element("containers").hidden, false);
  assert.equal(ui.workloadReads().length, 0);
  ui.navigate("#containers");
  await setImmediate();
  assert.equal(ui.element("containers").scrolled, true);
  assert.equal(ui.rows().length, 2);
  assert.match(
    ui.rows()[0].text,
    /Same <worker> Podman · owner-a · UID 1201 Offline · Container stopped/u
  );
  assert.match(
    ui.rows()[1].text,
    /Same <worker> Docker · system · UID 0 Unsupported · First packet protection unverified/u
  );
  const expectedIds = [discoveredContainer.target.id, sameNameContainer.target.id];
  for (const [index, row] of ui.rows().entries()) {
    const id = expectedIds[index];
    const disclosure = row.children.at(-1);
    assert.equal(disclosure.tagName, "DETAILS");
    assert.equal(disclosure.open, false);
    assert.deepEqual(
      disclosure.children.map(({ tagName, textContent }) => [tagName, textContent]),
      [
        ["SUMMARY", "Workload ID"],
        ["CODE", id],
      ]
    );
    assert.doesNotMatch(
      row.children
        .slice(0, -1)
        .map((child) => child.text)
        .join(" "),
      new RegExp(id)
    );
  }
  assert.doesNotMatch(ui.element("container-entries").text, /private|active/);
  assert.equal(ui.workloadReads()[0].options.headers["X-Palladium-Refresh"], "1");
  assert.deepEqual(
    ui.requests.slice(-3).map(({ path }) => path),
    ["firewall/workloads", "firewall/capabilities", "auth/session"]
  );
  assert.equal(
    ui.requests.some(({ options }) => options.method === "POST"),
    false
  );
  assert.equal(ui.window.location.hash, "#containers");
  ui.navigate("#activity");
  assert.equal(ui.element("containers").open, false);
  assert.equal(ui.rows().length, 0);
});

test("keeps a Workload ID disclosure open across revalidation of the same inventory only", async () => {
  const state = {};
  const ui = await containerBrowser({ state });
  const disclosure = ui.rows()[0].children.at(-1);
  disclosure.open = true;
  ui.element("containers").emit("toggle");
  await setImmediate();
  assert.equal(ui.workloadReads().length, 2);
  assert.equal(ui.element("containers-message").textContent, "");
  assert.equal(ui.rows()[0].children.at(-1), disclosure);
  assert.equal(disclosure.open, true);

  const revision = inventoryRevision.replace(/a$/u, "b");
  state.access = {
    ...containerAccess,
    revisions: { ...rulesStatus, inventory_revision: revision },
  };
  state.workloads = () => containerSnapshot([sameNameContainer], revision);
  ui.tick();
  await setImmediate();
  assert.equal(ui.workloadReads().length, 3);
  const replacement = ui.rows()[0].children.at(-1);
  assert.notEqual(replacement, disclosure);
  assert.equal(replacement.open, false);
  assert.equal(replacement.children[1].textContent, sameNameContainer.target.id);
});

test("does not request ungranted container inventory and clears on a later grant denial", async () => {
  for (const access of [
    { ...containerAccess, permissions: [] },
    { ...containerAccess, operations: ["rules"] },
  ]) {
    const ui = await containerBrowser({ state: { access } });
    assert.equal(ui.element("containers").hidden, true);
    assert.equal(ui.workloadReads().length, 0);
  }
  const state = {};
  const ui = await containerBrowser({ state });
  assert.equal(ui.rows().length, 1);
  state.access = { ...containerAccess, permissions: [] };
  ui.tick();
  await setImmediate();
  assert.equal(ui.element("containers").hidden, true);
  assert.equal(ui.rows().length, 0);
});

test("distinguishes verified empty from missing, stale or malformed container inventory", async () => {
  for (const [workloads, access, empty] of [
    [containerSnapshot([]), containerAccess, true],
    [
      containerSnapshot([], null),
      { ...containerAccess, workload_kinds: ["application"], revisions: rulesStatus },
      false,
    ],
    [containerSnapshot([], inventoryRevision.replace(/a$/u, "b")), containerAccess, false],
    [{ ...containerSnapshot(), status_revision: "status:stale" }, containerAccess, false],
    [containerSnapshot([discoveredContainer, discoveredContainer]), containerAccess, false],
    [containerSnapshot([{ ...discoveredContainer, coverage: "active" }]), containerAccess, false],
    [
      containerSnapshot([{ ...discoveredContainer, reason: "first_packet_unverified" }]),
      containerAccess,
      false,
    ],
    [
      containerSnapshot([{ ...discoveredContainer, instance: "/run/private.sock" }]),
      containerAccess,
      false,
    ],
    [containerSnapshot([{ ...discoveredContainer, owner_uid: "1201" }]), containerAccess, false],
    [
      containerSnapshot([{ ...discoveredContainer, display_name: "é".repeat(129) }]),
      containerAccess,
      false,
    ],
  ]) {
    const ui = await containerBrowser({ state: { workloads: () => workloads, access } });
    assert.equal(ui.rows().length, 0);
    assert.equal(
      ui.element("containers-message").textContent,
      empty ? "No containers discovered." : "Container inventory is unavailable."
    );
  }
});

test("expires container rows even with one unresolved request and ignores its late result after reopening", async () => {
  const state = {};
  const ui = await containerBrowser({ state });
  assert.equal(ui.rows().length, 1);
  let finish;
  state.workloads = () =>
    new Promise((resolve) => {
      finish = resolve;
    });
  ui.tick();
  await setImmediate();
  assert.equal(ui.workloadReads().length, 2);
  ui.advance(10_000);
  assert.equal(ui.rows().length, 0);
  assert.equal(ui.element("containers-message").textContent, "Container inventory is unavailable.");
  assert.equal(ui.workloadReads()[1].options.signal.aborted, true);
  ui.document.hidden = true;
  ui.document.emit("visibilitychange");
  assert.equal(ui.element("containers").hidden, true);
  ui.document.hidden = false;
  ui.document.emit("visibilitychange");
  await setImmediate();
  assert.equal(ui.workloadReads().length, 2);
  finish(containerSnapshot());
  await setImmediate();
  assert.equal(ui.rows().length, 0);
  state.workloads = () => containerSnapshot([sameNameContainer]);
  ui.tick();
  await setImmediate();
  assert.equal(ui.rows().length, 1);
  assert.match(ui.rows()[0].text, /Docker/);
});

test("does not publish a container reply after the server-side session changes", async () => {
  const state = {};
  const ui = await containerBrowser({ state });
  assert.equal(ui.rows().length, 1);
  state.workloads = () => {
    state.csrf = "replacement-session";
    return containerSnapshot([sameNameContainer]);
  };
  ui.tick();
  await setImmediate();
  assert.equal(ui.element("containers").hidden, true);
  assert.equal(ui.rows().length, 0);
});

test("invalidates container rows and an older reply when Status changes during final authentication", async () => {
  for (const staleStatus of [false, true]) {
    const state = {};
    const ui = await containerBrowser({ state });
    assert.equal(ui.rows().length, 1);
    let finishAuth;
    state.workloads = () => {
      state.auth = () => {
        state.auth = null;
        return new Promise((resolve) => {
          finishAuth = resolve;
        });
      };
      return containerSnapshot([sameNameContainer]);
    };
    ui.tick();
    await setImmediate();
    assert.equal(typeof finishAuth, "function");

    const latest = { ...rulesStatus, status_revision: "status:latest" };
    state.status = staleStatus ? { http: 409, error: { code: "stale_revision" } } : latest;
    state.access = {
      ...containerAccess,
      revisions: { ...latest, inventory_revision: inventoryRevision },
    };
    state.workloads = () => ({ ...containerSnapshot(), ...latest });
    ui.tick();
    await setImmediate();
    assert.equal(ui.rows().length, 0);
    assert.equal(ui.workloadReads().length, 2);
    assert.equal(ui.workloadReads()[1].options.signal.aborted, true);

    finishAuth({ csrf: "test-csrf", role: "reader" });
    await setImmediate();
    if (staleStatus) {
      assert.equal(ui.rows().length, 0);
      assert.equal(ui.workloadReads().length, 2);
      state.status = latest;
      ui.tick();
      await setImmediate();
    }
    assert.equal(ui.workloadReads().length, 3);
    assert.equal(ui.rows().length, 1);
    assert.match(ui.rows()[0].text, /Podman/);
  }
});

test("a matching Workloads and Capabilities pair cannot override the latest Status stamp", async () => {
  const ui = await containerBrowser({
    state: { status: { ...rulesStatus, rules_revision: "rules:latest" } },
  });
  assert.equal(ui.rows().length, 0);
  assert.equal(ui.element("containers-message").textContent, "Container inventory is unavailable.");
});

test("a status change invalidates containers even before the disclosure's toggle event", async () => {
  const state = {};
  const ui = await containerBrowser({ state });
  let finish;
  state.workloads = () =>
    new Promise((resolve) => {
      finish = resolve;
    });
  ui.tick();
  await setImmediate();
  assert.equal(ui.workloadReads().length, 2);
  ui.element("containers").open = false;
  state.status = { ...rulesStatus, status_revision: "status:while-closed" };
  ui.tick();
  await setImmediate();
  assert.equal(ui.rows().length, 0);
  assert.equal(ui.workloadReads()[1].options.signal.aborted, true);
  finish(containerSnapshot());
  await setImmediate();
  assert.equal(ui.workloadReads().length, 2);
});

const importAccess = {
  permissions: [...rulesAccess.permissions, "destinations.read", "policy.manage"],
  operations: [
    ...rulesAccess.operations,
    "export",
    "validate_replace",
    "replace",
    "confirm",
    "rollback",
  ],
};
const currentApps = [
  { app: "browser", mode: "allow", skip_exit: true },
  { app: "removed.browser", mode: "block" },
];
const replacementBackup = {
  version: 2,
  policy: {
    version: 2,
    apps: [
      { app: "browser", mode: "allow" },
      { app: "new.browser", mode: "allow" },
    ],
  },
  containers: [],
};
const approvedImport = {
  can_activate: true,
  previous_policy_version: 1,
  policy_version: 2,
  destination_scope: "private_and_public",
  application_changes: [],
};

async function importBrowser({
  state = {},
  capabilities = importAccess,
  role = "administrator",
  api = (path) => assert.fail(path),
} = {}) {
  const ui = web({
    capabilities,
    role,
    status: () => state.status ?? rulesStatus,
    api: (path, body) => {
      if (path === "firewall/rules")
        return {
          ...(state.status ?? rulesStatus),
          image_rules: state.imageRules,
          rules: currentApps
            .map((app) => ({
              target: { kind: "application", id: app.app },
              saved_mode: app.mode,
              sites: app.sites ?? [],
              pending: false,
            }))
            .concat(state.extraRules ?? []),
        };
      if (path === "firewall/export")
        return state.backup ?? { version: 2, policy: { apps: currentApps }, containers: [] };
      return api(path, body);
    },
  });
  await setImmediate();
  ui.open("rules");
  await setImmediate();
  const select = (file) => {
    ui.element("rules-import-file").files = [file];
    ui.element("rules-import-file").value = "selected.json";
    ui.element("rules-import-file").emit("change");
    ui.element("rules-import-form").emit("submit");
  };
  return {
    ...ui,
    select,
    posts: () => ui.requests.filter((item) => item.options.method === "POST"),
  };
}

test("previews an application-only replacement, then tries the exact backup and can roll it back", async () => {
  const state = {};
  const receipt = { revision: "pending:import", deadline: "2032-01-02T03:04:05Z", effective: true };
  const ui = await importBrowser({
    state,
    api(path) {
      if (path === "firewall/validate-replace") return approvedImport;
      if (path === "firewall/replace") {
        state.status = {
          ...rulesStatus,
          status_revision: "status:import",
          policy_version: 2,
          pending: { ...receipt, confirmable: true },
        };
        return { ...state.status, pending: receipt };
      }
      assert.equal(path, "firewall/rollback");
      state.status = {
        ...rulesStatus,
        rules_revision: "rules:rollback",
        status_revision: "status:rollback",
      };
      return state.status;
    },
  });
  ui.element("import-rules").emit("click");
  ui.select(new Blob([JSON.stringify(replacementBackup)]));
  await setImmediate();
  assert.deepEqual(
    ui.posts().map(({ path }) => path),
    ["firewall/validate-replace"]
  );
  assert.match(
    ui.element("rules-import-summary").text,
    /Added: 1 \(new.browser\).*Changed: 1 \(browser\).*Removed: 1 \(removed.browser\).*Policy version 1 → 2.*Private and public/
  );
  assert.equal(ui.element("rules-import-file").value, "");
  ui.element("try-import").emit("click");
  await setImmediate();
  assert.equal(ui.element("rules-deadline").dateTime, receipt.deadline);
  ui.element("rollback-rule").emit("click");
  await setImmediate();
  const fields = { expected_revision: "rules:1", backup: replacementBackup };
  assert.deepEqual(
    ui.posts().map(({ body }) => body),
    [
      { op: "validate_replace", ...fields },
      { op: "replace", ...fields },
      { op: "rollback", pending_revision: receipt.revision },
    ]
  );
  assert.ok(ui.posts().every(({ options }) => options.headers["X-Palladium-CSRF"] === "test-csrf"));
  assert.equal(ui.element("rule-notice").textContent, "Application rules import rolled back.");
});

const savedImageRules = {
  "registry.test/team/changed": { mode: "limit", sites: ["192.0.2.10"] },
  "registry.test/team/removed": { mode: "allow" },
};
const savedImageBackup = {
  version: 2,
  policy: { apps: currentApps },
  containers: [],
  image_policy: { version: 1, image_rules: savedImageRules },
};
const savedImageRows = Object.entries(savedImageRules).map(([repository, rule]) => ({
  repository,
  saved_mode: rule.mode,
  sites: rule.sites ?? [],
  pending: false,
}));
const imageReplacement = {
  ...savedImageBackup,
  image_policy: {
    version: 1,
    image_rules: {
      "registry.test/team/added": { mode: "block" },
      "registry.test/team/changed": { mode: "limit", sites: ["192.0.2.11"] },
    },
  },
};
const approvedImages = {
  ...approvedImport,
  policy_version: 1,
  destination_scope: "legacy_public_only",
  image_policy_effective: false,
};

test("previews and confirms a saved image-only backup with unavailable current effect", async () => {
  const state = { imageRules: savedImageRows, backup: savedImageBackup };
  const receipt = {
    revision: "pending:images",
    deadline: "2032-01-02T03:04:05Z",
    effective: false,
  };
  const ui = await importBrowser({
    state,
    api(path) {
      if (path === "firewall/validate-replace") return approvedImages;
      if (path === "firewall/replace") {
        state.status = {
          ...rulesStatus,
          status_revision: "status:images",
          pending: { ...receipt, confirmable: true },
        };
        return { ...state.status, pending: receipt };
      }
      assert.equal(path, "firewall/confirm");
      state.status = {
        ...rulesStatus,
        rules_revision: "rules:images-saved",
        status_revision: "status:images-saved",
      };
      return state.status;
    },
  });
  ui.element("import-rules").emit("click");
  ui.select(new Blob([JSON.stringify(imageReplacement)]));
  await setImmediate();
  assert.equal(ui.element("try-import").disabled, false);
  assert.match(
    ui.element("rules-import-summary").text,
    /Added image rules: 1 \(registry.test\/team\/added\).*Changed image rules: 1 \(registry.test\/team\/changed\).*Removed image rules: 1 \(registry.test\/team\/removed\).*Current effect of image rules: Unavailable/
  );
  ui.element("try-import").emit("click");
  await setImmediate();
  assert.equal(ui.element("confirm-rule").disabled, false);
  assert.match(ui.element("rules-trial-message").textContent, /image rules is unavailable/);
  ui.element("confirm-rule").emit("click");
  await setImmediate();
  const fields = { expected_revision: "rules:1", backup: imageReplacement };
  assert.deepEqual(
    ui.posts().map(({ body }) => body),
    [
      { op: "validate_replace", ...fields },
      { op: "replace", ...fields },
      { op: "confirm", pending_revision: receipt.revision },
    ]
  );
  assert.equal(
    ui.element("rule-notice").textContent,
    "Firewall rules imported. Current effect of image rules is unavailable."
  );
});

test("image imports require explicit policy, a matching export and an unavailable-effect preview", async () => {
  for (const refusal of ["omitted", "sites", "mode", "preview"]) {
    const state = {
      imageRules: savedImageRows,
      backup: savedImageBackup,
    };
    if (refusal === "sites" || refusal === "mode") {
      state.imageRules = savedImageRows.map((row, index) =>
        index === 0
          ? {
              ...row,
              ...(refusal === "sites" ? { sites: ["192.0.2.12"] } : { saved_mode: "except" }),
            }
          : row
      );
    }
    const ui = await importBrowser({
      state,
      api: () => ({ ...approvedImages, image_policy_effective: true }),
    });
    ui.element("import-rules").emit("click");
    const backup = {
      ...imageReplacement,
      ...(refusal === "omitted" && { image_policy: undefined }),
    };
    ui.select(new Blob([JSON.stringify(backup)]));
    await setImmediate();
    assert.equal(ui.element("try-import").disabled, true, refusal);
    assert.deepEqual(
      ui.posts().map(({ body }) => body.op),
      refusal === "preview" ? ["validate_replace"] : [],
      refusal
    );
    if (refusal === "omitted") {
      assert.match(ui.element("rules-import-message").textContent, /Include the image policy/);
      assert.ok(!ui.requests.some(({ path }) => path === "firewall/export"));
    } else if (refusal !== "preview") {
      assert.match(ui.element("rule-notice").textContent, /Could not verify the saved image rules/);
    }
  }
});

test("adds, edits and removes one image rule without changing other saved rules", async () => {
  const existing = "registry.test/team/changed";
  const added = "registry.test/team/new";
  for (const action of ["add", "edit", "remove"]) {
    const ui = await importBrowser({
      state: { imageRules: savedImageRows, backup: savedImageBackup },
      api(path) {
        assert.equal(path, "firewall/validate-replace");
        return approvedImages;
      },
    });
    const expected = { ...savedImageRules };
    if (action === "add") {
      assert.equal(ui.element("add-image-rule").hidden, false);
      ui.element("add-image-rule").emit("click");
      ui.element("image-rule-repository").value = existing;
      ui.element("image-rule-mode").value = "block";
      ui.element("rules-import-form").emit("submit");
      assert.equal(ui.posts().length, 0);
      ui.element("image-rule-repository").value = added;
      expected[added] = { mode: "block", sites: [] };
    } else {
      const edit = ui
        .element("rules-entries")
        .children.flatMap((row) => row.children)
        .find((child) => child.getAttribute("aria-label") === `Edit image rule for ${existing}`);
      assert.ok(edit);
      edit.emit("click");
      assert.equal(ui.element("image-rule-repository").readOnly, true);
      if (action === "remove") delete expected[existing];
      else {
        ui.element("image-rule-mode").value = "except";
        ui.element("image-rule-sites").value = "192.0.2.42";
        expected[existing] = { mode: "except", sites: ["192.0.2.42"] };
      }
    }
    if (action === "remove") ui.element("remove-image-rule").emit("click");
    else ui.element("rules-import-form").emit("submit");
    await setImmediate();
    assert.deepEqual(
      ui.posts().map(({ body }) => body),
      [
        {
          op: "validate_replace",
          expected_revision: "rules:1",
          backup: { ...savedImageBackup, image_policy: { version: 1, image_rules: expected } },
        },
      ]
    );
    assert.match(
      ui.element("rules-import-summary").text,
      /Current effect of image rules: Unavailable/
    );
    assert.equal(ui.element("try-import").disabled, false);
  }
});

test("refuses malformed, foreign, protected or oversized import documents before any preview", async () => {
  const nearLimit = {
    version: 2,
    policy: { apps: [{ app: "browser", mode: "limit", sites: [] }] },
    containers: [],
  };
  const sites = nearLimit.policy.apps[0].sites;
  const label = "a".repeat(63);
  sites.push(...Array(4095).fill(`${label}.${label}.${label}.${"a".repeat(61)}`));
  // The selected JSON is smaller than the limit, but the revision and session envelope would not fit.
  const remaining = (1 << 20) - JSON.stringify(nearLimit).length - 4;
  sites.push(`${label}.${label}.${"a".repeat(remaining - 128)}`);
  const large = new Blob([JSON.stringify(nearLimit)]);
  assert.equal(large.size, (1 << 20) - 1);
  const malformed = [
    new Blob(["{"]),
    new Blob([new Uint8Array([0xff])]),
    new Blob([JSON.stringify({ ...replacementBackup, activity: [] })]),
    new Blob([
      JSON.stringify({
        ...replacementBackup,
        containers: [{ id: "a".repeat(64), rule: { mode: "allow" } }],
      }),
    ]),
    new Blob([
      JSON.stringify({ ...replacementBackup, policy: { ...replacementBackup.policy, version: 4 } }),
    ]),
    new Blob([
      JSON.stringify({
        ...replacementBackup,
        policy: { apps: [{ app: "browser", mode: "allow", owner_uid: 1234 }] },
      }),
    ]),
    new Blob([
      JSON.stringify({
        ...replacementBackup,
        policy: { apps: [{ app: "browser", mode: "limit", sites: ["example.test\n"] }] },
      }),
    ]),
    new Blob([" ".repeat(1 << 20)]),
    large,
  ];
  for (const file of malformed) {
    const ui = await importBrowser();
    ui.element("import-rules").emit("click");
    ui.select(file);
    await setImmediate();
    assert.equal(ui.posts().length, 0);
    assert.equal(ui.requests.filter(({ path }) => path === "firewall/export").length, 0);
    assert.match(ui.element("rules-import-message").textContent, /valid versioned rules backup/);
  }
});

test("rejects duplicate decoded keys at every backup depth before export or preview", async () => {
  const documents = [
    String.raw`{"version":1,"\u0076ersion":2,"policy":{"apps":[]},"containers":[]}`,
    `{"version":2,"policy":{"apps":[null],"apps":[]},"containers":[]}`,
    `{"version":2,"policy":{"apps":[{"app":"browser","mode":"limit","mode":"allow"}]},"containers":[]}`,
    String.raw`{"version":2,"policy":{"apps":[{"app":"browser","mode":"block","networks":{"wifi":false,"\u0077ifi" : true,"mobile":true}}]},"containers":[]}`,
    String.raw`{"version":2,"policy":{"apps":[]},"containers":[],"image_policy":{"version":1,"image_rules":{"registry.test/team/image":{"mode":"allow"},"registry.test/team/\u0069mage":{"mode":"block"}}}}`,
  ];
  for (const document of documents) {
    const ui = await importBrowser();
    ui.element("import-rules").emit("click");
    ui.select(new Blob([document]));
    await setImmediate();
    assert.equal(ui.posts().length, 0, document);
    assert.equal(ui.requests.filter(({ path }) => path === "firewall/export").length, 0, document);
    assert.match(ui.element("rules-import-message").textContent, /valid versioned rules backup/);
  }
});

test("requires both a complete saved projection and a container-free confirmed export", async () => {
  const container = { id: "a".repeat(64), rule: { mode: "allow", sites: [] } };
  for (const setup of [
    { capabilities: exportAccess, role: "reader" },
    {
      state: {
        extraRules: [{ target: { kind: "container", id: container.id }, saved_mode: "allow" }],
      },
    },
    {
      state: {
        extraRules: [{ target: { kind: "application", id: "missing.sites" }, saved_mode: "allow" }],
      },
    },
  ]) {
    const ui = await importBrowser(setup);
    assert.equal(ui.element("import-rules").hidden, true);
  }
  const ui = await importBrowser({
    state: { backup: { version: 2, policy: { apps: currentApps }, containers: [container] } },
  });
  ui.element("import-rules").emit("click");
  ui.select(new Blob([JSON.stringify(replacementBackup)]));
  await setImmediate();
  assert.equal(ui.posts().length, 0);
  assert.match(
    ui.element("rule-notice").textContent,
    /Could not verify the saved application rules/
  );
});

test("discards stale, unverified, canceled and hidden import previews", async () => {
  for (const ending of [
    "stale",
    "late-stale",
    "unverified",
    "canceled",
    "cancel-loading",
    "hidden",
  ]) {
    const state = {};
    let finish;
    const ui = await importBrowser({
      state,
      api(path) {
        if (path === "firewall/replace" && ending === "late-stale") {
          state.status = {
            ...rulesStatus,
            rules_revision: "rules:other",
            status_revision: "status:other",
          };
          return { http: 409, error: { code: "stale_revision" } };
        }
        assert.equal(path, "firewall/validate-replace");
        if (ending === "hidden" || ending === "cancel-loading")
          return new Promise((resolve) => {
            finish = resolve;
          });
        return ending === "unverified"
          ? { ...approvedImport, destination_scope: "legacy_public_only" }
          : approvedImport;
      },
    });
    ui.element("import-rules").emit("click");
    ui.select(new Blob([JSON.stringify(replacementBackup)]));
    await setImmediate();
    if (ending === "stale") state.status = { ...rulesStatus, rules_revision: "rules:other" };
    if (ending === "canceled" || ending === "cancel-loading")
      ui.element("cancel-import").emit("click");
    if (ending === "hidden") {
      ui.document.hidden = true;
      ui.document.emit("visibilitychange");
    }
    if (ending === "hidden" || ending === "cancel-loading") {
      assert.equal(ui.posts()[0].options.signal.aborted, true);
      finish(approvedImport);
      await setImmediate();
    }
    ui.element("try-import").emit("click");
    await setImmediate();
    ui.tick();
    await setImmediate();
    assert.deepEqual(
      ui.posts().map(({ body }) => body.op),
      ending === "late-stale" ? ["validate_replace", "replace"] : ["validate_replace"]
    );
    assert.equal(ui.element("try-import").disabled, true);
    assert.equal(ui.element("rules-import-summary").text, "");
    if (ending !== "unverified") assert.equal(ui.element("rules-import").open, false);
  }
});

const exportAccess = {
  permissions: [...rulesAccess.permissions, "destinations.read"],
  operations: [...rulesAccess.operations, "export"],
};
const exportApp = {
  app: "/usr/bin/browser",
  mode: "except",
  sites: ["example.test", "192.0.2.0/24"],
  networks: { wifi: true, mobile: true },
  skip_exit: true,
};

async function exportBrowser({ api, capabilities = exportAccess, auth }) {
  const ui = web({
    capabilities,
    auth,
    role: "administrator",
    status: () => rulesStatus,
    api: (path) => (path === "firewall/rules" ? { ...rulesStatus, rules: [] } : api(path)),
  });
  await setImmediate();
  ui.open("rules");
  await setImmediate();
  return ui;
}

test("only an explicitly authorized export creates one scoped versioned download", async () => {
  const id = "a".repeat(64);
  const containerRule = { id, rule: { mode: "allow", sites: [] } };
  const repository = "docker.io/atb00ker/palladium";
  const imageRule = { mode: "limit", sites: ["192.0.2.10"] };
  const ui = await exportBrowser({
    api(path) {
      assert.equal(path, "firewall/export");
      return {
        version: 2,
        activity: ["private-history"],
        policy: {
          version: 2,
          on: false,
          settings: "private-settings",
          apps: [
            {
              ...exportApp,
              owner_uid: 1234,
              networks: { ...exportApp.networks, location: "private-location" },
            },
          ],
        },
        containers: [
          {
            ...containerRule,
            runtime: "podman",
            incarnation: "private-incarnation",
            rule: { ...containerRule.rule, container_id: "raw-runtime-id" },
          },
        ],
        image_policy: {
          version: 1,
          image_rules: { [repository]: { ...imageRule, incarnation: "private-incarnation" } },
          activity: ["private-history"],
        },
        grant_generation: "private-grant",
      };
    },
  });
  assert.equal(ui.element("export-rules").hidden, false);
  assert.equal(ui.downloads.length, 0);
  assert.equal(ui.requests.filter(({ path }) => path === "firewall/export").length, 0);
  ui.element("export-rules").emit("click");
  ui.element("export-rules").emit("click");
  await setImmediate();
  const [download] = ui.downloads;
  assert.equal(ui.downloads.length, 1);
  assert.equal(download.filename, "palladium-rules.json");
  assert.equal(download.blob.type, "application/json");
  assert.deepEqual(JSON.parse(await download.blob.text()), {
    version: 2,
    policy: { version: 2, apps: [exportApp] },
    containers: [containerRule],
    image_policy: { version: 1, image_rules: { [repository]: imageRule } },
  });
  assert.deepEqual(
    ui.requests.slice(-2).map(({ path }) => path),
    ["firewall/export", "auth/session"]
  );
  assert.equal(ui.requests.at(-2).options.method, undefined);
  assert.equal(ui.requests.at(-2).options.cache, "no-store");
  const [cleanup] = ui.timers.values();
  assert.equal(cleanup.milliseconds, 1000);
  assert.equal(ui.urls.size, 1);
  cleanup.callback();
  assert.equal(ui.urls.size, 0);
});

test("a large compact rules download fits the exact preview and replacement requests", async () => {
  const backup = {
    version: 2,
    policy: {
      version: 2,
      apps: [
        {
          app: '/usr/bin/browser "text": {x}',
          mode: "limit",
          sites: Array.from({ length: 50_000 }, (_, i) => `d${i.toString(36)}.test`),
        },
        { app: "second.browser", mode: "allow" },
      ],
    },
    containers: [],
  };
  const limit = 1 << 20;
  const fields = { expected_revision: "rules:1", backup };
  const envelope = { version: 2, session: "0".repeat(36), op: "validate_replace", ...fields };
  assert.ok(new Blob([JSON.stringify(backup, null, 2)]).size > limit);
  assert.ok(new Blob([JSON.stringify(envelope)]).size < limit);
  const source = await exportBrowser({ api: () => backup });
  source.element("export-rules").emit("click");
  await setImmediate();
  assert.equal(source.downloads.length, 1);
  const { blob } = source.downloads[0];
  assert.ok(blob.size < limit);
  assert.equal(await blob.text(), JSON.stringify(backup));

  const ui = await importBrowser({
    api(path) {
      if (path === "firewall/validate-replace") return approvedImport;
      assert.equal(path, "firewall/replace");
      return {
        ...rulesStatus,
        status_revision: "status:import",
        policy_version: 2,
        pending: trial,
      };
    },
  });
  ui.element("import-rules").emit("click");
  ui.select(blob);
  await setImmediate();
  assert.equal(ui.element("try-import").disabled, false);
  assert.deepEqual(
    ui.posts().map(({ body }) => body),
    [{ op: "validate_replace", ...fields }]
  );
  ui.element("try-import").emit("click");
  await setImmediate();
  assert.deepEqual(
    ui.posts().map(({ body }) => body),
    [
      { op: "validate_replace", ...fields },
      { op: "replace", ...fields },
    ]
  );
});

test("leaves long CIDR spellings intact in the download and exact import preview", async () => {
  const sites = [`192.0.2.0/${"0".repeat(300)}24`, "Example.Test."];
  const backup = {
    version: 2,
    policy: { version: 2, apps: [{ app: "browser", mode: "limit", sites }] },
    containers: [],
  };
  const source = await exportBrowser({ api: () => backup });
  source.element("export-rules").emit("click");
  await setImmediate();
  assert.equal(source.downloads.length, 1);
  const { blob } = source.downloads[0];
  assert.deepEqual(JSON.parse(await blob.text()), backup);

  const ui = await importBrowser({
    api(path) {
      assert.equal(path, "firewall/validate-replace");
      return approvedImport;
    },
  });
  ui.element("import-rules").emit("click");
  ui.select(blob);
  await setImmediate();
  assert.deepEqual(
    ui.posts().map(({ body }) => body),
    [{ op: "validate_replace", expected_revision: "rules:1", backup }]
  );
});

test("rejects denied and malformed exports while preserving the legacy policy version", async () => {
  for (const capabilities of [
    { ...exportAccess, permissions: rulesAccess.permissions },
    { ...exportAccess, operations: rulesAccess.operations },
  ]) {
    const ui = await exportBrowser({ capabilities, api: (path) => assert.fail(path) });
    assert.equal(ui.element("export-rules").hidden, true);
    ui.element("export-rules").emit("click");
    assert.equal(ui.downloads.length, 0);
  }
  const legacy = {
    version: 2,
    policy: { apps: [{ app: "browser", mode: "allow" }] },
    containers: [],
  };
  for (const [payload, allowed] of [
    [{ http: 403, error: { code: "permission_denied" } }, false],
    [{ ...legacy, policy: { ...legacy.policy, version: 3 } }, false],
    [{ ...legacy, policy: { apps: [{ app: "browser", mode: ["allow"] }] } }, false],
    [{ ...legacy, containers: [{ id: "raw-id", rule: { mode: "allow" } }] }, false],
    [legacy, true],
  ]) {
    const ui = await exportBrowser({ api: () => payload });
    ui.element("export-rules").emit("click");
    await setImmediate();
    assert.equal(ui.downloads.length, allowed ? 1 : 0);
    if (allowed) assert.deepEqual(JSON.parse(await ui.downloads[0].blob.text()), legacy);
  }
});

test("drops the export on session replacement or disconnect even when a late response arrives", async () => {
  const backup = { version: 2, policy: { apps: [] }, containers: [] };
  for (const ending of ["replaced", "offline", "hidden"]) {
    let csrf = "test-csrf";
    let finish;
    const ui = await exportBrowser({
      auth: () => ({ csrf, role: "administrator" }),
      api: () =>
        new Promise((resolve) => {
          finish = resolve;
        }),
    });
    ui.element("export-rules").emit("click");
    if (ending === "replaced") {
      csrf = "replacement";
    } else {
      if (ending === "offline") ui.window.emit("offline");
      else {
        ui.document.hidden = true;
        ui.document.emit("visibilitychange");
      }
      assert.equal(ui.requests.at(-1).options.signal.aborted, true);
    }
    finish(backup);
    await setImmediate();
    assert.equal(ui.downloads.length, 0);
    assert.equal(ui.urls.size, 0);
  }
});
const ruleAdmin = {
  permissions: [...rulesAccess.permissions, "policy.manage", "destinations.read"],
  operations: [...rulesAccess.operations, "validate", "apply", "remove", "confirm", "rollback"],
};
const switchAccess = {
  permissions: [...rulesAccess.permissions, "policy.manage"],
  operations: [...rulesAccess.operations, "switch", "confirm", "rollback"],
};

test("rule reconciliation clears containers before replacement Status returns", async () => {
  for (const outcome of [
    "changed before POST",
    "stale before POST",
    "stale write",
    "trial receipt",
  ]) {
    const current = { csrf: "test-csrf", role: "administrator" };
    const latest = { ...rulesStatus, status_revision: "status:after-switch" };
    const receipt = {
      revision: latest.status_revision,
      deadline: "2032-01-02T03:04:05Z",
      effective: true,
    };
    if (outcome === "trial receipt") {
      latest.on = false;
      latest.pending = { ...receipt, confirmable: true };
    }
    let status = rulesStatus;
    let statusRead = () => status;
    let auth = () => current;
    let workloads = () => containerSnapshot();
    let finishAuth;
    let finishStatus;
    const holdStatus = () =>
      new Promise((resolve) => {
        finishStatus = resolve;
      });
    const ui = web({
      hash: "#containers",
      capabilities: () => ({
        ...containerAccess,
        permissions: switchAccess.permissions,
        operations: [...switchAccess.operations, "workloads"],
        revisions: { ...status, inventory_revision: inventoryRevision },
      }),
      auth: () => auth(),
      status: () => statusRead(),
      api(path) {
        if (path === "firewall/workloads") return workloads();
        if (path === "firewall/rules") return { ...status, rules: [] };
        assert.equal(path, "firewall/switch");
        statusRead = holdStatus;
        return outcome === "stale write"
          ? { http: 409, error: { code: "stale_revision" } }
          : {
              rules_revision: latest.rules_revision,
              status_revision: latest.status_revision,
              pending: receipt,
            };
      },
    });
    await setImmediate();
    ui.open("rules");
    await setImmediate();
    const rows = ui.element("container-entries");
    const workloadReads = () => ui.requests.filter(({ path }) => path === "firewall/workloads");
    const initialReads = workloadReads().length;
    assert.equal(rows.children.length, 1);
    workloads = () => {
      auth = () => {
        auth = () => current;
        return new Promise((resolve) => {
          finishAuth = resolve;
        });
      };
      return containerSnapshot([sameNameContainer]);
    };
    ui.tick();
    await setImmediate();
    assert.equal(typeof finishAuth, "function");
    if (outcome.endsWith("before POST")) {
      statusRead = () => {
        statusRead = holdStatus;
        return outcome === "stale before POST"
          ? { http: 409, error: { code: "stale_revision" } }
          : latest;
      };
    }
    ui.element("switch-firewall").emit("click");
    await setImmediate();
    assert.equal(typeof finishStatus, "function");
    assert.equal(rows.children.length, 0);
    assert.equal(workloadReads().at(-1).options.signal.aborted, true);

    finishAuth(current);
    await setImmediate();
    assert.equal(rows.children.length, 0);
    assert.equal(workloadReads().length, initialReads + 1);
    status = latest;
    statusRead = () => status;
    workloads = () => ({ ...containerSnapshot(), ...status });
    finishStatus(status);
    await setImmediate();
    assert.equal(rows.children.length, 1);
    assert.match(rows.text, /Podman/);
    assert.equal(workloadReads().length, initialReads + 2);
    assert.equal(
      ui.requests.filter(({ path }) => path === "firewall/switch").length,
      outcome.endsWith("before POST") ? 0 : 1
    );
  }
});
const ruleTarget = { kind: "application", id: "/usr/bin/browser" };
const trial = { revision: "pending:original", deadline: "2032-01-02T03:04:05Z", effective: true };
const rulesPage = (id, fields = {}, stamp = rulesStatus) => ({
  rules_revision: stamp.rules_revision,
  status_revision: stamp.status_revision,
  policy_version: stamp.policy_version,
  saved_policy_version: stamp.saved_policy_version,
  rules: [
    {
      target: { kind: "application", id },
      saved_mode: "limit",
      effective_mode: "block",
      coverage: "active",
      pending: true,
      sites: ["saved-private.test"],
      effective_sites: ["effective-private.test"],
      ...fields,
    },
    { target: { kind: "container", id: "private-container" }, saved_mode: "allow" },
  ],
});

async function ruleBrowser({ api, state, capabilities = ruleAdmin, role = "administrator", auth }) {
  const ui = web({
    capabilities,
    role,
    auth,
    status: () => state.status,
    api: (path, body) =>
      path === "firewall/rules"
        ? (state.page ?? rulesPage(ruleTarget.id, { pending: false, ...state.row }, state.status))
        : api(path, body),
  });
  await setImmediate();
  ui.open("rules");
  await setImmediate();
  const editor = () =>
    ui.element("rules-entries").children[0]?.children.find((child) => child.text === "Edit Rule");
  return {
    ...ui,
    editor,
    posts: () => ui.requests.filter((item) => item.options.method === "POST"),
  };
}

test("tries either firewall power state and resolves the daemon's exact switch receipt", async () => {
  for (const [on, resolution] of [
    [false, "confirm"],
    [true, "rollback"],
  ]) {
    const previous = { ...rulesStatus, on: !on };
    const state = { status: previous };
    const effective = resolution === "confirm";
    const receipt = { ...trial, effective, revision: "status:switch" };
    const ui = await ruleBrowser({
      state,
      capabilities: switchAccess,
      api(path) {
        if (path === "firewall/switch") {
          state.status = {
            ...previous,
            on,
            enforcing: effective,
            status_revision: receipt.revision,
            reason: "confirmation_pending",
            pending: { ...receipt, confirmable: effective },
          };
          return {
            rules_revision: previous.rules_revision,
            status_revision: receipt.revision,
            pending: receipt,
          };
        }
        assert.equal(path, `firewall/${resolution}`);
        state.status = {
          ...previous,
          on: resolution === "confirm" ? on : previous.on,
          rules_revision: "rules:resolved",
          status_revision: "status:resolved",
        };
        return {
          rules_revision: state.status.rules_revision,
          status_revision: state.status.status_revision,
        };
      },
    });
    const button = ui.element("switch-firewall");
    assert.equal(button.hidden, false);
    assert.equal(button.textContent, `Try Turning Firewall ${on ? "On" : "Off"}`);
    assert.equal(ui.posts().length, 0);
    button.emit("click");
    button.emit("click");
    await setImmediate();
    const [post] = ui.posts();
    assert.equal(ui.posts().length, 1);
    assert.equal(post.path, "firewall/switch");
    assert.deepEqual(post.body, { op: "switch", on, expected_revision: "rules:1" });
    const preflight = ui.requests.slice(ui.requests.indexOf(post) - 2, ui.requests.indexOf(post));
    assert.deepEqual(
      preflight.map(({ path }) => path),
      ["auth/session", "firewall/status"]
    );
    assert.equal(preflight[1].options.headers["X-Palladium-Refresh"], "1");
    assert.equal(button.hidden, true);
    assert.equal(ui.element("rules-trial-actions").hidden, false);
    assert.equal(ui.element("rules-deadline").dateTime, receipt.deadline);
    assert.equal(ui.element("confirm-rule").disabled, !effective);
    if (!effective) ui.element("confirm-rule").emit("click");
    ui.element(`${resolution}-rule`).emit("click");
    await setImmediate();
    assert.equal(ui.posts().length, 2);
    assert.deepEqual(ui.posts()[1].body, { op: resolution, pending_revision: receipt.revision });
    assert.ok(
      ui.posts().every(({ options }) => options.headers["X-Palladium-CSRF"] === "test-csrf")
    );
    assert.equal(
      ui.element("rule-notice").textContent,
      effective ? "Firewall turned off." : "Firewall trial rolled back."
    );
  }
});

test("withholds the firewall switch without authorization or an idle coherent Rules view", async () => {
  const pending = { ...rulesStatus, pending: { ...trial, confirmable: true } };
  for (const setup of [
    { role: "reader" },
    { capabilities: { ...switchAccess, permissions: rulesAccess.permissions } },
    { capabilities: { ...switchAccess, operations: ["rules", "status", "switch", "confirm"] } },
    { state: { status: pending } },
    { state: { status: { ...rulesStatus, on: "on" } } },
    { state: { status: rulesStatus, row: { pending: true } } },
    {
      state: {
        status: rulesStatus,
        page: rulesPage(
          ruleTarget.id,
          { pending: false },
          { ...rulesStatus, status_revision: "status:other" }
        ),
      },
    },
  ]) {
    const ui = await ruleBrowser({
      capabilities: switchAccess,
      state: { status: rulesStatus },
      ...setup,
      api: (path) => assert.fail(path),
    });
    assert.equal(ui.element("switch-firewall").hidden, true);
    assert.equal(ui.element("rules-trial-actions").hidden, true);
    ui.element("switch-firewall").emit("click");
    ui.element("confirm-rule").emit("click");
    ui.element("rollback-rule").emit("click");
    await setImmediate();
    assert.equal(ui.posts().length, 0);
  }
});

test("drops stale and offline firewall switches without retrying a write", async () => {
  for (const stage of [
    "stale before POST",
    "other trial before POST",
    "stale POST",
    "offline POST",
  ]) {
    const state = { status: rulesStatus };
    let finish;
    const ui = await ruleBrowser({
      state,
      capabilities: switchAccess,
      api(path) {
        assert.equal(path, "firewall/switch");
        if (stage === "offline POST")
          return new Promise((resolve) => {
            finish = resolve;
          });
        assert.equal(stage, "stale POST");
        state.status = {
          ...rulesStatus,
          rules_revision: "rules:other",
          status_revision: "status:other",
        };
        return { http: 409, error: { code: "stale_revision" } };
      },
    });
    if (stage === "stale before POST")
      state.status = { ...rulesStatus, status_revision: "status:stale" };
    if (stage === "other trial before POST")
      state.status = { ...rulesStatus, pending: { ...trial, confirmable: true } };
    ui.element("switch-firewall").emit("click");
    await setImmediate();
    if (stage === "offline POST") {
      ui.window.emit("offline");
      assert.equal(ui.posts()[0].options.signal.aborted, true);
      finish({
        rules_revision: "rules:1",
        status_revision: "status:offline",
        pending: { ...trial, revision: "status:offline" },
      });
      await setImmediate();
      assert.equal(ui.element("switch-firewall").hidden, true);
    }
    assert.deepEqual(
      ui.posts().map(({ path }) => path),
      stage.endsWith("before POST") ? [] : ["firewall/switch"]
    );
    assert.equal(ui.element("rules-trial-actions").hidden, true);
    assert.equal(ui.element("rules-deadline").textContent, "");
  }
});

test("won't adopt a mismatched firewall switch receipt or status", async () => {
  for (const mismatch of ["receipt", "power state"]) {
    const state = { status: rulesStatus };
    const ui = await ruleBrowser({
      state,
      capabilities: switchAccess,
      api(path) {
        assert.equal(path, "firewall/switch");
        const receipt = { ...trial, revision: "status:switch" };
        state.status = {
          ...rulesStatus,
          on: mismatch === "power state",
          status_revision: receipt.revision,
          pending: { ...receipt, confirmable: true },
        };
        return {
          rules_revision: "rules:1",
          status_revision: receipt.revision,
          pending: mismatch === "receipt" ? { ...receipt, revision: "status:other" } : receipt,
        };
      },
    });
    ui.element("switch-firewall").emit("click");
    await setImmediate();
    assert.equal(ui.element("switch-firewall").hidden, true);
    assert.equal(ui.element("rules-trial-actions").hidden, true);
    ui.element("confirm-rule").emit("click");
    ui.element("rollback-rule").emit("click");
    assert.equal(ui.posts().length, 1);
  }
});

test("previews and tries the exact new application ID on both supported policy versions", async () => {
  for (const [version, id] of [
    [1, "org.mozilla.Firefox"],
    [2, "/opt/bin/browser with spaces"],
  ]) {
    const state = {
      status: { ...rulesStatus, policy_version: version, saved_policy_version: version },
    };
    const ui = await ruleBrowser({
      state,
      api(path) {
        if (path === "firewall/validate") return { can_activate: true };
        assert.equal(path, "firewall/apply");
        state.status = {
          ...state.status,
          status_revision: "status:trial",
          pending: { ...trial, confirmable: true },
        };
        return { ...state.status, pending: trial };
      },
    });
    assert.equal(ui.element("add-rule").hidden, false);
    ui.element("add-rule").emit("click");
    assert.equal(ui.element("rule-application").focused, true);
    assert.equal(ui.element("remove-rule").hidden, true);
    ui.element("remove-rule").emit("click");
    ui.element("rule-application").value = id;
    ui.element("rule-mode").value = "block";
    ui.element("rule-form").emit("submit");
    await setImmediate();
    ui.element("rule-application").value = "another-app";
    ui.element("apply-rule").emit("click");
    assert.equal(ui.posts().length, 1);
    ui.element("rule-application").value = id;
    ui.element("apply-rule").emit("click");
    await setImmediate();
    const fields = {
      target: { kind: "application", id },
      expected_revision: "rules:1",
      expected_incarnation: null,
      rule: { mode: "block", sites: [] },
    };
    assert.deepEqual(
      ui.posts().map(({ body }) => body),
      [
        { op: "validate", ...fields },
        { op: "apply", ...fields },
      ]
    );
    assert.equal(ui.element("rules-trial-actions").hidden, false);
  }
});

test("refuses an exact saved ID and withholds Add without a complete known snapshot", async () => {
  const state = { status: rulesStatus };
  const ui = await ruleBrowser({ state, api: (path) => assert.fail(path) });
  ui.element("add-rule").emit("click");
  ui.element("rule-application").value = ruleTarget.id;
  ui.element("rule-mode").value = "block";
  ui.element("rule-form").emit("submit");
  assert.match(ui.element("rule-editor-message").textContent, /already has a rule/);
  assert.equal(ui.posts().length, 0);
  ui.element("cancel-rule").emit("click");
  assert.equal(ui.element("rule-application").value, "");
  assert.equal(ui.element("rule-editor").open, false);
  assert.ok(ui.editor());

  const known = rulesPage(ruleTarget.id, { pending: false });
  for (const page of [
    { ...known, saved_policy_version: 2 },
    { ...known, rules: [...known.rules, known.rules[0]] },
    { ...known, rules: [...known.rules, { saved_mode: "allow" }] },
  ]) {
    const invalid = await ruleBrowser({
      state: { status: rulesStatus, page },
      api: (path) => assert.fail(path),
    });
    assert.equal(invalid.element("add-rule").hidden, true);
  }
  const future = { ...rulesStatus, policy_version: 3, saved_policy_version: 3 };
  const unsupported = await ruleBrowser({
    state: { status: future },
    api: (path) => assert.fail(path),
  });
  assert.equal(unsupported.element("add-rule").hidden, true);
});

test("enables Add only when every saved application has a complete writer projection", async () => {
  const known = rulesPage(ruleTarget.id, { pending: false });
  const extra = (saved_mode, sites) => ({
    target: { kind: "application", id: "second.browser" },
    saved_mode,
    pending: false,
    sites,
  });
  for (const [label, entry, allowed] of [
    ["Allow with empty sites", extra("allow", []), true],
    ["Block with empty sites", extra("block", []), true],
    ["Allow with missing sites", extra("allow", undefined), false],
    ["Limit with redacted sites", extra("limit", null), false],
    ["array-coerced mode", extra(["allow"], []), false],
  ]) {
    const ui = await ruleBrowser({
      state: { status: rulesStatus, page: { ...known, rules: [...known.rules, entry] } },
      api: (path) => assert.fail(path),
    });
    assert.equal(ui.element("add-rule").hidden, !allowed, label);
    assert.ok(ui.editor(), label);
    const second = ui.element("rules-entries").children.at(-1);
    assert.equal(
      second.children.some((child) => child.text === "Edit Rule"),
      allowed,
      label
    );
  }
});

test("will not apply a new ID created elsewhere after preview", async () => {
  for (const late of [false, true]) {
    const state = { status: rulesStatus };
    const id = "new.browser";
    const concurrentSave = () => {
      state.status = {
        ...rulesStatus,
        rules_revision: "rules:other",
        status_revision: "status:other",
      };
      state.page = rulesPage(id, { pending: false }, state.status);
    };
    const ui = await ruleBrowser({
      state,
      api(path) {
        if (path === "firewall/validate") return { can_activate: true };
        assert.equal(path, "firewall/apply");
        concurrentSave();
        return { http: 409, error: { code: "stale_revision" } };
      },
    });
    ui.element("add-rule").emit("click");
    ui.element("rule-application").value = id;
    ui.element("rule-mode").value = "allow";
    ui.element("rule-form").emit("submit");
    await setImmediate();
    if (!late) concurrentSave();
    ui.element("apply-rule").emit("click");
    await setImmediate();
    ui.tick();
    await setImmediate();
    assert.deepEqual(
      ui.posts().map(({ body }) => body.op),
      late ? ["validate", "apply"] : ["validate"]
    );
    assert.match(ui.element("rules-entries").text, /new\.browser.*Saved: Only These Sites/);
    assert.equal(ui.element("rule-editor").open, false);
    assert.equal(ui.element("rules-trial-actions").hidden, true);
  }
});

test("clears a hidden Add draft and ignores its delayed preview", async () => {
  let finish;
  const ui = await ruleBrowser({
    state: { status: rulesStatus },
    api(path) {
      assert.equal(path, "firewall/validate");
      return new Promise((resolve) => {
        finish = resolve;
      });
    },
  });
  ui.element("add-rule").emit("click");
  ui.element("rule-application").value = "private.new-app";
  ui.element("rule-mode").value = "allow";
  ui.element("rule-form").emit("submit");
  await setImmediate();
  ui.document.hidden = true;
  ui.document.emit("visibilitychange");
  assert.equal(ui.posts()[0].options.signal.aborted, true);
  finish({ can_activate: true });
  await setImmediate();
  assert.equal(ui.element("rule-editor").open, false);
  assert.equal(ui.element("rule-application").value, "");
  assert.equal(ui.element("apply-rule").disabled, true);
  assert.equal(ui.posts().length, 1);
});

test("keeps optional site-name help scoped to the current editor mode", async () => {
  const ui = await ruleBrowser({
    state: { status: rulesStatus },
    api: (path) => assert.fail(path),
  });
  assert.match(
    html,
    /<details id="rule-sites-help"[^>]*>\s*<summary>How Site Rules Match<\/summary>/
  );
  assert.match(html, /A listed IP address or CIDR takes precedence over the visible TLS name/);
  assert.match(
    html,
    /rule-sites-help-limit" hidden>When a TLS name is unavailable, this rule allows only listed IP/
  );
  assert.match(
    html,
    /rule-sites-help-except" hidden>When a TLS name is unavailable, this rule blocks only listed IP/
  );

  const help = ui.element("rule-sites-help");
  const limit = ui.element("rule-sites-help-limit");
  const except = ui.element("rule-sites-help-except");
  const mode = ui.element("rule-mode");
  const select = (value) => {
    mode.value = value;
    mode.emit("change");
  };
  ui.editor().emit("click");
  assert.equal(mode.value, "limit");
  assert.equal(help.hidden, false);
  assert.ok(!help.open);
  assert.equal(limit.hidden, false);
  assert.equal(except.hidden, true);

  help.open = true;
  select("except");
  assert.equal(help.open, true);
  assert.equal(limit.hidden, true);
  assert.equal(except.hidden, false);
  for (const universal of ["allow", "block"]) {
    select(universal);
    assert.equal(help.hidden, true);
    assert.equal(help.open, false);
    assert.equal(limit.hidden, true);
    assert.equal(except.hidden, true);
    select("limit");
    assert.equal(help.hidden, false);
    assert.equal(help.open, false);
    help.open = true;
  }
  assert.equal(ui.element("rule-sites").value, "saved-private.test");
  ui.element("rule-editor").emit("cancel");
  assert.equal(help.open, false);
  ui.element("add-rule").emit("click");
  assert.equal(help.hidden, true);
  assert.equal(ui.posts().length, 0);
});

test("previews and tries the exact revised application rule, then confirms its own receipt", async () => {
  const state = { status: rulesStatus };
  const ui = await ruleBrowser({
    state,
    api(path) {
      if (path === "firewall/validate") return { can_activate: true };
      if (path === "firewall/apply") {
        state.status = {
          ...rulesStatus,
          status_revision: "status:pending",
          pending: { ...trial, confirmable: true },
        };
        return { ...state.status, pending: trial };
      }
      assert.equal(path, "firewall/confirm");
      state.status = {
        ...rulesStatus,
        rules_revision: "rules:confirmed",
        status_revision: "status:confirmed",
      };
      state.row = {
        saved_mode: "except",
        effective_mode: "except",
        sites: ["example.test", "192.0.2.0/24"],
      };
      return state.status;
    },
  });
  ui.editor().emit("click");
  assert.equal(ui.element("rule-sites").value, "saved-private.test");
  ui.element("rule-mode").value = "except";
  ui.element("rule-sites").value = "example.test\n 192.0.2.0/24 ";
  ui.element("apply-rule").emit("click");
  assert.equal(ui.posts().length, 0);
  ui.element("rule-form").emit("submit");
  await setImmediate();
  assert.equal(ui.element("apply-rule").disabled, false);
  ui.element("rule-sites").value = "different.test";
  ui.element("apply-rule").emit("click");
  assert.equal(ui.posts().length, 1);
  ui.element("rule-sites").value = "example.test\n 192.0.2.0/24 ";
  ui.element("apply-rule").emit("click");
  await setImmediate();
  assert.equal(ui.element("rules-deadline").dateTime, trial.deadline);
  assert.equal(ui.element("rules-trial-actions").hidden, false);
  assert.equal(ui.element("rule-editor").open, false);
  assert.equal(ui.element("rules-summary").focused, true);
  ui.document.hidden = true;
  ui.document.emit("visibilitychange");
  assert.equal(ui.element("rules-trial-actions").hidden, true);
  assert.equal(ui.element("rules-deadline").textContent, "");
  ui.document.hidden = false;
  ui.document.emit("visibilitychange");
  await setImmediate();
  ui.open("rules");
  await setImmediate();
  assert.equal(ui.element("rules-deadline").dateTime, trial.deadline);
  ui.element("confirm-rule").emit("click");
  await setImmediate();
  const fields = {
    target: ruleTarget,
    expected_revision: "rules:1",
    expected_incarnation: null,
    rule: { mode: "except", sites: ["example.test", "192.0.2.0/24"] },
  };
  assert.deepEqual(
    ui.posts().map(({ body }) => body),
    [
      { op: "validate", ...fields },
      { op: "apply", ...fields },
      { op: "confirm", pending_revision: trial.revision },
    ]
  );
  for (const { options } of ui.posts())
    assert.equal(options.headers["X-Palladium-CSRF"], "test-csrf");
  assert.deepEqual(
    ui.requests
      .slice(ui.requests.findIndex(({ path }) => path === "firewall/confirm") - 2)
      .slice(0, 3)
      .map(({ path }) => path),
    ["auth/session", "firewall/status", "firewall/confirm"]
  );
  assert.match(ui.element("rules-entries").text, /Saved: Everything Except These Sites/);
  assert.equal(ui.element("rule-notice").textContent, "Application rule saved.");
});

test("tries removal without a preview and lets its authenticated owner roll back", async () => {
  const state = { status: rulesStatus };
  const ui = await ruleBrowser({
    state,
    api(path) {
      if (path === "firewall/remove") {
        state.status = {
          ...rulesStatus,
          status_revision: "status:degraded",
          pending: { ...trial, confirmable: false, effective: false },
        };
        return { ...state.status, pending: trial };
      }
      assert.equal(path, "firewall/rollback");
      state.status = {
        ...rulesStatus,
        rules_revision: "rules:restored",
        status_revision: "status:restored",
      };
      return state.status;
    },
  });
  ui.editor().emit("click");
  ui.element("remove-rule").emit("click");
  await setImmediate();
  assert.equal(ui.element("confirm-rule").disabled, true);
  ui.element("confirm-rule").emit("click");
  assert.equal(ui.posts().length, 1);
  ui.element("rollback-rule").emit("click");
  await setImmediate();
  assert.deepEqual(
    ui.posts().map(({ body }) => body),
    [
      {
        op: "remove",
        target: ruleTarget,
        expected_revision: "rules:1",
        expected_incarnation: null,
      },
      { op: "rollback", pending_revision: trial.revision },
    ]
  );
  assert.equal(ui.posts()[1].options.headers["X-Palladium-CSRF"], "test-csrf");
  assert.equal(ui.element("rule-notice").textContent, "Application rule trial rolled back.");
});

test("withholds edits from readers, malformed rows and unowned trials", async () => {
  const pending = { ...rulesStatus, pending: { ...trial, confirmable: true } };
  for (const setup of [
    { state: { status: pending } },
    { state: { status: { ...rulesStatus, pending: { ...pending.pending, deadline: "later" } } } },
    { state: { status: rulesStatus, row: { sites: null } } },
    { state: { status: rulesStatus }, capabilities: rulesAccess, role: "reader" },
  ]) {
    const ui = await ruleBrowser({
      ...setup,
      api(path) {
        assert.fail(path);
      },
    });
    assert.equal(ui.editor(), undefined);
    assert.equal(ui.element("rules-trial-actions").hidden, true);
    ui.element("confirm-rule").emit("click");
    ui.element("rollback-rule").emit("click");
    assert.equal(ui.posts().length, 0);
    assert.doesNotMatch(ui.element("rules-entries").text, /private\.test/);
  }
});

test("trusts the daemon on expiry and never adopts an unverified trial receipt", async () => {
  for (const stage of ["expire", "alter deadline", "malformed receipt"]) {
    const state = { status: rulesStatus };
    const ui = await ruleBrowser({
      state,
      api(path) {
        if (path === "firewall/remove") {
          state.status = {
            ...rulesStatus,
            status_revision: "status:pending",
            pending: { ...trial, confirmable: true },
          };
          const pending = stage === "malformed receipt" ? { ...trial, deadline: "soon" } : trial;
          return { ...state.status, pending };
        }
        assert.equal(path, "firewall/confirm");
        assert.equal(stage, "expire");
        state.status = {
          ...rulesStatus,
          rules_revision: "rules:expired",
          status_revision: "status:expired",
        };
        return { http: 409, error: { code: "confirmation_expired" } };
      },
    });
    ui.editor().emit("click");
    ui.element("remove-rule").emit("click");
    await setImmediate();
    if (stage === "alter deadline") state.status.pending.deadline = "2032-01-02T03:04:06Z";
    ui.element("confirm-rule").emit("click");
    await setImmediate();
    ui.tick();
    await setImmediate();
    assert.deepEqual(
      ui.posts().map(({ body }) => body.op),
      stage === "expire" ? ["remove", "confirm"] : ["remove"]
    );
    assert.equal(ui.element("rules-trial-actions").hidden, true);
    assert.doesNotMatch(ui.element("rule-notice").textContent, /rule saved/);
  }
});

test("requires a fresh review after a stale preview or a competing write", async () => {
  for (const refusedByWrite of [false, true]) {
    const state = { status: rulesStatus };
    const ui = await ruleBrowser({
      state,
      api(path) {
        if (path === "firewall/validate") return { can_activate: true };
        assert.equal(path, "firewall/apply");
        state.status = {
          ...rulesStatus,
          status_revision: "status:other",
          pending: { ...trial, confirmable: true },
        };
        return { http: 409, error: { code: "change_pending" } };
      },
    });
    ui.editor().emit("click");
    ui.element("rule-form").emit("submit");
    await setImmediate();
    if (!refusedByWrite) state.status = { ...rulesStatus, rules_revision: "rules:other" };
    ui.element("apply-rule").emit("click");
    await setImmediate();
    ui.tick();
    await setImmediate();
    assert.deepEqual(
      ui.posts().map(({ body }) => body.op),
      refusedByWrite ? ["validate", "apply"] : ["validate"]
    );
    assert.equal(ui.element("rule-editor").open, false);
    assert.equal(ui.element("rules-trial-actions").hidden, true);
    assert.match(ui.element("rule-notice").textContent, /Review the current/);
  }
});

test("aborts a hidden draft and drops a delayed trial response after disconnect or session replacement", async () => {
  for (const end of ["hidden", "offline", "replaced"]) {
    const state = { status: rulesStatus };
    let csrf = "test-csrf";
    let reply;
    const ui = await ruleBrowser({
      state,
      auth: () => ({ csrf, role: "administrator" }),
      api(path) {
        if (path === "firewall/validate" && end !== "hidden") return { can_activate: true };
        return new Promise((resolve) => {
          reply = resolve;
        });
      },
    });
    ui.editor().emit("click");
    ui.element("rule-form").emit("submit");
    await setImmediate();
    if (end !== "hidden") ui.element("apply-rule").emit("click");
    await setImmediate();
    const pending = ui.posts().at(-1);
    if (end === "hidden") {
      ui.document.hidden = true;
      ui.document.emit("visibilitychange");
    } else if (end === "offline") {
      ui.window.emit("offline");
    } else {
      csrf = "replacement-csrf";
      ui.tick();
      await setImmediate();
    }
    assert.equal(pending.options.signal.aborted, true);
    reply({ ...rulesStatus, can_activate: true, pending: trial });
    await setImmediate();
    assert.equal(ui.element("rule-editor").open, false);
    assert.equal(ui.element("rule-sites").value, "");
    assert.equal(ui.element("rules-trial-actions").hidden, true);
    assert.equal(ui.element("rules-entries").text, "");
    assert.equal(ui.posts().length, end === "hidden" ? 1 : 2);
  }
});

test("prioritizes manual status refresh over a background poll", async () => {
  const automatic = Promise.withResolvers();
  const manual = Promise.withResolvers();
  const responses = [rulesStatus, automatic.promise, manual.promise];
  const ui = web({ status: () => responses.shift() ?? rulesStatus });
  const statuses = () => ui.requests.filter(({ path }) => path === "firewall/status");
  await setImmediate();
  assert.equal(ui.element("status").textContent, "Firewall On");

  ui.tick();
  await setImmediate();
  assert.equal(statuses().length, 2);
  ui.element("refresh").emit("click");
  await setImmediate();
  assert.equal(statuses().length, 3);
  assert.equal(statuses()[1].options.signal.aborted, true);
  assert.equal(statuses()[2].options.headers["X-Palladium-Refresh"], "1");

  ui.element("refresh").emit("click");
  ui.tick();
  await setImmediate();
  assert.equal(statuses().length, 3);
  assert.equal(statuses()[2].options.signal.aborted, false);

  manual.resolve({ ...rulesStatus, on: false });
  await setImmediate();
  assert.equal(ui.element("status").textContent, "Firewall Off");
  automatic.resolve(rulesStatus);
  await setImmediate();
  assert.equal(ui.element("status").textContent, "Firewall Off");
});

test("shows authorized rules and uses the evaluated application mode", async () => {
  const setup = (capabilities) =>
    web({ capabilities, status: () => rulesStatus, api: () => rulesPage("/usr/bin/browser") });
  const denied = setup({ ...rulesAccess, permissions: ["status.read"] });
  const unsupported = setup({ ...rulesAccess, operations: ["status"] });
  const ui = setup(rulesAccess);
  await setImmediate();
  assert.equal(denied.element("rules").hidden, true);
  assert.equal(unsupported.element("rules").hidden, true);
  assert.equal(ui.element("rules").hidden, false);
  assert.ok(!ui.requests.some(({ path }) => path === "firewall/rules"));
  ui.open("rules");
  await setImmediate();
  const { text } = ui.element("rules-entries");
  assert.match(text, /\/usr\/bin\/browser.*Saved: Only These Sites.*Effective: Block Everything/);
  assert.match(text, /Pending Change/);
  assert.doesNotMatch(text, /private-container|private\.test/);
  const [read] = ui.requests.filter(({ path }) => path === "firewall/rules");
  assert.equal(read.options.cache, "no-store");
  assert.equal(read.options.method, undefined);
  assert.ok(!ui.requests.some(({ path }) => path === "firewall/workloads"));
});

test("shows saved container rules without exposing an editor or claiming enforcement", async () => {
  const id = "b".repeat(64);
  const snapshot = rulesPage("/usr/bin/browser", { pending: false });
  snapshot.rules.push({
    target: { kind: "container", id },
    saved_mode: "allow",
    effective_mode: null,
    coverage: "unsupported",
    pending: false,
    sites: [],
  });
  const ui = web({
    capabilities: ruleAdmin,
    role: "administrator",
    status: () => rulesStatus,
    api: () => snapshot,
  });
  await setImmediate();
  ui.open("rules");
  await setImmediate();
  const [app, container] = ui.element("rules-entries").children;
  assert.match(app.text, /Edit Rule/);
  const [title, details, disclosure] = container.children;
  assert.equal(title.text, "Container");
  assert.equal(details.text, "Saved: Allow Everything · Effective: Unavailable");
  assert.equal(disclosure.open, false);
  assert.deepEqual(
    disclosure.children.slice(0, 2).map(({ text }) => text),
    ["Workload ID", id]
  );
  assert.doesNotMatch(container.text, /Edit Rule|private-container/);
  assert.equal(disclosure.children[2].hidden, true);
});

const containerRemovalTarget = { kind: "container", id: "b".repeat(64) };
const stoppedContainerRule = {
  target: containerRemovalTarget,
  saved_mode: "allow",
  pending: false,
  coverage: "offline",
  reason: "container_stopped",
};

const containerRemovalButton = (ui) =>
  ui.element("rules-entries").children[0].children[2].children[2];

test("tries stopped or missing Allow Everything container rule removal with a timed receipt", async () => {
  for (const [reason, action] of [
    ["container_stopped", "confirm"],
    ["missing_container", "rollback"],
  ]) {
    const before = { ...rulesStatus, inventory_revision: inventoryRevision };
    const rule = { ...stoppedContainerRule, reason };
    const state = { status: before, page: { ...before, rules: [rule] } };
    const receipt = { ...trial, effective: false };
    const ui = await ruleBrowser({
      state,
      api(path) {
        if (path === "firewall/remove") {
          state.status = {
            ...before,
            status_revision: "status:container-pending",
            pending: { ...receipt, confirmable: true },
          };
          state.page = { ...state.status, rules: [{ ...rule, pending: true }] };
          return { ...state.status, pending: receipt };
        }
        assert.equal(path, `firewall/${action}`);
        state.status = {
          ...before,
          rules_revision: "rules:removed",
          status_revision: "status:done",
        };
        state.page = { ...state.status, rules: action === "confirm" ? [] : [rule] };
        return state.status;
      },
    });
    const button = containerRemovalButton(ui);
    assert.equal(button.hidden, false);
    button.emit("click");
    await setImmediate();
    assert.deepEqual(ui.posts()[0].body, {
      op: "remove",
      target: containerRemovalTarget,
      expected_revision: before.rules_revision,
      expected_incarnation: null,
    });
    assert.equal(ui.element("rules-deadline").dateTime, receipt.deadline);
    assert.equal(ui.element(`${action}-rule`).disabled, false);
    ui.element(`${action}-rule`).emit("click");
    await setImmediate();
    assert.deepEqual(ui.posts()[1].body, { op: action, pending_revision: receipt.revision });
    assert.equal(
      ui.element("rule-notice").textContent,
      action === "confirm" ? "Saved container rule removed." : "Container rule removal rolled back."
    );
  }
});

test("container rule removal rejects restrictive, live and unverified inventory rows", async () => {
  const before = { ...rulesStatus, inventory_revision: inventoryRevision };
  const invalidRevision = { ...before, inventory_revision: "invalid-inventory" };
  for (const [status, rules] of [
    [before, [{ ...stoppedContainerRule, saved_mode: "block" }]],
    [before, [{ ...stoppedContainerRule, reason: "first_packet_unverified" }]],
    [before, [{ ...stoppedContainerRule, coverage: "unsupported" }]],
    [before, [{ ...stoppedContainerRule, reason: "runtime_offline" }]],
    [before, [stoppedContainerRule, stoppedContainerRule]],
    [invalidRevision, [stoppedContainerRule]],
  ]) {
    const state = { status, page: { ...status, rules } };
    const ui = await ruleBrowser({ state, api: (path) => assert.fail(path) });
    const button = containerRemovalButton(ui);
    assert.notEqual(button?.hidden, false);
    button?.emit("click");
    await setImmediate();
    assert.equal(ui.posts().length, 0);
  }
});

test("container rule removal refuses inventory changes after review", async () => {
  const before = { ...rulesStatus, inventory_revision: inventoryRevision };
  const state = { status: before, page: { ...before, rules: [stoppedContainerRule] } };
  const ui = await ruleBrowser({ state, api: (path) => assert.fail(path) });
  const button = containerRemovalButton(ui);
  assert.equal(button.hidden, false);
  state.status = { ...before, inventory_revision: `${inventoryRevision.slice(0, -1)}b` };
  button.emit("click");
  await setImmediate();
  assert.equal(ui.posts().length, 0);
  assert.match(ui.element("rule-notice").textContent, /The firewall changed/);
});

test("refreshes container rule reasons after inventory changes without replacing application rows", async () => {
  let revision = inventoryRevision;
  let replyRevision = revision;
  let reason = "first_packet_unverified";
  const base = rulesPage("/usr/bin/browser", { pending: false });
  const ui = web({
    capabilities: ruleAdmin,
    role: "administrator",
    status: () => ({ ...rulesStatus, inventory_revision: revision }),
    api: () => ({
      ...base,
      inventory_revision: replyRevision,
      rules: [
        ...base.rules,
        {
          target: { kind: "container", id: "b".repeat(64) },
          saved_mode: "allow",
          reason,
        },
      ],
    }),
  });
  await setImmediate();
  ui.open("rules");
  await setImmediate();
  const [app, container] = ui.element("rules-entries").children;
  assert.match(container.text, /First packet protection unverified/);
  revision += "-changed";
  ui.tick();
  await setImmediate();
  assert.match(container.text, /Effective: Unavailable/);
  assert.equal(ui.element("rules-entries").children[0], app);
  replyRevision = revision;
  reason = "container_stopped";
  ui.tick();
  await setImmediate();
  assert.match(container.text, /Effective: Container stopped/);
  assert.equal(ui.element("rules-entries").children[1], container);
});

test("publishes Rules only when both revision markers match Status", async () => {
  let status = rulesStatus;
  let page = rulesPage("skewed-status", {}, { ...rulesStatus, status_revision: "status:0" });
  const ui = web({ capabilities: rulesAccess, status: () => status, api: () => page });
  await setImmediate();
  ui.open("rules");
  await setImmediate();
  assert.equal(ui.element("rules-entries").text, "");
  page = rulesPage("skewed-rules", {}, { ...rulesStatus, rules_revision: "rules:0" });
  ui.tick();
  await setImmediate();
  assert.equal(ui.element("rules-entries").text, "");

  page = rulesPage("verified");
  ui.tick();
  await setImmediate();
  assert.match(ui.element("rules-entries").text, /verified.*Effective: Block Everything/);
  const rows = ui.element("rules-entries").children;
  ui.tick();
  await setImmediate();
  assert.equal(ui.element("rules-entries").children, rows);

  status = { ...rulesStatus, status_revision: "status:2", on: false };
  page = rulesPage("verified", {}, status);
  ui.tick();
  await setImmediate();
  assert.match(ui.element("rules-entries").text, /verified.*Effective: Inactive/);

  status = { http: 409, error: { code: "stale_revision" } };
  ui.tick();
  await setImmediate();
  assert.equal(ui.element("rules-entries").text, "");
  assert.equal(ui.element("rules").hidden, false);
});

test("shows saved image policy alongside application rules with unavailable enforcement", async () => {
  const repository = "docker.io/atb00ker/palladium";
  const snapshot = {
    ...rulesPage("/usr/bin/browser", { pending: false }),
    image_rules: [
      { repository, saved_mode: "limit", effective_mode: "limit", pending: true },
      { repository: "unverified-local-name", saved_mode: "allow" },
    ],
  };
  const ui = web({
    capabilities: rulesAccess,
    status: () => rulesStatus,
    api: () => snapshot,
  });
  await setImmediate();
  ui.open("rules");
  await setImmediate();
  const [application, image] = ui.element("rules-entries").children;
  assert.match(application.text, /\/usr\/bin\/browser/);
  assert.equal(
    image.text,
    `${repository} Saved: Only These Sites · Effective: Unavailable · Pending Change`
  );
  assert.doesNotMatch(ui.element("rules-entries").text, /unverified-local-name|Edit Rule/);
});

test("purges Rules on tab hide and starts a fresh read when reopened", async () => {
  let page = rulesPage("old-rules");
  const ui = web({ capabilities: rulesAccess, status: () => rulesStatus, api: () => page });
  await setImmediate();
  ui.open("rules");
  await setImmediate();
  assert.match(ui.element("rules-entries").text, /old-rules/);
  ui.document.hidden = true;
  ui.document.emit("visibilitychange");
  assert.equal(ui.element("rules-entries").text, "");
  assert.equal(ui.element("rules").open, false);
  assert.equal(ui.element("rules").hidden, true);

  page = rulesPage("fresh-rules");
  ui.document.hidden = false;
  ui.document.emit("visibilitychange");
  await setImmediate();
  assert.equal(ui.element("rules").hidden, false);
  assert.equal(ui.element("rules-entries").text, "");
  ui.open("rules");
  await setImmediate();
  assert.match(ui.element("rules-entries").text, /fresh-rules/);
});

test("ignores a late Rules reply after disconnect or session replacement", async () => {
  for (const disconnect of [false, true]) {
    let csrf = "test-csrf";
    let finish;
    const ui = web({
      capabilities: rulesAccess,
      auth: () => ({ csrf, role: "reader" }),
      status: () => rulesStatus,
      api: () =>
        new Promise((resolve) => {
          finish = resolve;
        }),
    });
    await setImmediate();
    ui.open("rules");
    await setImmediate();
    const { options } = ui.requests.find(({ path }) => path === "firewall/rules");
    if (disconnect) {
      ui.window.emit("offline");
      assert.equal(options.signal.aborted, true);
    } else {
      csrf = "new-session";
    }
    finish(rulesPage("late-rules"));
    await setImmediate();
    assert.equal(ui.element("rules-entries").text, "");
    assert.equal(ui.element("rules").hidden, true);
    assert.equal(ui.element("sign-in").hidden, false);
  }
});

test("canceling Web shutdown leaves the session and retained Activity open", async () => {
  const ui = web({ role: "administrator", api: () => page([connection("saved")]) });
  await setImmediate();
  ui.open();
  await setImmediate();
  ui.element("disable").emit("click");
  assert.equal(ui.element("shutdown").open, true);
  ui.element("cancel").emit("click");
  assert.equal(ui.element("shutdown").open, false);
  assert.equal(ui.element("device").hidden, false);
  assert.match(ui.rows(), /saved/);
  assert.equal(
    ui.requests.some(({ path }) => path === "auth/disable"),
    false
  );
});

test("clears authorized data while verifying Web shutdown and handles the exact reply", async () => {
  for (const [result, message, signedOut] of [
    [{ disabled: true, rollback_checked: true }, /Manage the firewall locally/, true],
    [{ disabled: true, rollback_checked: false }, /trial will expire/, true],
    [{ disabled: true }, /Could not verify shutdown/, false],
    [{ http: 503, error: { code: "firewall_unavailable" } }, /local firewall service/, false],
    [null, /Could not verify shutdown/, false],
  ]) {
    let finish;
    const ui = web({
      role: "administrator",
      api: (path) => {
        if (path === "firewall/activity") return page([connection("saved")]);
        assert.equal(path, "auth/disable");
        return new Promise((resolve, reject) => {
          finish = () => (result ? resolve(result) : reject(new Error("Offline")));
        });
      },
    });
    await setImmediate();
    ui.open();
    await setImmediate();
    assert.match(ui.rows(), /saved/);
    ui.element("disable").emit("click");
    ui.element("confirm").emit("click");
    ui.element("confirm").emit("click");
    assert.equal(ui.element("device").hidden, true);
    assert.equal(ui.element("sign-in").hidden, true);
    assert.doesNotMatch(ui.rows(), /saved/);
    const changes = ui.requests.filter(({ path }) => path === "auth/disable");
    assert.equal(changes.length, 1);
    assert.deepEqual(changes[0].body, { confirm: true });
    assert.equal(changes[0].options.headers["X-Palladium-CSRF"], "test-csrf");
    assert.ok(changes[0].options.signal instanceof AbortSignal);
    finish();
    await setImmediate();
    assert.match(ui.element("message").textContent, message);
    assert.equal(ui.element("device").hidden, true);
    assert.equal(ui.element("sign-in").hidden, signedOut);
    assert.doesNotMatch(ui.rows(), /saved/);
  }
});

test("distinguishes a firewall outage at sign-in and reloads after recovery", async () => {
  const credentials = { csrf: "fresh-session", role: "reader" };
  let reply;
  const ui = web({
    auth: () =>
      reply === credentials ? credentials : { http: 401, error: { code: "sign_in_required" } },
    api(path) {
      assert.equal(path, "auth/login");
      return reply;
    },
  });
  await setImmediate();
  const submit = { disabled: false };
  ui.element("login").querySelector = () => submit;

  for (const [http, code, message] of [
    [401, "invalid_credentials", "Access key rejected."],
    [503, "web_unavailable", "Palladium could not open a session."],
    [
      503,
      "firewall_unavailable",
      "The local firewall service is unavailable. Sign in again when it returns.",
    ],
  ]) {
    reply = { http, error: { code } };
    ui.element("token").value = "fixture-key";
    ui.element("login").emit("submit");
    await setImmediate();
    assert.equal(ui.element("message").textContent, message);
    assert.equal(ui.element("sign-in").hidden, false);
    assert.equal(ui.element("device").hidden, true);
    assert.equal(ui.element("token").value, "");
    assert.equal(submit.disabled, false);
  }
  assert.equal(ui.requests.filter(({ path }) => path === "firewall/status").length, 0);

  reply = credentials;
  ui.element("token").value = "fixture-key";
  ui.element("login").emit("submit");
  await setImmediate();
  assert.equal(ui.element("message").textContent, "");
  assert.equal(ui.element("sign-in").hidden, true);
  assert.equal(ui.element("device").hidden, false);
  assert.equal(ui.element("status").textContent, "Firewall On");
  assert.equal(ui.requests.filter(({ path }) => path === "firewall/status").length, 1);
});

test("ignores a shutdown reply after a fresh sign-in", async () => {
  let credentials = { csrf: "old-session", role: "administrator" };
  let finish;
  let channel;
  const ui = web({
    auth: () => credentials,
    BroadcastChannel: class {
      constructor() {
        channel = this;
      }

      postMessage() {}
    },
    api: (path) => {
      if (path === "auth/login") return credentials;
      assert.equal(path, "auth/disable");
      return new Promise((resolve) => {
        finish = resolve;
      });
    },
  });
  await setImmediate();
  ui.element("disable").emit("click");
  ui.element("confirm").emit("click");
  channel.onmessage();
  assert.equal(ui.element("sign-in").hidden, false);
  credentials = { csrf: "new-session", role: "administrator" };
  ui.element("login").querySelector = () => ({ disabled: false });
  ui.element("login").emit("submit");
  await setImmediate();
  finish({ disabled: true, rollback_checked: true });
  await setImmediate();
  assert.equal(ui.element("device").hidden, false);
  assert.equal(ui.element("status").textContent, "Firewall On");
});

test("uses the advertised Activity grant and suppresses destinations for readers", async () => {
  const futureTarget = connection("unsupported", { target: { kind: "container", id: "unknown" } });
  const read = () =>
    page([
      connection("browser"),
      futureTarget,
      { id: "change", kind: "change", change: "rules", last: 250, count: 2 },
    ]);
  const denied = web({ capabilities: { ...reader, permissions: [] }, api: read });
  const authorized = web({ api: read });
  const administrator = web({
    capabilities: { ...reader, permissions: [...reader.permissions, "destinations.read"] },
    role: "administrator",
    api: read,
  });
  await setImmediate();
  assert.equal(denied.element("activity").hidden, true);
  assert.equal(denied.requests.filter(({ path }) => path === "firewall/capabilities").length, 1);
  assert.equal(authorized.element("activity").hidden, false);
  assert.equal(authorized.element("disable").hidden, true);
  assert.equal(administrator.element("disable").hidden, false);
  authorized.open();
  administrator.open();
  await setImmediate();
  assert.match(
    authorized.rows(),
    /Allowed.*\/usr\/bin\/browser.*Firewall Rules Changed.*2 changes/
  );
  assert.doesNotMatch(authorized.rows(), /example\.test|192\.0\.2\.1|unknown/);
  assert.match(administrator.rows(), /example\.test/);
  const request = authorized.requests.at(-1);
  assert.deepEqual(request.body, { op: "activity", filter: {}, before: null, limit: 24 });
  assert.equal(request.options.headers["X-Palladium-CSRF"], "test-csrf");
  assert.equal(request.options.cache, "no-store");
});

test("applies journal batches over older snapshots and only polls Activity while visible", async () => {
  const journal = {
    "view:1": { upserts: [], deleted: [], changes_cursor: "view:2", has_more: true },
    "view:2": {
      upserts: [connection("folded", { count: 4 })],
      deleted: ["removed"],
      changes_cursor: "view:3",
    },
    "view:3": { upserts: [], deleted: [], changes_cursor: "view:3" },
  };
  const ui = web({
    api(path, body) {
      if (path === "firewall/activity-changes") return { generation, ...journal[body.cursor] };
      if (body.before === "page:24")
        return page([connection("folded"), connection("removed"), connection("older")]);
      return page([connection("top", { kind: "blocked", last: 600 })], "page:24");
    },
  });
  await setImmediate();
  ui.open();
  await setImmediate();
  ui.document.hidden = true;
  ui.tick();
  assert.ok(!ui.requests.some(({ path }) => path === "firewall/activity-changes"));
  ui.document.hidden = false;
  ui.tick();
  await setImmediate();
  ui.element("activity-older").emit("click");
  await setImmediate();
  assert.deepEqual(
    ui.requests.slice(-3).map(({ body }) => body.cursor ?? body.before),
    ["view:1", "view:2", "page:24"]
  );
  assert.match(
    ui.rows(),
    /Blocked.*\/usr\/bin\/top.*\/usr\/bin\/folded.*4 connections.*\/usr\/bin\/older/
  );
  assert.doesNotMatch(ui.rows(), /removed/);
  assert.equal(ui.element("activity-older").hidden, true);
  const rows = ui.element("activity-entries").children;
  ui.tick();
  await setImmediate();
  assert.equal(ui.element("activity-entries").children, rows);
});

test("filters, resets a lost cursor and retains manual refresh on older services", async () => {
  let resets = 0;
  const ui = web({
    api(path, body) {
      if (path === "firewall/activity-changes")
        return { http: 409, error: { code: "cursor_reset" } };
      return page([
        connection(body.filter.search ? `match-${++resets}` : "initial", { kind: "blocked" }),
      ]);
    },
  });
  const olderService = web({
    capabilities: { ...reader, operations: ["activity"] },
    api: () => page([]),
  });
  await setImmediate();
  ui.open();
  olderService.open();
  await setImmediate();
  assert.equal(olderService.element("activity-recovery").hidden, true);
  ui.element("activity-kind").value = "blocked";
  ui.element("activity-search").value = "  match  ";
  ui.element("activity-filters").emit("submit");
  await setImmediate();
  assert.deepEqual(ui.requests.at(-1).body.filter, { kind: "blocked", search: "match" });
  ui.element("activity-refresh").emit("click");
  await setImmediate();
  assert.deepEqual(ui.requests.at(-1).body.filter, { kind: "blocked", search: "match" });
  assert.match(ui.rows(), /match-2/);
  assert.doesNotMatch(ui.rows(), /match-1/);
  const requestsBefore = ui.requests.length;
  ui.element("activity-search").value = "香".repeat(86);
  ui.element("activity-filters").emit("submit");
  assert.equal(ui.requests.length, requestsBefore);
  assert.equal(ui.element("activity-message").textContent, "Use a shorter search.");
  olderService.tick();
  olderService.element("activity-refresh").emit("click");
  await setImmediate();
  assert.equal(olderService.requests.filter(({ path }) => path === "firewall/activity").length, 2);
  assert.ok(!olderService.requests.some(({ path }) => path === "firewall/activity-changes"));
});

test("clears rows, filters and outstanding replies on sign-out and disconnect", async () => {
  const setups = [(ui) => ui.element("logout").emit("click"), (ui) => ui.window.emit("offline")];
  for (const endSession of setups) {
    let finish;
    const ui = web({
      api(path) {
        if (path === "firewall/activity-changes")
          return new Promise((resolve) => {
            finish = resolve;
          });
        if (path === "auth/logout") return {};
        return page([connection("initial")]);
      },
    });
    await setImmediate();
    ui.open();
    await setImmediate();
    assert.match(ui.rows(), /initial/);
    ui.element("activity-search").value = "private filter";
    ui.element("activity-refresh").emit("click");
    const signal = ui.requests.at(-1).options.signal;
    endSession(ui);
    assert.equal(signal.aborted, true);
    assert.equal(ui.element("activity").hidden, true);
    assert.equal(ui.element("activity-search").value, "");
    assert.equal(ui.rows(), "");
    finish({ generation, upserts: [connection("late")], deleted: [], changes_cursor: "view:2" });
    await setImmediate();
    assert.equal(ui.rows(), "");
  }
});

test("recovers an expired snapshot and clears Activity when authorization is revoked", async () => {
  const ui = web({
    api(path, body) {
      if (path === "firewall/activity-changes")
        return { http: 403, error: { code: "permission_denied" } };
      if (body.before) return { http: 409, error: { code: "cursor_reset" } };
      return { ...page([connection("current")], "page:24"), recovered: true };
    },
  });
  await setImmediate();
  ui.open();
  await setImmediate();
  assert.equal(ui.element("activity-recovery").hidden, false);
  ui.element("activity-older").emit("click");
  await setImmediate();
  assert.equal(
    ui.element("activity-message").textContent,
    "Activity refreshed. Load older entries again."
  );
  assert.equal(ui.element("activity-older").hidden, false);
  assert.equal(ui.requests.at(-1).body.before, null);
  ui.element("activity-refresh").emit("click");
  await setImmediate();
  assert.equal(ui.rows(), "");
  assert.equal(ui.element("activity-recovery").hidden, true);
  assert.equal(ui.element("activity").hidden, true);
  assert.equal(ui.element("sign-in").hidden, false);
});

test("retries a transient capability failure during the next authenticated refresh", async () => {
  let checks = 0;
  const ui = web({
    capabilities: () => (++checks === 1 ? { http: 503 } : reader),
    api: () => page([]),
  });
  await setImmediate();
  assert.equal(ui.element("activity").hidden, true);
  ui.tick();
  await setImmediate();
  assert.equal(ui.element("activity").hidden, false);
});

test("clears unshared activity when the cookie changes without live activity support", async () => {
  let activeRole = "administrator";
  const ui = web({
    auth: () => ({ csrf: activeRole, role: activeRole }),
    capabilities: { permissions: ["activity.read", "destinations.read"], operations: ["activity"] },
    api: () => page([connection("sensitive")]),
  });
  await setImmediate();
  ui.open();
  ui.element("activity-search").value = "private query";
  await setImmediate();
  assert.match(ui.rows(), /example\.test/);
  activeRole = "reader";
  ui.tick();
  await setImmediate();
  assert.equal(ui.rows(), "");
  assert.equal(ui.element("activity-search").value, "");
  assert.equal(ui.element("activity").hidden, true);
  assert.equal(ui.element("sign-in").hidden, false);
});

test("hiding the page clears sensitive filters and discards an outstanding response", async () => {
  let finish;
  const delayed = new Promise((resolve) => {
    finish = resolve;
  });
  const ui = web({ api: () => delayed });
  await setImmediate();
  ui.open();
  ui.element("activity-search").value = "private search";
  ui.document.hidden = true;
  ui.document.emit("visibilitychange");
  finish(page([connection("delayed")]));
  await setImmediate();
  assert.equal(ui.rows(), "");
  assert.equal(ui.element("activity-search").value, "");
  assert.equal(ui.element("activity").open, false);
  assert.equal(ui.element("activity").hidden, true);
  ui.document.hidden = false;
  ui.document.emit("visibilitychange");
  await setImmediate();
  assert.equal(ui.element("activity").hidden, false);
  assert.equal(ui.element("activity").open, false);
});

const activityManager = {
  permissions: [...reader.permissions, "activity.manage"],
  operations: [...reader.operations, "activity_settings", "set_activity", "clear_activity"],
};

test("uses advertised management operations to load and save Activity settings", async () => {
  let settings = { retention_days: 7, allowed: true };
  const ui = web({
    capabilities: activityManager,
    role: "administrator",
    api(path, body) {
      if (path === "firewall/activity-settings") {
        if (body) settings = body.settings;
        return { settings };
      }
      return page([]);
    },
  });
  const readerUi = web({ api: () => page([]) });
  await setImmediate();
  ui.open();
  readerUi.open();
  await setImmediate();
  assert.equal(ui.element("open-activity-settings").hidden, false);
  assert.equal(readerUi.element("open-activity-settings").hidden, true);
  assert.equal(readerUi.element("clear-activity").hidden, true);
  readerUi.element("open-activity-settings").emit("click");
  assert.ok(!readerUi.requests.some(({ path }) => path === "firewall/activity-settings"));

  ui.element("open-activity-settings").emit("click");
  await setImmediate();
  assert.equal(ui.element("activity-settings").open, true);
  assert.equal(ui.element("activity-retention").value, 7);
  assert.equal(ui.element("activity-allowed").checked, true);
  ui.element("activity-retention").value = "14";
  ui.element("activity-allowed").checked = false;
  ui.element("activity-settings-form").emit("submit");
  await setImmediate();
  const saved = ui.requests.find(({ path, body }) => path === "firewall/activity-settings" && body);
  assert.deepEqual(saved.body, {
    op: "set_activity",
    settings: { retention_days: 14, allowed: false },
  });
  assert.equal(saved.options.headers["X-Palladium-CSRF"], "test-csrf");
  assert.equal(ui.element("activity-settings").open, false);
  assert.equal(ui.element("activity-action-message").textContent, "Activity settings saved.");
  assert.equal(ui.requests.filter(({ path }) => path === "firewall/activity").length, 2);
});

test("clears only the confirmed generation and refreshes instead of retrying a stale clear", async () => {
  let current = generation;
  let cleared = false;
  const ui = web({
    capabilities: activityManager,
    api(path, body) {
      if (path === "firewall/clear-activity") {
        assert.equal(body.confirm, true);
        if (body.expected_generation !== current)
          return { http: 409, error: { code: "stale_revision" } };
        cleared = true;
        current = `${generation}:cleared`;
        return { cleared, generation: current };
      }
      return { ...page(cleared ? [] : [connection("browser")]), generation: current };
    },
  });
  await setImmediate();
  ui.open();
  await setImmediate();
  const clear = ui.element("clear-activity");
  assert.equal(clear.disabled, false);
  clear.emit("click");
  ui.element("cancel-activity-clear").emit("click");
  assert.ok(!ui.requests.some(({ path }) => path === "firewall/clear-activity"));
  clear.emit("click");
  current = `${generation}:new`;
  ui.element("activity-search").value = "é".repeat(129);
  ui.element("confirm-activity-clear").emit("click");
  await setImmediate();
  assert.equal(ui.element("activity-clear").open, false);
  assert.match(ui.element("activity-action-message").textContent, /Activity changed/);
  assert.equal(ui.requests.filter(({ path }) => path === "firewall/clear-activity").length, 1);
  assert.match(ui.rows(), /browser/);
  clear.emit("click");
  ui.element("confirm-activity-clear").emit("click");
  await setImmediate();
  assert.equal(
    ui.requests.filter(({ path }) => path === "firewall/clear-activity").at(-1).body
      .expected_generation,
    `${generation}:new`
  );
  assert.equal(ui.element("activity-action-message").textContent, "Activity cleared.");
  assert.equal(ui.rows(), "");
});

test("suspension aborts an outstanding Activity settings request", async () => {
  let reply;
  const settings = new Promise((resolve) => {
    reply = resolve;
  });
  const ui = web({
    capabilities: activityManager,
    api: (path) => (path === "firewall/activity-settings" ? settings : page([])),
  });
  await setImmediate();
  ui.open();
  await setImmediate();
  ui.element("open-activity-settings").emit("click");
  assert.equal(ui.element("clear-activity").disabled, true);
  ui.element("clear-activity").emit("click");
  assert.notEqual(ui.element("activity-clear").open, true);
  ui.document.hidden = true;
  ui.document.emit("visibilitychange");
  assert.equal(
    ui.requests.find(({ path }) => path === "firewall/activity-settings").options.signal.aborted,
    true
  );
  reply({ settings: { retention_days: 30, allowed: true } });
  await setImmediate();
  assert.notEqual(ui.element("activity-settings").open, true);
  assert.equal(ui.element("activity-retention").value, "");
});
