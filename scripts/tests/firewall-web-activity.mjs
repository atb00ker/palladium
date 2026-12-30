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
    this.listeners.get(event)?.({ preventDefault() {}, ...details });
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

function web({ capabilities = reader, role = "reader", api, auth, BroadcastChannel }) {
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
  const document = Object.assign(new Element(), {
    getElementById: element,
    createElement: () => new Element(),
  });
  const window = new Element();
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
      "firewall/status": () => ({ on: true, enforcing: true }),
    };
    const result = await (routes[path]?.() ?? api(path, body));
    return { ok: !result.http, status: result.http ?? 200, json: async () => result };
  };
  runInNewContext(script, {
    document,
    window,
    fetch,
    AbortController,
    BroadcastChannel,
    TextEncoder,
    setInterval: (callback) => {
      tick = callback;
    },
  });
  const open = () => {
    element("activity").open = true;
    element("activity").emit("toggle");
  };
  return {
    element,
    document,
    window,
    requests,
    open,
    tick,
    rows: () => element("activity-entries").text,
  };
}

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
      return page([connection("current")], "page:24");
    },
  });
  await setImmediate();
  ui.open();
  await setImmediate();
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
