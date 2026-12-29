const byId = (id) => document.getElementById(id);
let session = null;
let disabled = false;
let refreshing = null;

async function request(path, data, csrf, refresh = false) {
  const options = { cache: "no-store", credentials: "same-origin" };
  if (refresh) options.headers = { "X-Palladium-Refresh": "1" };
  if (data !== undefined) {
    options.method = "POST";
    options.headers = { "Content-Type": "application/json", "X-Palladium-CSRF": csrf };
    options.body = JSON.stringify(data);
  }
  const response = await fetch(`./api/v1/${path}`, options);
  const body = await response.json();
  if (!response.ok) throw new Error(body.error?.code || "request_failed");
  return body;
}

function view(current, message = "") {
  session = current;
  byId("sign-in").hidden = Boolean(current) || disabled;
  byId("device").hidden = !current;
  byId("logout").hidden = !current;
  byId("disable").hidden = current?.role !== "administrator";
  byId("message").textContent = message;
  if (!current) byId("status").textContent = "Checking Firewall";
}

async function refresh(manual = false) {
  if (!session || refreshing === session) return;
  const current = session;
  refreshing = current;
  try {
    const status = await request("firewall/status", undefined, undefined, manual);
    if (session !== current) return;
    byId("status").textContent = status.on
      ? status.enforcing
        ? "Firewall On"
        : "Enforcement Unavailable"
      : "Firewall Off";
    byId("message").textContent = "";
  } catch (error) {
    if (session !== current) return;
    if (error.message === "stale_revision") {
      byId("status").textContent = "Checking Firewall";
      byId("message").textContent = "Firewall state changed. Refresh to try again.";
      return;
    }
    view(
      null,
      error.message === "firewall_unavailable"
        ? "The local firewall service is unavailable. Sign in again when it returns."
        : "Connection ended. Sign in to reload firewall status."
    );
  } finally {
    if (refreshing === current) refreshing = null;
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
    view(await request("auth/login", { token }, "login"));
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
  session = null;
  byId("logout").hidden = true;
  byId("device").hidden = true;
  byId("status").textContent = "Checking Firewall";
  byId("message").textContent = "Signing out…";
  try {
    await request("auth/logout", {}, current.csrf);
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

request("auth/session").then(
  (current) => {
    view(current);
    void refresh();
  },
  () => view(null)
);
setInterval(() => void refresh(), 5000);
