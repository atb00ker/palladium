import { invoke } from "@tauri-apps/api/core";
import { useEffect, useState } from "react";

type ContainerRow = {
  id: string;
  display_name: string;
  instance: string;
  runtime: "docker" | "podman";
  owner_uid: number;
  coverage: "offline" | "unsupported";
  reason: keyof typeof reasons;
};

export type Inventory =
  | { kind: "available"; containers: ContainerRow[] }
  | { kind: "permission" }
  | { kind: "unavailable" };

const reasons = {
  container_stopped: "Container stopped",
  first_packet_unverified: "First packet protection unverified",
  missing_container: "Container missing",
  repair_binding: "Binding needs attention",
  runtime_offline: "Runtime unavailable",
  unbound: "Container has no binding",
};

const REFRESH_MS = 8_000;
const MAX_AGE_MS = 2 * REFRESH_MS;

// A stalled IPC call can outlive a view. Keep only one request in flight across mounts.
let isReading = false;

async function fetchInventory(request: () => Promise<Inventory>): Promise<Inventory> {
  isReading = true;
  try {
    return await request();
  } catch {
    return { kind: "unavailable" };
  } finally {
    isReading = false;
  }
}

export function observeContainerInventory(
  publish: (result: Inventory | null) => void,
  request = () => invoke<Inventory>("firewall_containers"),
  visibility: Pick<Document, "hidden" | "addEventListener" | "removeEventListener"> = document
) {
  let generation = 0;
  let closed = false;
  let deadline: number | null = null;
  let refreshTimer: ReturnType<typeof setTimeout>;
  let expiryTimer: ReturnType<typeof setTimeout>;

  function expire() {
    ++generation;
    deadline = null;
    clearTimeout(expiryTimer);
    publish({ kind: "unavailable" });
  }

  function armExpiry(until: number) {
    clearTimeout(expiryTimer);
    deadline = until;
    expiryTimer = setTimeout(expire, Math.max(0, until - performance.now()));
  }

  function scheduleRead() {
    clearTimeout(refreshTimer);
    refreshTimer = setTimeout(read, REFRESH_MS);
  }

  function isVisible() {
    return !closed && !visibility.hidden;
  }

  async function read() {
    if (!isVisible()) return;
    const validUntil = performance.now() + MAX_AGE_MS;
    if (deadline === null) armExpiry(validUntil);
    if (isReading) {
      scheduleRead();
      return;
    }
    const current = generation;
    const result = await fetchInventory(request);
    if (!isVisible()) return;
    scheduleRead();
    if (current !== generation) return;
    if (deadline === null || performance.now() >= deadline) {
      expire();
      return;
    }
    clearTimeout(expiryTimer);
    deadline = null;
    if (result.kind === "available") armExpiry(validUntil);
    publish(result);
  }

  function onVisibilityChange() {
    ++generation;
    clearTimeout(refreshTimer);
    clearTimeout(expiryTimer);
    deadline = null;
    publish(null);
    if (!visibility.hidden) void read();
  }

  onVisibilityChange();
  visibility.addEventListener("visibilitychange", onVisibilityChange);
  return () => {
    closed = true;
    clearTimeout(refreshTimer);
    clearTimeout(expiryTimer);
    visibility.removeEventListener("visibilitychange", onVisibilityChange);
  };
}

export function ContainerPanel() {
  const [inventory, setInventory] = useState<Inventory | null>(null);
  useEffect(() => observeContainerInventory(setInventory), []);
  return <ContainerInventory inventory={inventory} />;
}

export function ContainerInventory({ inventory }: { inventory: Inventory | null }) {
  const note =
    inventory === null
      ? "Loading container inventory…"
      : inventory.kind === "permission"
        ? "Permission to read container inventory was denied."
        : inventory.kind === "unavailable"
          ? "Container inventory is unavailable."
          : !inventory.containers.length
            ? "No containers discovered."
            : null;

  return (
    <section aria-label="Container Inventory">
      {note && (
        <p className="hint" role="status">
          {note}
        </p>
      )}
      {inventory?.kind === "available" && inventory.containers.length > 0 && (
        <ContainerList rows={inventory.containers} />
      )}
    </section>
  );
}

function ContainerList({ rows }: { rows: ContainerRow[] }) {
  const [query, setQuery] = useState("");
  const search = query.trim().toLowerCase();
  const matches = rows.filter((row) =>
    [
      row.display_name || "Unnamed Container",
      row.runtime,
      row.instance,
      String(row.owner_uid),
    ].some((value) => value.toLowerCase().includes(search))
  );

  return (
    <div className="flex flex-col gap-2">
      <input
        type="search"
        className="field w-full max-w-sm"
        aria-label="Find a Container"
        placeholder="Find a Container"
        value={query}
        maxLength={100}
        onChange={(event) => setQuery(event.target.value)}
      />
      {matches.length === 0 ? (
        <p className="hint" role="status">
          No matching containers.
        </p>
      ) : (
        <ul className="row-list" aria-label="Discovered Containers">
          {matches.map((row) => (
            <li
              className="flex flex-wrap items-start justify-between gap-x-4 gap-y-1 px-3 py-2"
              key={row.id}
            >
              <div className="min-w-0 [overflow-wrap:anywhere]">
                <p className="font-medium">{row.display_name || "Unnamed Container"}</p>
                <p className="hint">
                  {row.runtime === "podman" ? "Podman" : "Docker"} · {row.instance} · UID{" "}
                  {row.owner_uid}
                </p>
              </div>
              <p className="hint">
                {row.coverage === "offline" ? "Offline" : "Unsupported"} · {reasons[row.reason]}
              </p>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
