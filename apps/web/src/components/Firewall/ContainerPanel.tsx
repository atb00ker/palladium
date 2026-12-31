import { invoke } from "@tauri-apps/api/core";
import Button from "@web/components/Button/Button";
import { ImageRuleEditor } from "@web/components/Firewall/ImageRuleEditor";
import { MODES } from "@web/components/Firewall/RuleEditor";
import type { FirewallMode } from "@web/state/FirewallProvider";
import { useEffect, useRef, useState, useSyncExternalStore } from "react";

type ContainerRow = {
  id: string;
  display_name: string;
  instance: string;
  runtime: "docker" | "podman";
  owner_uid: number;
  coverage: "offline" | "unsupported";
  reason: keyof typeof reasons;
  saved_mode?: FirewallMode;
};

type ImageRule = {
  repository: string;
  saved_mode: FirewallMode | null;
  pending: boolean;
};

export type Inventory =
  | {
      kind: "available";
      containers: ContainerRow[];
      image_rules?: ImageRule[];
      can_edit_image_rules?: boolean;
    }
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
const readingListeners = new Set<() => void>();

function subscribeReading(listener: () => void) {
  readingListeners.add(listener);
  return () => {
    readingListeners.delete(listener);
  };
}

function getReading() {
  return isReading;
}

function setReading(reading: boolean) {
  isReading = reading;
  for (const listener of readingListeners) listener();
}

async function fetchInventory(request: () => Promise<Inventory>): Promise<Inventory> {
  setReading(true);
  try {
    return await request();
  } catch {
    return { kind: "unavailable" };
  } finally {
    setReading(false);
  }
}

export function observeContainerInventory(
  publish: (result: Inventory | null) => void,
  request = () => invoke<Inventory>("firewall_containers"),
  visibility: Pick<Document, "hidden" | "addEventListener" | "removeEventListener"> = document
) {
  let generation = 0;
  let closed = false;
  let publishedKind: Inventory["kind"] | null = null;
  let deadline: number | null = null;
  let refreshTimer: ReturnType<typeof setTimeout>;
  let expiryTimer: ReturnType<typeof setTimeout>;

  function show(result: Inventory | null) {
    publishedKind = result?.kind ?? null;
    publish(result);
  }

  function expire() {
    ++generation;
    deadline = null;
    clearTimeout(expiryTimer);
    show({ kind: "unavailable" });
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
    show(result);
  }

  function onVisibilityChange() {
    ++generation;
    clearTimeout(refreshTimer);
    clearTimeout(expiryTimer);
    deadline = null;
    show(null);
    if (!visibility.hidden) void read();
  }

  function retry() {
    if (!isVisible() || isReading || publishedKind !== "unavailable") return;
    clearTimeout(refreshTimer);
    clearTimeout(expiryTimer);
    deadline = null;
    void read();
  }

  onVisibilityChange();
  visibility.addEventListener("visibilitychange", onVisibilityChange);
  function stop() {
    closed = true;
    clearTimeout(refreshTimer);
    clearTimeout(expiryTimer);
    visibility.removeEventListener("visibilitychange", onVisibilityChange);
  }
  return { refresh: onVisibilityChange, retry, stop };
}

export function ContainerPanel() {
  const [inventory, setInventory] = useState<Inventory | null>(null);
  const [editing, setEditing] = useState<{ repository: string | null } | null>(null);
  const reading = useSyncExternalStore(subscribeReading, getReading);
  const observer = useRef<ReturnType<typeof observeContainerInventory> | null>(null);
  useEffect(() => {
    const active = observeContainerInventory(setInventory);
    observer.current = active;
    return active.stop;
  }, []);
  return (
    <>
      <ContainerInventory
        inventory={inventory}
        reading={reading}
        onRetry={() => observer.current?.retry()}
        onEditImage={(repository) => setEditing({ repository })}
      />
      {editing && (
        <ImageRuleEditor
          repository={editing.repository}
          onClose={() => setEditing(null)}
          onUpdate={() => observer.current?.refresh()}
        />
      )}
    </>
  );
}

export function ContainerInventory({
  inventory,
  reading = false,
  onRetry,
  onEditImage,
}: {
  inventory: Inventory | null;
  reading?: boolean;
  onRetry: () => void;
  onEditImage?: (repository: string | null) => void;
}) {
  const unavailableNote = reading
    ? "Checking container inventory…"
    : "Container inventory is unavailable.";
  const note =
    inventory === null
      ? "Loading container inventory…"
      : inventory.kind === "permission"
        ? "Permission to read container inventory was denied."
        : inventory.kind === "unavailable"
          ? unavailableNote
          : !inventory.containers.length
            ? "No containers discovered."
            : null;

  return (
    <section aria-label="Container Inventory" className="flex flex-col gap-3">
      {inventory?.kind === "available" && (
        <ImageRules inventory={inventory} onEditImage={onEditImage} />
      )}
      {note && (
        <p className="hint" role="status">
          {note}
        </p>
      )}
      {inventory?.kind === "unavailable" && (
        <Button
          className="mt-2 aria-disabled:cursor-not-allowed aria-disabled:opacity-60"
          variant="white"
          aria-label="Retry Container Inventory"
          aria-disabled={reading}
          onClick={() => {
            if (!reading) onRetry();
          }}
        >
          Retry
        </Button>
      )}
      {inventory?.kind === "available" && inventory.containers.length > 0 && (
        <ContainerList rows={inventory.containers} />
      )}
    </section>
  );
}

function ImageRules({
  inventory,
  onEditImage,
}: {
  inventory: Extract<Inventory, { kind: "available" }>;
  onEditImage?: (repository: string | null) => void;
}) {
  return (
    <>
      {inventory.can_edit_image_rules && onEditImage && (
        <div className="flex">
          <Button variant="white" onClick={() => onEditImage(null)}>
            Add Image Rule
          </Button>
        </div>
      )}
      {Boolean(inventory.image_rules?.length) && (
        <ul className="row-list" aria-label="Image Repository Rules">
          {inventory.image_rules?.map(({ repository, saved_mode, pending }) => (
            <li
              className="flex flex-wrap items-start justify-between gap-x-4 gap-y-1 px-3 py-2"
              key={repository}
            >
              <div className="min-w-0 [overflow-wrap:anywhere]">
                <p className="font-medium">{repository}</p>
                <p className="hint">
                  {saved_mode ? `Saved · ${MODES[saved_mode]}` : "No Saved Rule"}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <p className="hint">{pending && "Pending · "}Enforcement Unavailable</p>
                {inventory.can_edit_image_rules && onEditImage && saved_mode && !pending && (
                  <Button
                    variant="white"
                    aria-label={`Edit rule for ${repository}`}
                    onClick={() => onEditImage(repository)}
                  >
                    Edit Rule
                  </Button>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

function coverageLabel(coverage: ContainerRow["coverage"]) {
  return coverage === "offline" ? "Offline" : "Unsupported";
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
      coverageLabel(row.coverage),
      reasons[row.reason],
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
                {coverageLabel(row.coverage)} · {reasons[row.reason]}
                {row.saved_mode && ` · Legacy Rule: ${MODES[row.saved_mode]}`}
              </p>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
