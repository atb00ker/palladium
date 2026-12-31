import { describe, expect, it, rs } from "@rstest/core";
import {
  ContainerInventory,
  type Inventory,
  observeContainerInventory,
} from "@web/components/Firewall/ContainerPanel";
import { useState } from "react";
import { renderToStaticMarkup } from "react-dom/server";

rs.mock("react", { spy: true });

describe("container inventory", () => {
  it("shows saved image rules separately from container enforcement", () => {
    const markup = renderToStaticMarkup(
      <ContainerInventory
        inventory={{
          kind: "available",
          containers: [],
          image_rules: [
            {
              repository: "docker.io/atb00ker/palladium",
              saved_mode: "limit",
              pending: true,
            },
            {
              repository: "quay.io/atb00ker/palladium",
              saved_mode: null,
              pending: true,
            },
          ],
        }}
        onRetry={() => {}}
      />
    );
    expect(markup).toContain("Image Repository Rules");
    expect(markup).toContain("docker.io/atb00ker/palladium");
    expect(markup).toContain("quay.io/atb00ker/palladium");
    expect(markup).toContain("Saved · Only These Sites");
    expect(markup).toContain("No Saved Rule");
    expect(markup).toContain("Enforcement Unavailable");
    expect(markup).not.toContain("<button");
  });

  it("shows image editing only for authorized inventory and settled saved rules", () => {
    const inventory = {
      kind: "available",
      containers: [],
      image_rules: [
        { repository: "docker.io/owner/saved", saved_mode: "block", pending: false },
        { repository: "docker.io/owner/pending", saved_mode: "allow", pending: true },
      ],
    } satisfies Inventory;
    const view = (canEdit: boolean) =>
      renderToStaticMarkup(
        <ContainerInventory
          inventory={{ ...inventory, can_edit_image_rules: canEdit }}
          onEditImage={() => {}}
          onRetry={() => {}}
        />
      );
    expect(view(false)).not.toContain("Add Image Rule");
    expect(view(false)).not.toContain("Edit rule for");
    expect(view(true)).toContain("Add Image Rule");
    expect(view(true)).toContain("Edit rule for docker.io/owner/saved");
    expect(view(true)).not.toContain("Edit rule for docker.io/owner/pending");
  });

  it("retries unavailable inventory immediately without overlapping a pending read", async () => {
    rs.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "performance"] });
    const visibility = Object.assign(new EventTarget(), { hidden: false });
    const unavailable: Inventory = { kind: "unavailable" };
    const empty: Inventory = { kind: "available", containers: [] };
    let finish!: (result: Inventory) => void;
    const pending = new Promise<Inventory>((resolve) => {
      finish = resolve;
    });
    const request = rs
      .fn<() => Promise<Inventory>>()
      .mockResolvedValueOnce(unavailable)
      .mockReturnValueOnce(pending)
      .mockResolvedValue(empty);
    const publish = rs.fn<(inventory: Inventory | null) => void>();
    const observer = observeContainerInventory(publish, request, visibility);
    try {
      await rs.advanceTimersByTimeAsync(0);
      expect(publish).toHaveBeenLastCalledWith(unavailable);
      await rs.advanceTimersByTimeAsync(4_000);
      observer.retry();
      expect(request).toHaveBeenCalledTimes(2);
      expect(publish).toHaveBeenLastCalledWith(unavailable);
      observer.retry();
      expect(request).toHaveBeenCalledTimes(2);

      finish(empty);
      await rs.advanceTimersByTimeAsync(0);
      expect(publish).toHaveBeenLastCalledWith(empty);
      await rs.advanceTimersByTimeAsync(4_000);
      expect(request).toHaveBeenCalledTimes(2);
      await rs.advanceTimersByTimeAsync(4_000);
      expect(request).toHaveBeenCalledTimes(3);
    } finally {
      observer.stop();
      finish(empty);
      rs.useRealTimers();
    }
  });

  it("gives an idle retry a fresh deadline after a busy remount", async () => {
    rs.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "performance"] });
    const visibility = Object.assign(new EventTarget(), { hidden: false });
    const unavailable: Inventory = { kind: "unavailable" };
    const empty: Inventory = { kind: "available", containers: [] };
    let finishStalled!: (result: Inventory) => void;
    const stalled = new Promise<Inventory>((resolve) => {
      finishStalled = resolve;
    });
    let finishRetry!: (result: Inventory) => void;
    const pending = new Promise<Inventory>((resolve) => {
      finishRetry = resolve;
    });
    const previous = observeContainerInventory(
      () => {},
      () => stalled,
      visibility
    );
    previous.stop();
    const publish = rs.fn<(inventory: Inventory | null) => void>();
    const request = rs.fn<() => Promise<Inventory>>().mockReturnValue(pending);
    const observer = observeContainerInventory(publish, request, visibility);
    try {
      await rs.advanceTimersByTimeAsync(16_000);
      expect(publish).toHaveBeenLastCalledWith(unavailable);
      observer.retry();
      expect(request).not.toHaveBeenCalled();
      await rs.advanceTimersByTimeAsync(15_000);
      finishStalled(empty);
      await rs.advanceTimersByTimeAsync(0);
      observer.retry();
      expect(request).toHaveBeenCalledTimes(1);

      // The previous deadline was one second away, but this read took only two seconds.
      await rs.advanceTimersByTimeAsync(2_000);
      finishRetry(empty);
      await rs.advanceTimersByTimeAsync(0);
      expect(publish).toHaveBeenLastCalledWith(empty);
      observer.retry();
      expect(request).toHaveBeenCalledTimes(1);
    } finally {
      observer.stop();
      finishStalled(empty);
      finishRetry(empty);
      await rs.advanceTimersByTimeAsync(0);
      rs.useRealTimers();
    }
  });

  it("expires rows during a stalled refresh and ignores its late success", async () => {
    rs.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "performance"] });
    const visibility = Object.assign(new EventTarget(), { hidden: false });
    const sample: Inventory = {
      kind: "available",
      containers: [
        {
          id: "worker",
          display_name: "Worker",
          instance: "local",
          owner_uid: 0,
          runtime: "podman",
          coverage: "unsupported",
          reason: "first_packet_unverified",
        },
      ],
    };
    let finish!: (result: Inventory) => void;
    const stalled = new Promise<Inventory>((resolve) => {
      finish = resolve;
    });
    const request = rs
      .fn<() => Promise<Inventory>>()
      .mockResolvedValueOnce(sample)
      .mockReturnValueOnce(stalled)
      .mockResolvedValue(sample);
    const publish = rs.fn<(inventory: Inventory | null) => void>();
    const observer = observeContainerInventory(publish, request, visibility);
    try {
      await rs.advanceTimersByTimeAsync(0);
      expect(publish).toHaveBeenLastCalledWith(sample);
      await rs.advanceTimersByTimeAsync(8_000);
      expect(request).toHaveBeenCalledTimes(2);
      expect(publish).toHaveBeenLastCalledWith(sample);
      await rs.advanceTimersByTimeAsync(8_000);
      expect(publish).toHaveBeenLastCalledWith({ kind: "unavailable" });
      observer.retry();
      expect(request).toHaveBeenCalledTimes(2);
      await rs.advanceTimersByTimeAsync(24_000);
      expect(request).toHaveBeenCalledTimes(2);
      finish(sample);
      await rs.advanceTimersByTimeAsync(0);
      expect(publish).toHaveBeenLastCalledWith({ kind: "unavailable" });
      await rs.advanceTimersByTimeAsync(8_000);
      expect(request).toHaveBeenCalledTimes(3);
      expect(publish).toHaveBeenLastCalledWith(sample);
    } finally {
      observer.stop();
      finish(sample);
      rs.useRealTimers();
    }
  });

  it("distinguishes empty, disconnected and denied results", () => {
    const render = (inventory: Inventory | null, reading = false) =>
      renderToStaticMarkup(
        <ContainerInventory inventory={inventory} reading={reading} onRetry={() => {}} />
      );
    expect(render(null)).toContain("Loading container inventory");
    const empty = render({ kind: "available", containers: [] });
    expect(empty).toContain("No containers discovered");
    expect(empty).not.toContain("Find a Container");
    const unavailable = render({ kind: "unavailable" });
    expect(unavailable).toContain("Container inventory is unavailable");
    expect(unavailable).toMatch(
      /<button[^>]+ aria-label="Retry Container Inventory"[^>]*>Retry<\/button>/u
    );
    const checking = render({ kind: "unavailable" }, true);
    expect(checking).toContain("Checking container inventory…");
    expect(checking).toMatch(/<button[^>]+ aria-disabled="true"[^>]*>Retry<\/button>/u);
    const denied = render({ kind: "permission" });
    expect(denied).toContain("Permission to read container inventory");
    expect(denied).not.toContain("Retry Container Inventory");
    expect(empty).not.toContain("Retry Container Inventory");
  });

  it("shows separate same-name workloads and their actual levels of coverage", () => {
    const html = renderToStaticMarkup(
      <ContainerInventory
        onRetry={() => {}}
        inventory={{
          kind: "available",
          containers: [
            {
              id: "opaque-a",
              runtime: "podman",
              owner_uid: 1000,
              instance: "local",
              display_name: "worker",
              coverage: "unsupported",
              reason: "first_packet_unverified",
              saved_mode: "allow",
            },
            {
              id: "opaque-b",
              runtime: "docker",
              owner_uid: 0,
              instance: "system",
              display_name: "worker",
              coverage: "offline",
              reason: "runtime_offline",
            },
          ],
        }}
      />
    );
    expect(html).toContain('type="search"');
    expect(html).toContain('aria-label="Find a Container"');
    expect(html.match(/>worker</g)).toHaveLength(2);
    expect(html).toContain(
      "Unsupported · First packet protection unverified · Legacy Rule: Allow Everything"
    );
    expect(html.match(/Legacy Rule: Allow Everything/g)).toHaveLength(1);
    expect(html).toContain("Offline · Runtime unavailable");
    expect(html).toContain("Docker · system");
    expect(html).not.toContain("opaque-");
    expect(html).not.toContain("button");
  });

  it("searches visible coverage and reasons without matching hidden identifiers", () => {
    const defaults = { instance: "local", runtime: "podman", owner_uid: 1000 } as const;
    const inventory: Inventory = {
      kind: "available",
      containers: [
        {
          ...defaults,
          id: "opaque-a",
          display_name: "Database",
          coverage: "offline",
          reason: "container_stopped",
        },
        {
          ...defaults,
          id: "opaque-b",
          display_name: "Queue",
          coverage: "offline",
          reason: "repair_binding",
        },
        {
          ...defaults,
          id: "opaque-c",
          display_name: "Receiver",
          coverage: "unsupported",
          reason: "first_packet_unverified",
        },
      ],
    };
    const renderSearch = (search: string) => {
      rs.mocked(useState).mockReturnValueOnce([search, () => {}]);
      return renderToStaticMarkup(<ContainerInventory inventory={inventory} onRetry={() => {}} />);
    };
    const stopped = renderSearch("  STOPPED  ");
    expect(stopped).toContain(">Database</p>");
    expect(stopped).not.toContain(">Queue</p>");
    const offline = renderSearch("offline");
    expect(offline).toContain(">Database</p>");
    expect(offline).toContain(">Queue</p>");
    expect(offline).not.toContain(">Receiver</p>");
    const repair = renderSearch("Binding needs attention");
    expect(repair).toContain(">Queue</p>");
    expect(repair).not.toContain(">Database</p>");
    expect(renderSearch("first packet protection")).toContain(">Receiver</p>");
    for (const hidden of ["opaque-a", "repair_binding"]) {
      expect(renderSearch(hidden)).toContain("No matching containers.");
    }
  });
});
