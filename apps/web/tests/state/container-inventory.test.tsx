import { describe, expect, it, rs } from "@rstest/core";
import {
  ContainerInventory,
  type Inventory,
  observeContainerInventory,
} from "@web/components/Firewall/ContainerPanel";
import { renderToStaticMarkup } from "react-dom/server";

describe("container inventory", () => {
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
    const stop = observeContainerInventory(publish, request, visibility);
    try {
      await rs.advanceTimersByTimeAsync(0);
      expect(publish).toHaveBeenLastCalledWith(sample);
      await rs.advanceTimersByTimeAsync(8_000);
      expect(request).toHaveBeenCalledTimes(2);
      expect(publish).toHaveBeenLastCalledWith(sample);
      await rs.advanceTimersByTimeAsync(8_000);
      expect(publish).toHaveBeenLastCalledWith({ kind: "unavailable" });
      await rs.advanceTimersByTimeAsync(24_000);
      expect(request).toHaveBeenCalledTimes(2);
      finish(sample);
      await rs.advanceTimersByTimeAsync(0);
      expect(publish).toHaveBeenLastCalledWith({ kind: "unavailable" });
      await rs.advanceTimersByTimeAsync(8_000);
      expect(request).toHaveBeenCalledTimes(3);
      expect(publish).toHaveBeenLastCalledWith(sample);
    } finally {
      stop();
      finish(sample);
      rs.useRealTimers();
    }
  });

  it("distinguishes empty, disconnected and denied results", () => {
    const render = (inventory: Inventory | null) =>
      renderToStaticMarkup(<ContainerInventory inventory={inventory} />);
    expect(render(null)).toContain("Loading container inventory");
    const empty = render({ kind: "available", containers: [] });
    expect(empty).toContain("No containers discovered");
    expect(empty).not.toContain("Find a Container");
    expect(render({ kind: "unavailable" })).toContain("Container inventory is unavailable");
    expect(render({ kind: "permission" })).toContain("Permission to read container inventory");
  });

  it("shows separate same-name workloads and their actual levels of coverage", () => {
    const html = renderToStaticMarkup(
      <ContainerInventory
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
    expect(html).toContain("Unsupported · First packet protection unverified");
    expect(html).toContain("Offline · Runtime unavailable");
    expect(html).toContain("Docker · system");
    expect(html).not.toContain("opaque-");
    expect(html).not.toContain("button");
  });
});
