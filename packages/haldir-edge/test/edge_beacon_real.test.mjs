import { describe, it, expect } from "bun:test";
import { createHaldirEdge, MemoryBanStore } from "../dist/index.js";

const NODE_SECRET = "5555555555555555555555555555555555555555555555555555555555555555";
const CANARY_SECRET = "6666666666666666666666666666666666666666666666666666666666666666";
const UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0";

describe("@haldir/edge + @haldir/beacon WASM E2E (Bun)", () => {
  it("serves b.js, mints nonce, emits beacon flags in behavior.kv, and tarpits on DOM canary", async () => {
    const kvLines = [];
    const banStore = new MemoryBanStore(1024);
    const edge = await createHaldirEdge({
      config: {
        nodeSecretHex: NODE_SECRET,
        canarySecretHex: CANARY_SECRET,
        allowedOrigin: "https://shop.example",
        allowlistCidrs: ["198.51.100.0/24"],
        beaconEnabled: true,
        beaconAction: "tarpit_on_canary",
        behaviorKvEnabled: true,
      },
      clientIpHeader: "cf-connecting-ip",
      banStore,
      onBehaviorKv: (line) => kvLines.push(line),
    });

    try {
      // 1. GET /_haldir/b/b.js served directly from WASM (never touches upstream)
      const jsResp = await edge.handle(
        new Request("https://shop.example/_haldir/b/b.js", { headers: { "cf-connecting-ip": "203.0.113.60" } }),
        () => new Response("upstream-must-not-run", { status: 500 }),
      );
      expect(jsResp.status).toBe(200);
      expect(await jsResp.text()).toContain("__haldirBeaconLoaded");

      // 2. GET /_haldir/b/n mints signed nonce
      const nResp = await edge.handle(
        new Request("https://shop.example/_haldir/b/n", {
          headers: { "cf-connecting-ip": "203.0.113.60", "user-agent": UA },
        }),
        () => new Response("upstream-must-not-run", { status: 500 }),
      );
      expect(nResp.status).toBe(200);
      const { n } = await nResp.json();
      expect(typeof n).toBe("string");
      expect(n).toContain(".");

      // 3. POST /_haldir/b/t with DOM canary tripped -> 204 + tarpits 203.0.113.60 + emits fl with bit 14!
      const tResp = await edge.handle(
        new Request("https://shop.example/_haldir/b/t", {
          method: "POST",
          headers: {
            "cf-connecting-ip": "203.0.113.60",
            "user-agent": UA,
            "content-type": "application/json",
          },
          body: JSON.stringify({ n, w: true, c: true, d: true, u: UA, t: 10, m: 0 }),
        }),
        () => new Response("upstream-must-not-run", { status: 500 }),
      );
      expect(tResp.status).toBe(204);
      await new Promise((r) => setTimeout(r, 20));
      expect(banStore.check("203.0.113.60", Date.now())).toBe("tarpit");
      const beaconLine = kvLines.find((l) => l.includes("why=beacon:dom_canary"));
      expect(beaconLine).toBeTruthy();
      // Bit 8 (256) | bit 9 (512) | bit 10 (1024) | bit 14 (16384) -> fl >= 18176
      const flMatch = beaconLine.match(/\bfl=(\d+)\b/);
      expect(flMatch).toBeTruthy();
      expect((Number(flMatch[1]) & (1 << 14)) !== 0).toBe(true);
    } finally {
      edge.free();
    }
  });
});
