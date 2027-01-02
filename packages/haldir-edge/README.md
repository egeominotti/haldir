# `@haldir/edge`

Web Standard Edge runtime for **Haldir** — active deception, polymorphic web canaries, zero-rule WAF, WordPress user-enumeration decoys, cognitive adaptive tarpit sink, `@haldir/beacon` browser micro-sensor ingest, response DLP, and zero-PII v1 Action|Reaction behavioral KV logging — powered by Haldir's TLA+/Kani-verified `haldir-core` compiled to WebAssembly (`~809 KiB` release `.wasm`, zero runtime dependencies).

Runs identically on **Cloudflare Workers**, **Vercel Edge / Next.js Middleware**, **Bun**, **Deno**, and **Node.js (Express / Connect / Fastify / `node:http`)**.

## Build from source (Bun)

```bash
./scripts/build-wasm.sh
cd packages/haldir-edge
bun install
bun run build
bun test
```

## Quick Start (Cloudflare Workers / Fetch Handler)

```ts
import wasmModule from "@haldir/edge/wasm/haldir_wasm_bg.wasm";
import {
  createHaldirEdge,
  EdlSyncBanStore,
  withCloudflareWorker,
} from "@haldir/edge";

const edge = await createHaldirEdge({
  wasmModule,
  clientIpHeader: "cf-connecting-ip",
  banStore: new EdlSyncBanStore({
    feedUrl: "https://haldir-admin.internal/_haldir/admin/blocklist.txt",
    token: env.HALDIR_FEED_TOKEN,
  }),
  config: {
    nodeSecretHex: env.HALDIR_NODE_SECRET_HEX,
    canarySecretHex: env.HALDIR_CANARY_SECRET_HEX,
    allowedOrigin: "https://shop.example",
    wpUsersDecoy: true,
    exploitTraps: true,
    wafEnabled: true,
    dlpEnabled: true,
    beaconEnabled: true,
    beaconAction: "tarpit_on_canary",
    behaviorKvEnabled: true,
  },
  onBehaviorKv: (line) => console.log(line),
});

export default withCloudflareWorker(edge, {
  fetch: (request) => fetch(request),
});
```

## Pluggable `BanStore` Adapters

- `MemoryBanStore` — bounded LRU in-isolate store (default, zero config)
- `EdlSyncBanStore` — pulls `/_haldir/admin/blocklist.txt` with `ETag`/`304` + Bearer auth and keeps the last-good snapshot on outage
- `CloudflareKvBanStore` — Cloudflare Workers KV adapter
- `CloudflareDoBanStore` — Cloudflare Durable Object adapter
