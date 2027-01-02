import { describe, it } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import {
  createHaldirEdge,
  MemoryBanStore,
  EdlSyncBanStore,
  withFetchHandler,
  withNodeMiddleware,
} from "../dist/index.js";

const NODE_SECRET = "0707070707070707070707070707070707070707070707070707070707070707";
const CANARY_SECRET = "0909090909090909090909090909090909090909090909090909090909090909";

function startLoopbackServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

function baseEdgeConfig(overrides = {}) {
  return {
    nodeSecretHex: NODE_SECRET,
    canarySecretHex: CANARY_SECRET,
    allowedOrigin: "https://shop.example",
    allowlistCidrs: ["198.51.100.5/32"],
    shadowMode: false,
    wpUsersDecoy: true,
    exploitTraps: true,
    injectWebCanaries: true,
    wafEnabled: true,
    mazeTemplate: "wordpress",
    tarpitSink: "adaptive",
    dlpEnabled: true,
    dlpBlock: true,
    dlpMaxScanBytes: 8192,
    behaviorKvEnabled: true,
    ...overrides,
  };
}

describe("@haldir/edge real WASM + real loopback E2E", () => {
  it("proxies clean traffic with stealth bait headers and emits v1 behavior KV", async () => {
    const upstream = await startLoopbackServer((req, res) => {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end("<html><body>Real Store</body></html>");
    });

    const kvLines = [];
    const edge = await createHaldirEdge({
      config: baseEdgeConfig(),
      clientIpHeader: "cf-connecting-ip",
      onBehaviorKv: (line) => kvLines.push(line),
    });

    try {
      const resp = await edge.handle(
        new Request("https://shop.example/", {
          headers: { "cf-connecting-ip": "203.0.113.10", accept: "text/html" },
        }),
        (req) => fetch(new URL(new URL(req.url).pathname, upstream.url)),
      );
      assert.equal(resp.status, 200);
      assert.ok((await resp.text()).includes("Real Store"));
      assert.ok(resp.headers.get("link")?.includes('rel="'));
      assert.ok(resp.headers.get("x-request-id"));
      assert.equal(kvLines.length, 1);
      assert.ok(kvLines[0].startsWith("v=1 "));
      assert.ok(!kvLines[0].includes("203.0.113.10"), "must never leak raw IP in KV");
    } finally {
      edge.free();
      await upstream.close();
    }
  });

  it("traps /.env and SQLi into MemoryBanStore, keeps subsequent requests trapped, and honors mapped IPv6 allowlist", async () => {
    let upstreamHits = 0;
    const upstream = await startLoopbackServer((_req, res) => {
      upstreamHits += 1;
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("real-upstream");
    });
    const banStore = new MemoryBanStore(1024);
    const edge = await createHaldirEdge({
      config: baseEdgeConfig(),
      clientIpHeader: "cf-connecting-ip",
      banStore,
    });

    try {
      // 1. /.env triggers exploit trap decoy + stores tarpit ban
      const r1 = await edge.handle(
        new Request("https://shop.example/.env", {
          headers: { "cf-connecting-ip": "203.0.113.20" },
        }),
        (req) => fetch(new URL(new URL(req.url).pathname, upstream.url)),
      );
      assert.equal(r1.status, 200);
      const b1 = await r1.text();
      assert.ok(b1.includes("AWS_ACCESS_KEY_ID="));
      assert.equal(upstreamHits, 0);

      // 2. Subsequent clean request from banned IP stays trapped in adaptive sink (never touches upstream)
      const r2 = await edge.handle(
        new Request("https://shop.example/", {
          headers: { "cf-connecting-ip": "203.0.113.20", accept: "application/json" },
        }),
        (req) => fetch(new URL(new URL(req.url).pathname, upstream.url)),
      );
      assert.equal(r2.status, 200);
      const b2 = await r2.text();
      assert.ok(!b2.includes("real-upstream"));
      assert.equal(upstreamHits, 0);

      // 3. SQLi from another IP traps immediately
      const r3 = await edge.handle(
        new Request("https://shop.example/items?id=1'%20UNION%20SELECT%201,2--", {
          headers: { "cf-connecting-ip": "203.0.113.21" },
        }),
        (req) => fetch(new URL(new URL(req.url).pathname, upstream.url)),
      );
      assert.equal(r3.status, 200);
      assert.equal(upstreamHits, 0);

      // 4. Allowlisted IPv4-mapped IPv6 bypasses traps and hits upstream cleanly
      const r4 = await edge.handle(
        new Request("https://shop.example/.env", {
          headers: { "cf-connecting-ip": "::ffff:198.51.100.5" },
        }),
        (req) => fetch(new URL(new URL(req.url).pathname, upstream.url)),
      );
      assert.equal(r4.status, 200);
      assert.equal(await r4.text(), "real-upstream");
      assert.equal(upstreamHits, 1);
    } finally {
      edge.free();
      await upstream.close();
    }
  });

  it("refuses blind X-Forwarded-For spoofing when clientIpHeader is unset", async () => {
    const edge = await createHaldirEdge({
      config: baseEdgeConfig({ allowlistCidrs: ["198.51.100.5/32"] }),
    });
    try {
      // Attacker sends spoofed X-Forwarded-For matching allowlist, but clientIpHeader is unset:
      // middleware uses fallbackIp ("0.0.0.0"), NOT the spoofed header, so /.env is STILL caught!
      const resp = await edge.handle(
        new Request("https://shop.example/.env", {
          headers: { "x-forwarded-for": "198.51.100.5" },
        }),
        () => new Response("real-upstream"),
      );
      const body = await resp.text();
      assert.ok(body.includes("AWS_ACCESS_KEY_ID="), `spoofed XFF bypassed trap: ${body}`);
    } finally {
      edge.free();
    }
  });

  it("serves WordPress-faithful wp_users_decoy subpaths, root rest_route, and crawler-safe sitemap 404", async () => {
    const edge = await createHaldirEdge({
      config: baseEdgeConfig(),
      clientIpHeader: "cf-connecting-ip",
    });
    const fetchHandler = withFetchHandler(edge, () => new Response("real-wp"));
    try {
      // Root /?rest_route=/wp/v2/users returns 200 JSON array
      const listResp = await fetchHandler(
        new Request("https://shop.example/?rest_route=/wp/v2/users", {
          headers: { "cf-connecting-ip": "203.0.113.30" },
        }),
      );
      assert.equal(listResp.status, 200);
      assert.equal(listResp.headers.get("x-wp-total"), "2");
      const users = await listResp.json();
      assert.equal(users.length, 2);

      // Single user /users/{id} returns single JSON object without X-WP-Total
      const oneResp = await fetchHandler(
        new Request(`https://shop.example/wp-json/wp/v2/users/${users[0].id}`, {
          headers: { "cf-connecting-ip": "203.0.113.30" },
        }),
      );
      assert.equal(oneResp.status, 200);
      assert.equal(oneResp.headers.get("x-wp-total"), null);
      const one = await oneResp.json();
      assert.equal(one.id, users[0].id);

      // /users/me returns 401 rest_not_logged_in
      const meResp = await fetchHandler(
        new Request("https://shop.example/wp-json/wp/v2/users/me", {
          headers: { "cf-connecting-ip": "203.0.113.30" },
        }),
      );
      assert.equal(meResp.status, 401);
      assert.equal((await meResp.json()).code, "rest_not_logged_in");

      // /wp-sitemap-users-1.xml returns crawler-safe 404 without banning IP
      const mapResp = await fetchHandler(
        new Request("https://shop.example/wp-sitemap-users-1.xml", {
          headers: { "cf-connecting-ip": "203.0.113.30" },
        }),
      );
      assert.equal(mapResp.status, 404);
      assert.equal(mapResp.headers.get("x-robots-tag"), "noindex");

      // Next request to / still reaches real-wp (sitemap 404 never banned the crawler)
      const okResp = await fetchHandler(
        new Request("https://shop.example/", {
          headers: { "cf-connecting-ip": "203.0.113.30" },
        }),
      );
      assert.equal(await okResp.text(), "real-wp");
    } finally {
      edge.free();
    }
  });

  it("blocks upstream secret leaks via Response DLP (502 empty) and skips binary MIME", async () => {
    const passwd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n";
    const upstream = await startLoopbackServer((req, res) => {
      if (req.url === "/leak") {
        res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
        res.end(passwd);
      } else {
        res.writeHead(200, { "content-type": "image/png" });
        res.end(passwd);
      }
    });
    const edge = await createHaldirEdge({
      config: baseEdgeConfig(),
      clientIpHeader: "cf-connecting-ip",
    });

    try {
      const leak = await edge.handle(
        new Request("https://shop.example/leak", {
          headers: { "cf-connecting-ip": "203.0.113.40" },
        }),
        (req) => fetch(new URL(new URL(req.url).pathname, upstream.url)),
      );
      assert.equal(leak.status, 502);
      assert.equal(await leak.text(), "");

      const png = await edge.handle(
        new Request("https://shop.example/logo.png", {
          headers: { "cf-connecting-ip": "203.0.113.40" },
        }),
        (req) => fetch(new URL(new URL(req.url).pathname, upstream.url)),
      );
      assert.equal(png.status, 200);
    } finally {
      edge.free();
      await upstream.close();
    }
  });

  it("syncs EdlSyncBanStore with ETag/304 and preserves last-good snapshot when EDL server fails", async () => {
    let calls = 0;
    const etag = '"haldir-edl-test-v1"';
    const edlServer = await startLoopbackServer((req, res) => {
      calls += 1;
      assert.equal(req.headers.authorization, "Bearer edl-secret-123");
      if (req.headers["if-none-match"] === etag) {
        res.writeHead(304, { etag });
        res.end();
        return;
      }
      res.writeHead(200, { "content-type": "text/plain; charset=utf-8", etag });
      res.end("203.0.113.77\n192.0.2.0/24\n");
    });

    const errors = [];
    const edlStore = new EdlSyncBanStore({
      feedUrl: `${edlServer.url}/_haldir/admin/blocklist.txt`,
      token: "edl-secret-123",
      refreshIntervalMs: 1,
      onError: (err) => errors.push(err),
    });

    await edlStore.syncNow();
    assert.equal(await edlStore.check("203.0.113.77", Date.now()), "drop");
    assert.equal(await edlStore.check("192.0.2.55", Date.now()), "drop");
    assert.equal(await edlStore.check("203.0.113.88", Date.now()), null);

    // Second sync receives 304 Not Modified and preserves entries
    await edlStore.syncNow();
    assert.equal(calls, 2);
    assert.equal(await edlStore.check("203.0.113.77", Date.now()), "drop");

    // Shut down EDL server: sync fails gracefully, reports error, keeps last-good snapshot
    await edlServer.close();
    await edlStore.syncNow();
    assert.equal(errors.length, 1);
    assert.equal(await edlStore.check("203.0.113.77", Date.now()), "drop");
  });

  it("fails open cleanly when BanStore throws and supports withNodeMiddleware", async () => {
    const errors = [];
    const brokenStore = {
      async check() {
        throw new Error("kv outage");
      },
      async put() {
        throw new Error("kv write outage");
      },
    };
    const edge = await createHaldirEdge({
      config: baseEdgeConfig(),
      clientIpHeader: "cf-connecting-ip",
      banStore: brokenStore,
      onError: (err) => errors.push(err),
    });

    const middleware = withNodeMiddleware(edge);
    const appServer = await startLoopbackServer((req, res) => {
      middleware(req, res, () => {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("node-ok");
      });
    });

    try {
      const ok = await fetch(`${appServer.url}/`, {
        headers: { "cf-connecting-ip": "203.0.113.90" },
      });
      assert.equal(ok.status, 200);
      assert.equal(await ok.text(), "node-ok");
      assert.ok(errors.length >= 1, "broken BanStore must invoke onError");

      const trap = await fetch(`${appServer.url}/.env`, {
        headers: { "cf-connecting-ip": "203.0.113.90" },
      });
      assert.equal(trap.status, 200);
      assert.ok((await trap.text()).includes("AWS_ACCESS_KEY_ID="));
    } finally {
      edge.free();
      await appServer.close();
    }
  });
});
