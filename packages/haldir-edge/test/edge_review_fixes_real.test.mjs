import { describe, it } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import {
  createHaldirEdge,
  MemoryBanStore,
  EdlSyncBanStore,
  canonicalizeIp,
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

function baseCfg(overrides = {}) {
  return {
    nodeSecretHex: NODE_SECRET,
    canarySecretHex: CANARY_SECRET,
    allowedOrigin: "https://shop.example",
    wpUsersDecoy: true,
    exploitTraps: true,
    wafEnabled: true,
    dlpEnabled: true,
    dlpBlock: true,
    behaviorKvEnabled: true,
    ...overrides,
  };
}

describe("@haldir/edge review fixes (Critical #1-#3 & Important #4-#7)", () => {
  it("Critical #1: missing clientIp never poisons a shared 0.0.0.0 ban bucket", async () => {
    const banStore = new MemoryBanStore(1024);
    const edge = await createHaldirEdge({ config: baseCfg(), banStore });
    try {
      const r1 = await edge.handle(
        new Request("https://shop.example/.env"),
        () => new Response("real-upstream"),
      );
      assert.ok((await r1.text()).includes("AWS_ACCESS_KEY_ID="));

      // Next clean request with no clientIp MUST still reach upstream (no shared 0.0.0.0 ban!)
      const r2 = await edge.handle(
        new Request("https://shop.example/"),
        () => new Response("real-upstream"),
      );
      assert.equal(await r2.text(), "real-upstream");
      assert.equal(banStore.check("0.0.0.0", Date.now()), null);
    } finally {
      edge.free();
    }
  });

  it("Critical #2: rejects unsafe clientIpHeader='x-forwarded-for' fail-closed", async () => {
    await assert.rejects(
      () =>
        createHaldirEdge({
          config: baseCfg(),
          clientIpHeader: "X-Forwarded-For",
        }),
      /x-forwarded-for/i,
    );
  });

  it("Critical #3: withNodeMiddleware inspects exactly once on WAF tarpit and reports errors", async () => {
    let checkCalls = 0;
    let putCalls = 0;
    const kvLines = [];
    const inner = new MemoryBanStore(1024);
    const countingStore = {
      check(ip, now) {
        checkCalls += 1;
        return inner.check(ip, now);
      },
      put(ip, verdict, ttl, now) {
        putCalls += 1;
        return inner.put(ip, verdict, ttl, now);
      },
    };
    const edge = await createHaldirEdge({
      config: baseCfg(),
      clientIpHeader: "cf-connecting-ip",
      banStore: countingStore,
      onBehaviorKv: (line) => kvLines.push(line),
    });
    const mw = withNodeMiddleware(edge);
    const server = await startLoopbackServer((req, res) => {
      mw(req, res, () => {
        res.writeHead(200);
        res.end("upstream-ok");
      });
    });

    try {
      const resp = await fetch(`${server.url}/items?id=1'%20UNION%20SELECT%201,2--`, {
        headers: { "cf-connecting-ip": "203.0.113.81" },
      });
      assert.equal(resp.status, 200);
      assert.notEqual(await resp.text(), "upstream-ok");
      assert.equal(checkCalls, 1, "banStore.check must run once per request");
      assert.equal(putCalls, 1, "banStore.put must run once per request");
      assert.equal(kvLines.length, 1, "onBehaviorKv must emit once per request");
    } finally {
      edge.free();
      await server.close();
    }
  });

  it("Important #4: canonicalizeIp & EdlSyncBanStore handle IPv6 compression, hex/dotted mapped v4, failure backoff, and ETag clear", async () => {
    assert.equal(canonicalizeIp("2001:0db8:0000:0000:0000:0000:0000:0001"), "2001:db8::1");
    assert.equal(canonicalizeIp("::ffff:c000:0205"), "192.0.2.5");
    assert.equal(canonicalizeIp("::ffff:192.0.2.5"), "192.0.2.5");

    let calls = 0;
    let mode = "ok1";
    const edlServer = await startLoopbackServer((req, res) => {
      calls += 1;
      if (mode === "ok1") {
        res.writeHead(200, { "content-type": "text/plain", etag: '"e1"' });
        res.end("::ffff:192.0.2.0/120\n2001:0db8:0000:0000:0000:0000:0000:0001\n");
      } else if (mode === "no_etag") {
        assert.equal(req.headers["if-none-match"], '"e1"');
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("203.0.113.99\n");
      } else if (mode === "after_clear") {
        assert.equal(req.headers["if-none-match"], undefined, "stale ETag must be cleared");
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("203.0.113.99\n");
      } else {
        res.writeHead(503);
        res.end("down");
      }
    });

    const edl = new EdlSyncBanStore({
      feedUrl: `${edlServer.url}/blocklist.txt`,
      refreshIntervalMs: 60_000,
    });

    try {
      await edl.syncNow();
      assert.equal(await edl.check("192.0.2.1", Date.now()), "drop");
      assert.equal(await edl.check("2001:db8::1", Date.now()), "drop");
      assert.equal(await edl.check("::ffff:c000:0205", Date.now()), "drop");

      mode = "no_etag";
      await edl.syncNow();
      mode = "after_clear";
      await edl.syncNow();

      // Backoff on failure: after a failed sync, immediate check() must NOT storm fetch()
      mode = "fail";
      const beforeFail = calls;
      await edl.syncNow();
      assert.equal(calls, beforeFail + 1);
      await edl.check("198.51.100.1", Date.now());
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(calls, beforeFail + 1, "failed sync must back off instead of fetching on every request");
    } finally {
      await edlServer.close();
    }
  });

  it("Important #7: Response DLP inspects image/svg+xml and cancels upstream stream on 502 block", async () => {
    const passwd = "<svg>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n</svg>";
    let cancelled = false;
    const edge = await createHaldirEdge({
      config: baseCfg(),
      clientIpHeader: "cf-connecting-ip",
    });

    try {
      const resp = await edge.handle(
        new Request("https://shop.example/icon.svg", {
          headers: { "cf-connecting-ip": "203.0.113.85" },
        }),
        () => {
          let emitted = 0;
          const filler = new TextEncoder().encode(" ".repeat(16_384));
          const stream = new ReadableStream({
            pull(controller) {
              if (emitted === 0) {
                emitted += 1;
                controller.enqueue(new TextEncoder().encode(passwd));
              } else if (emitted < 10) {
                emitted += 1;
                controller.enqueue(filler);
              }
            },
            cancel() {
              cancelled = true;
            },
          });
          return new Response(stream, {
            status: 200,
            headers: { "content-type": "image/svg+xml" },
          });
        },
      );
      assert.equal(resp.status, 502, "image/svg+xml leaking /etc/passwd must be blocked by DLP");
      assert.equal(await resp.text(), "");
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(cancelled, true, "blocked DLP response must cancel upstream stream");

      // Also verify a clean >64 KiB streaming response never deadlocks on tee'd branch cancel
      const bigBody = "a".repeat(80_000);
      const cleanResp = await edge.handle(
        new Request("https://shop.example/big.txt", {
          headers: { "cf-connecting-ip": "203.0.113.86" },
        }),
        () =>
          new Response(
            new ReadableStream({
              start(controller) {
                for (let i = 0; i < 80_000; i += 16_000) {
                  controller.enqueue(new TextEncoder().encode(bigBody.slice(i, i + 16_000)));
                }
                controller.close();
              },
            }),
            { status: 200, headers: { "content-type": "text/plain" } },
          ),
      );
      assert.equal(cleanResp.status, 200);
      assert.equal((await cleanResp.text()).length, 80_000);
    } finally {
      edge.free();
    }
  });
});
