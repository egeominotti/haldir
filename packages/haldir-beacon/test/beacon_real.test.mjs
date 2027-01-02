import { describe, it, expect } from "bun:test";
import fs from "node:fs";
import path from "node:path";

const DIST_PATH = path.resolve(import.meta.dir, "../dist/haldir-beacon.min.js");

function makeDomHarness({ webdriver = false, cdp = false, delay = "100", baseUrl }) {
  const listeners = new Map();
  const winListeners = new Map();
  const createdElements = [];
  const beacons = [];

  const addL = (map, type, fn) => {
    if (!map.has(type)) map.set(type, []);
    map.get(type).push(fn);
  };

  const body = {
    children: [],
    appendChild(el) {
      this.children.push(el);
      return el;
    },
  };

  const doc = {
    readyState: "complete",
    visibilityState: "visible",
    body,
    currentScript: {
      getAttribute(name) {
        if (name === "data-prefix") return `${baseUrl}/_haldir/b`;
        if (name === "data-delay") return delay;
        return null;
      },
    },
    querySelectorAll() {
      return [];
    },
    querySelector() {
      return null;
    },
    createElement(tag) {
      const elListeners = new Map();
      const el = {
        tag,
        attrs: {},
        style: {},
        setAttribute(k, v) {
          this.attrs[k] = v;
        },
        addEventListener(type, fn) {
          addL(elListeners, type, fn);
        },
        dispatch(type) {
          for (const fn of elListeners.get(type) ?? []) fn({ type, isTrusted: true });
        },
      };
      createdElements.push(el);
      return el;
    },
    addEventListener(type, fn) {
      addL(listeners, type, fn);
    },
  };

  const win = {
    outerWidth: 1440,
    outerHeight: 900,
    innerWidth: 1440,
    addEventListener(type, fn) {
      addL(winListeners, type, fn);
    },
  };
  if (cdp) {
    win.__playwright__binding__ = () => {};
  }

  const nav = {
    webdriver,
    userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0",
    platform: "Linux x86_64",
    languages: ["en-US", "en"],
    sendBeacon(url, blob) {
      beacons.push({ url, blob });
      return false; // force fallback to real loopback fetch() so Bun.serve receives it!
    },
  };

  return { win, doc, nav, createdElements, beacons };
}

describe("@haldir/beacon real minified bundle E2E (Bun)", () => {
  it("builds a compact <= 3500-byte zero-cookie bundle and posts telemetry to real loopback", async () => {
    const code = fs.readFileSync(DIST_PATH, "utf8");
    expect(code.length).toBeGreaterThan(500);
    expect(code.length).toBeLessThanOrEqual(3500);
    expect(code).not.toContain("document.cookie");
    expect(code).not.toContain("localStorage");

    const received = [];
    const server = Bun.serve({
      port: 0,
      async fetch(req) {
        const u = new URL(req.url);
        if (u.pathname === "/_haldir/b/n") {
          return Response.json({ n: "deadbeef.0123456789abcdef01234567" });
        }
        if (u.pathname === "/_haldir/b/t" && req.method === "POST") {
          received.push(await req.json());
          return new Response(null, { status: 204 });
        }
        return new Response("not found", { status: 404 });
      },
    });

    try {
      const baseUrl = `http://127.0.0.1:${server.port}`;

      // 1. Playwright / webdriver bot tripping the invisible DOM honeypot
      const bot = makeDomHarness({ webdriver: true, cdp: true, delay: "5000", baseUrl });
      const run = new Function("window", "document", "navigator", "performance", code);
      run(bot.win, bot.doc, bot.nav, performance);
      expect(bot.createdElements.length).toBe(1);
      expect(bot.createdElements[0].attrs["aria-hidden"]).toBe("true");
      expect(bot.createdElements[0].tabIndex).toBe(-1);

      // Bot fills the invisible DOM honeypot -> immediate flush!
      await new Promise((r) => setTimeout(r, 30));
      bot.createdElements[0].dispatch("input");
      await new Promise((r) => setTimeout(r, 60));

      expect(received.length).toBe(1);
      expect(received[0].n).toBe("deadbeef.0123456789abcdef01234567");
      expect(received[0].w).toBe(true);
      expect(received[0].c).toBe(true);
      expect(received[0].d).toBe(true);

      // 2. Clean human browser (does NOT touch honeypot, flushes after short delay)
      const human = makeDomHarness({ webdriver: false, cdp: false, delay: "100", baseUrl });
      run(human.win, human.doc, human.nav, performance);
      await new Promise((r) => setTimeout(r, 180));

      expect(received.length).toBe(2);
      expect(received[1].w).toBe(false);
      expect(received[1].c).toBe(false);
      expect(received[1].d).toBe(false);
    } finally {
      server.stop(true);
    }
  });
});
