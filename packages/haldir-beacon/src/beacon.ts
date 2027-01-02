/* Haldir Passive Browser Micro-Sensor (@haldir/beacon) — zero PII, zero cookies, zero fingerprinting. */
(() => {
  try {
    const W = window as Window & Record<string, unknown>;
    const D = document;
    const N = navigator as Navigator & { userAgentData?: { platform?: string } };
    if (W.__haldirBeaconLoaded) return;
    W.__haldirBeaconLoaded = 1;

    const cs = D.currentScript as HTMLScriptElement | null;
    const prefix = (cs?.getAttribute("data-prefix") || "/_haldir/b").replace(/\/+$/, "");
    let nonce = cs?.getAttribute("data-n") || "";
    const autoHp = cs?.getAttribute("data-auto-hp") !== "0";
    const delayMs = Math.max(100, Math.min(10000, Number(cs?.getAttribute("data-delay") || "1500") || 1500));
    const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();

    let sent = false;
    let synthetic = false;
    let domCanary = false;
    let humanMoves = 0;
    let zeroClicks = 0;
    let pointerSeen = false;

    const hasCdp = (): boolean => {
      const keys = [
        "__playwright__binding__",
        "__pwInitScripts",
        "_phantom",
        "callPhantom",
        "__nightmare",
        "domAutomation",
        "domAutomationController",
        "__webdriver_evaluate",
        "__selenium_evaluate",
        "__fxdriver_evaluate",
      ];
      for (const k of keys) {
        if (k in W) return true;
      }
      for (const k of Object.keys(W)) {
        if (k.startsWith("cdc_") || k.startsWith("$cdc_")) return true;
      }
      for (const k of Object.keys(D as unknown as Record<string, unknown>)) {
        if (k.startsWith("$cdc_") || k.startsWith("cdc_")) return true;
      }
      return false;
    };

    const isWebdriver = (): boolean => {
      if (N.webdriver === true) return true;
      try {
        const desc = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(N), "webdriver");
        if (desc && typeof desc.get === "function" && !desc.get.toString().includes("[native code]")) {
          return true;
        }
      } catch {
        // ignore restricted prototype access
      }
      return false;
    };

    const isHeadless = (): boolean => {
      if (/HeadlessChrome|PhantomJS|Playwright/i.test(N.userAgent || "")) return true;
      if (W.outerWidth === 0 && W.outerHeight === 0 && W.innerWidth > 0) return true;
      if (Array.isArray(N.languages) && N.languages.length === 0) return true;
      return false;
    };

    const fetchNonce = async (): Promise<string> => {
      if (nonce) return nonce;
      try {
        const r = await fetch(`${prefix}/n`, { method: "GET", credentials: "same-origin", cache: "no-store" });
        if (r.ok) {
          const j = (await r.json()) as { n?: string };
          if (typeof j.n === "string" && j.n.length > 8) nonce = j.n;
        }
      } catch {
        // fail-open
      }
      return nonce;
    };

    const flush = async (): Promise<void> => {
      if (sent) return;
      sent = true;
      const tok = await fetchNonce();
      if (!tok) return;
      const dwell = Math.max(
        0,
        Math.min(600000, Math.round((typeof performance !== "undefined" ? performance.now() : Date.now()) - t0)),
      );
      const payload = JSON.stringify({
        n: tok,
        w: isWebdriver(),
        c: hasCdp(),
        h: isHeadless(),
        u: (N.userAgent || "").slice(0, 256),
        p: String(N.userAgentData?.platform || N.platform || "").slice(0, 64),
        s: synthetic,
        d: domCanary,
        t: dwell,
        m: Math.min(65535, humanMoves),
      });
      const url = `${prefix}/t`;
      try {
        if (typeof N.sendBeacon === "function") {
          const ok = N.sendBeacon(url, new Blob([payload], { type: "application/json" }));
          if (ok) return;
        }
      } catch {
        // fallback below
      }
      try {
        void fetch(url, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: payload,
          keepalive: true,
          credentials: "same-origin",
        });
      } catch {
        // strictly fail-open
      }
    };

    const onCanaryTrip = (): void => {
      domCanary = true;
      void flush();
    };

    const bindCanaries = (): void => {
      const existing = D.querySelectorAll("[data-haldir-hp]");
      existing.forEach((el) => {
        el.addEventListener("input", onCanaryTrip, { passive: true, once: true });
        el.addEventListener("change", onCanaryTrip, { passive: true, once: true });
        el.addEventListener("click", onCanaryTrip, { passive: true, once: true });
      });
      if (autoHp && existing.length === 0 && D.body) {
        const hp = D.createElement("input");
        hp.type = "text";
        hp.name = "_hp_ref";
        hp.tabIndex = -1;
        hp.autocomplete = "off";
        hp.setAttribute("aria-hidden", "true");
        hp.setAttribute("data-haldir-hp", "1");
        hp.style.cssText =
          "position:fixed;left:-9999px;top:-9999px;width:1px;height:1px;opacity:0;pointer-events:none";
        hp.addEventListener("input", onCanaryTrip, { passive: true, once: true });
        hp.addEventListener("change", onCanaryTrip, { passive: true, once: true });
        hp.addEventListener("focus", onCanaryTrip, { passive: true, once: true });
        const form = D.querySelector("form");
        (form || D.body).appendChild(hp);
      }
    };

    const opt = { passive: true, capture: true } as const;
    D.addEventListener(
      "pointermove",
      (e: Event) => {
        pointerSeen = true;
        if (e.isTrusted) humanMoves += 1;
        else synthetic = true;
      },
      opt,
    );
    D.addEventListener(
      "click",
      (e: Event) => {
        const me = e as MouseEvent;
        if (!e.isTrusted) {
          synthetic = true;
        } else {
          humanMoves += 1;
          if (!pointerSeen && me.clientX === 0 && me.clientY === 0) {
            zeroClicks += 1;
            if (zeroClicks >= 4) synthetic = true;
          }
        }
      },
      opt,
    );
    D.addEventListener(
      "keydown",
      (e: Event) => {
        if (e.isTrusted) humanMoves += 1;
        else synthetic = true;
      },
      opt,
    );
    D.addEventListener(
      "scroll",
      (e: Event) => {
        if (e.isTrusted) humanMoves += 1;
      },
      opt,
    );
    D.addEventListener(
      "visibilitychange",
      () => {
        if (D.visibilityState === "hidden") void flush();
      },
      { passive: true },
    );
    W.addEventListener("pagehide", () => void flush(), { passive: true });

    if (D.readyState === "loading") {
      D.addEventListener("DOMContentLoaded", bindCanaries, { once: true });
    } else {
      bindCanaries();
    }
    // Prefetch nonce early so pagehide/sendBeacon is synchronous when needed
    void fetchNonce();
    setTimeout(() => void flush(), delayMs);
  } catch {
    // never interfere with host page
  }
})();
