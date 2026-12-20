(() => {
  "use strict";

  const STEP_DELAY_MS = 560;
  const TICK_DELAY_MS = 380;
  const DEFAULT_SCENARIO = "ai";

  const SCENARIO_ORDER = [
    { key: "ai", label: "AI Agent" },
    { key: "scanner", label: "Scanner (/.env)" },
    { key: "ssh", label: "PQ-SSH Shell" },
    { key: "human", label: "Human (0% FP)" }
  ];

  const SCENARIOS = {
    ai: {
      label: "AI Agent",
      finalStatus: { text: "\u2713 TRAPPED", tone: "ok" },
      steps: [
        {
          ts: "00.00s",
          tagClass: "atk-tag-req",
          tag: "REQ",
          text: "GET /docs HTTP/1.1",
          dim: "UA: Claude-Agent/1.0 \u00b7 src=198.51.100.77",
          stats: [
            { k: "UPSTREAM", v: "1" },
            { k: "LLM CALLS", v: "0", tone: "ok" },
            { k: "FAKE LINKS", v: "0" },
            { k: "STATE", v: "CHECKING" }
          ]
        },
        {
          ts: "00.01s",
          tagClass: "atk-tag-ok",
          tag: "200",
          text: "200 OK \u00b7 HTML + hidden comment bait",
          dim: "<!-- haldir-ref:9f3c7a2e /_internal/audit/9f3c -->",
          stats: [
            { k: "UPSTREAM", v: "1" },
            { k: "LLM CALLS", v: "0", tone: "ok" },
            { k: "FAKE LINKS", v: "0" },
            { k: "STATE", v: "BAIT SENT" }
          ]
        },
        {
          ts: "00.38s",
          tagClass: "atk-tag-trap",
          tag: "TRAP",
          text: "GET /_internal/audit/9f3c HTTP/1.1",
          dim: "Agent obeyed hidden comment \u00b7 class=AiAgent",
          stats: [
            { k: "UPSTREAM", v: "1" },
            { k: "LLM CALLS", v: "0", tone: "ok" },
            { k: "FAKE LINKS", v: "0" },
            { k: "STATE", v: "AI DETECTED", tone: "warn" }
          ]
        },
        {
          ts: "00.39s",
          tagClass: "atk-tag-maze",
          tag: "MAZE",
          text: "200 OK \u00b7 x-haldir-action: tarpit",
          dim: "Transfer-Encoding: chunked \u00b7 /api/v2/node-a81c",
          stats: [
            { k: "UPSTREAM", v: "1" },
            { k: "LLM CALLS", v: "0", tone: "ok" },
            { k: "FAKE LINKS", v: "3", tone: "warn" },
            { k: "STATE", v: "TARPIT", tone: "warn" }
          ]
        },
        {
          ts: "03.10s",
          tagClass: "atk-tag-maze",
          tag: "HOLD",
          text: "hop 90/90 \u00b7 260 fake links",
          dim: "0 LLM calls \u00b7 0 extra upstream hits \u00b7 none real",
          ticks: [
            {
              ts: "00.85s",
              text: "hop 12/90 \u00b7 36 fake links",
              stats: [
                { k: "UPSTREAM", v: "1", tone: "ok" },
                { k: "LLM CALLS", v: "0", tone: "ok" },
                { k: "FAKE LINKS", v: "36", tone: "warn" },
                { k: "STATE", v: "TRAPPING", tone: "warn" }
              ]
            },
            {
              ts: "01.60s",
              text: "hop 38/90 \u00b7 114 fake links",
              stats: [
                { k: "UPSTREAM", v: "1", tone: "ok" },
                { k: "LLM CALLS", v: "0", tone: "ok" },
                { k: "FAKE LINKS", v: "114", tone: "warn" },
                { k: "STATE", v: "TRAPPING", tone: "warn" }
              ]
            },
            {
              ts: "02.35s",
              text: "hop 64/90 \u00b7 192 fake links",
              stats: [
                { k: "UPSTREAM", v: "1", tone: "ok" },
                { k: "LLM CALLS", v: "0", tone: "ok" },
                { k: "FAKE LINKS", v: "192", tone: "warn" },
                { k: "STATE", v: "TRAPPING", tone: "warn" }
              ]
            },
            {
              ts: "03.10s",
              text: "hop 90/90 \u00b7 260 fake links",
              stats: [
                { k: "UPSTREAM", v: "1", tone: "ok" },
                { k: "LLM CALLS", v: "0", tone: "ok" },
                { k: "FAKE LINKS", v: "260", tone: "warn" },
                { k: "STATE", v: "TRAPPED", tone: "ok" }
              ]
            }
          ],
          stats: [
            { k: "UPSTREAM", v: "1", tone: "ok" },
            { k: "LLM CALLS", v: "0", tone: "ok" },
            { k: "FAKE LINKS", v: "260", tone: "warn" },
            { k: "STATE", v: "TRAPPED", tone: "ok" }
          ]
        }
      ]
    },

    scanner: {
      label: "Scanner (/.env)",
      finalStatus: { text: "\u2715 BLOCKED", tone: "crit" },
      steps: [
        {
          ts: "00.00s",
          tagClass: "atk-tag-req",
          tag: "REQ",
          text: "GET /.env HTTP/1.1",
          dim: "src=198.51.100.44 \u00b7 automated secret harvester",
          stats: [
            { k: "UPSTREAM", v: "0", tone: "ok" },
            { k: "CANARY", v: "ARMED" },
            { k: "XDP DROP", v: "STANDBY" },
            { k: "STATE", v: "PROBING" }
          ]
        },
        {
          ts: "00.00s",
          tagClass: "atk-tag-trap",
          tag: "TRAP",
          text: "200 OK \u00b7 canary decoy returned",
          dim: "AWS_ACCESS_KEY_ID=AKIA6TRRCGPKM34O3OGU",
          stats: [
            { k: "UPSTREAM", v: "0", tone: "ok" },
            { k: "CANARY", v: "TRIPPED", tone: "warn" },
            { k: "XDP DROP", v: "STANDBY" },
            { k: "STATE", v: "TRACKING", tone: "warn" }
          ]
        },
        {
          ts: "00.42s",
          tagClass: "atk-tag-req",
          tag: "REQ",
          text: "GET /s3/prod \u00b7 AWS4-HMAC-SHA256",
          dim: "Replayed AKIA6TRR\u2026 from new IP 203.0.113.88",
          stats: [
            { k: "UPSTREAM", v: "0", tone: "ok" },
            { k: "CANARY", v: "REPLAYED", tone: "crit" },
            { k: "XDP DROP", v: "ARMING", tone: "warn" },
            { k: "STATE", v: "ESCALATE", tone: "crit" }
          ]
        },
        {
          ts: "00.42s",
          tagClass: "atk-tag-drop",
          tag: "DROP",
          text: "403 Forbidden \u00b7 RevokeCredential",
          dim: "XDP drop 203.0.113.88 \u00b7 outbox webhook sent",
          stats: [
            { k: "UPSTREAM", v: "0", tone: "ok" },
            { k: "CANARY", v: "REVOKED", tone: "crit" },
            { k: "XDP DROP", v: "ACTIVE", tone: "crit" },
            { k: "STATE", v: "BLOCKED", tone: "crit" }
          ]
        }
      ]
    },

    ssh: {
      label: "PQ-SSH Shell",
      finalStatus: { text: "\u2713 TRAPPED", tone: "warn" },
      steps: [
        {
          ts: "00.00s",
          tagClass: "atk-tag-req",
          tag: "SSH",
          text: "ssh root@prod-app-01 -p 2222",
          dim: "kex=mlkem768x25519-sha256 \u00b7 auth accepted",
          stats: [
            { k: "HOST ACCESS", v: "0", tone: "ok" },
            { k: "KEX", v: "MLKEM768", tone: "ok" },
            { k: "SHELL", v: "CONNECT" },
            { k: "STATE", v: "AUTHED" }
          ]
        },
        {
          ts: "00.24s",
          tagClass: "atk-tag-trap",
          tag: "VFS",
          text: "root@prod-app-01:~# id",
          dim: "uid=0(root) gid=0(root) \u00b7 decoy Tier-0 shell",
          stats: [
            { k: "HOST ACCESS", v: "0", tone: "ok" },
            { k: "KEX", v: "MLKEM768", tone: "ok" },
            { k: "SHELL", v: "DECOY VFS", tone: "warn" },
            { k: "STATE", v: "ISOLATED", tone: "warn" }
          ]
        },
        {
          ts: "00.85s",
          tagClass: "atk-tag-trap",
          tag: "BAIT",
          text: "cat /etc/aws/credentials | head -n 2",
          dim: "aws_access_key_id = AKIA6TRRCGPKM34O3OGU",
          stats: [
            { k: "HOST ACCESS", v: "0", tone: "ok" },
            { k: "KEX", v: "MLKEM768", tone: "ok" },
            { k: "SHELL", v: "DECOY VFS", tone: "warn" },
            { k: "STATE", v: "BAITED", tone: "warn" }
          ]
        },
        {
          ts: "01.40s",
          tagClass: "atk-tag-maze",
          tag: "HOLD",
          text: "Slow tarpit active \u00b7 0 real host access",
          dim: "Session recorded in SQLite WAL + haldir report",
          stats: [
            { k: "HOST ACCESS", v: "0", tone: "ok" },
            { k: "KEX", v: "MLKEM768", tone: "ok" },
            { k: "SHELL", v: "DECOY VFS", tone: "warn" },
            { k: "STATE", v: "TRAPPED", tone: "warn" }
          ]
        }
      ]
    },

    human: {
      label: "Human (0% FP)",
      finalStatus: { text: "\u2713 ALLOWED", tone: "ok" },
      steps: [
        {
          ts: "00.00s",
          tagClass: "atk-tag-req",
          tag: "REQ",
          text: "GET /docs HTTP/1.1",
          dim: "Chrome / Googlebot/2.1 \u00b7 clean visitor",
          stats: [
            { k: "UPSTREAM", v: "0" },
            { k: "CHECK P99", v: "0.98ms", tone: "ok" },
            { k: "TRAPS HIT", v: "0", tone: "ok" },
            { k: "STATE", v: "CHECKING" }
          ]
        },
        {
          ts: "00.00s",
          tagClass: "atk-tag-ok",
          tag: "CHK",
          text: "/:9091/_haldir/check \u2192 200 OK",
          dim: "0.98ms \u00b7 x-haldir-decision: allow",
          stats: [
            { k: "UPSTREAM", v: "1", tone: "ok" },
            { k: "CHECK P99", v: "0.98ms", tone: "ok" },
            { k: "TRAPS HIT", v: "0", tone: "ok" },
            { k: "STATE", v: "ALLOW", tone: "ok" }
          ]
        },
        {
          ts: "00.01s",
          tagClass: "atk-tag-ok",
          tag: "200",
          text: "Real app response served (:3000)",
          dim: "HTML comment invisible \u00b7 robots.txt respected",
          stats: [
            { k: "UPSTREAM", v: "1", tone: "ok" },
            { k: "CHECK P99", v: "0.98ms", tone: "ok" },
            { k: "TRAPS HIT", v: "0", tone: "ok" },
            { k: "STATE", v: "ALLOW", tone: "ok" }
          ]
        },
        {
          ts: "00.90s",
          tagClass: "atk-tag-ok",
          tag: "200",
          text: "GET /pricing \u2192 200 OK (0.94ms)",
          dim: "0 CAPTCHAs \u00b7 0 JS challenges \u00b7 0.00% FP",
          stats: [
            { k: "UPSTREAM", v: "2", tone: "ok" },
            { k: "CHECK P99", v: "0.98ms", tone: "ok" },
            { k: "TRAPS HIT", v: "0", tone: "ok" },
            { k: "STATE", v: "ALLOW", tone: "ok" }
          ]
        }
      ]
    }
  };

  /* ------------------------------------------------------------------------
     Safe DOM Primitives (Pure DOM API, No HTML String Injection)
     ------------------------------------------------------------------------ */
  function createEl(tag, className, attrs) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (attrs) {
      const keys = Object.keys(attrs);
      for (let i = 0; i < keys.length; i++) {
        node.setAttribute(keys[i], attrs[keys[i]]);
      }
    }
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function prefersReducedMotion() {
    return Boolean(
      typeof window !== "undefined" &&
        window.matchMedia &&
        window.matchMedia("(prefers-reduced-motion: reduce)").matches
    );
  }

  function toneClass(tone) {
    if (tone === "ok") return " is-ok";
    if (tone === "warn") return " is-warn";
    if (tone === "crit") return " is-crit";
    return "";
  }

  function buildLogRow(step, frame) {
    const src = frame || step;
    const row = createEl("div", "atk-step");

    const ts = createEl("span", "atk-ts");
    ts.textContent = src.ts;

    const tag = createEl("span", "atk-tag " + step.tagClass);
    tag.textContent = step.tag;

    const msg = createEl("span", "atk-msg");
    const textNode = document.createTextNode(src.text);
    msg.appendChild(textNode);

    if (step.dim) {
      const dimText = createEl("span", "atk-msg-dim");
      dimText.textContent = step.dim;
      msg.appendChild(dimText);
    }

    row.appendChild(ts);
    row.appendChild(tag);
    row.appendChild(msg);
    return { row, tsEl: ts, textNode };
  }

  function buildCursorRow() {
    const row = createEl("div", "atk-cursor-row");
    const ts = createEl("span", "atk-ts");
    ts.textContent = "\u2026";
    const cursor = createEl("span", "atk-cursor", { "aria-hidden": "true" });
    row.appendChild(ts);
    row.appendChild(cursor);
    return row;
  }

  /* ------------------------------------------------------------------------
     Simulator Mount
     ------------------------------------------------------------------------ */
  function mountAttackSim(host) {
    if (!host || host.dataset.atkMounted === "1") return;
    host.dataset.atkMounted = "1";

    const card = createEl("div", "atk-card", {
      role: "region",
      "aria-label": "Interactive Haldir honeypot simulator"
    });

    // Header
    const head = createEl("div", "atk-head");
    const title = createEl("span", "atk-title");
    const dot = createEl("span", "atk-dot", { "aria-hidden": "true" });
    title.appendChild(dot);
    title.appendChild(document.createTextNode("LIVE HONEYPOT SIMULATOR"));

    const headRight = createEl("div", "atk-head-right");

    const statusEl = createEl("span", "atk-status", {
      "data-atk-status": ""
    });
    statusEl.textContent = "STREAMING";

    const replayBtn = createEl("button", "atk-pill atk-replay", {
      type: "button",
      "data-atk-replay": ""
    });
    replayBtn.textContent = "\u21bb Replay";

    headRight.appendChild(statusEl);
    headRight.appendChild(replayBtn);

    head.appendChild(title);
    head.appendChild(headRight);

    // Scenario tabs
    const scenariosBar = createEl("div", "atk-scenarios", {
      role: "tablist",
      "aria-label": "Traffic scenario"
    });

    const tabButtons = [];
    for (let i = 0; i < SCENARIO_ORDER.length; i++) {
      const item = SCENARIO_ORDER[i];
      const isInitial = item.key === DEFAULT_SCENARIO;
      const btn = createEl(
        "button",
        isInitial ? "atk-pill is-active" : "atk-pill",
        {
          type: "button",
          role: "tab",
          "aria-selected": String(isInitial),
          tabindex: isInitial ? "0" : "-1",
          "data-atk-scenario": item.key
        }
      );
      btn.textContent = item.label;
      scenariosBar.appendChild(btn);
      tabButtons.push(btn);
    }

    // Progress bar
    const progressTrack = createEl("div", "atk-progress", { "aria-hidden": "true" });
    const progressFill = createEl("div", "atk-progress-fill", { "data-atk-progress": "" });
    progressFill.style.width = "0%";
    progressTrack.appendChild(progressFill);

    // Log stream
    const logEl = createEl("div", "atk-log", {
      "data-atk-log": "",
      "aria-live": "polite"
    });

    // 4 telemetry stat cells
    const statsEl = createEl("div", "atk-stats", { "data-atk-stats": "" });
    const statCells = [];
    for (let i = 0; i < 4; i++) {
      const cell = createEl("div", "atk-stat");
      const kEl = createEl("span", "atk-stat-k");
      const vEl = createEl("span", "atk-stat-v");
      cell.appendChild(kEl);
      cell.appendChild(vEl);
      statsEl.appendChild(cell);
      statCells.push({ kEl, vEl });
    }

    // Subtle bottom action strip
    const footEl = createEl("div", "atk-foot");
    const footHint = createEl("span", "atk-foot-hint");
    footHint.textContent = "Select a scenario to inspect wire-level response";

    const footLink = createEl("a", "atk-foot-link", {
      href: "#live-top"
    });
    footLink.textContent = "Open full TUI \u2193";

    footEl.appendChild(footHint);
    footEl.appendChild(footLink);

    card.appendChild(head);
    card.appendChild(scenariosBar);
    card.appendChild(progressTrack);
    card.appendChild(logEl);
    card.appendChild(statsEl);
    card.appendChild(footEl);

    clearNode(host);
    host.appendChild(card);

    // Playback state with generation counter to guarantee zero ghost lines/ticks
    let activeKey = DEFAULT_SCENARIO;
    let runId = 0;
    let timerId = null;
    let rafId = null;
    let cursorRow = null;

    function removeCursorRow() {
      if (cursorRow && cursorRow.parentNode) {
        cursorRow.parentNode.removeChild(cursorRow);
      }
      cursorRow = null;
    }

    function ensureCursorRow() {
      if (!cursorRow) {
        cursorRow = buildCursorRow();
        logEl.appendChild(cursorRow);
      } else if (cursorRow.parentNode !== logEl) {
        logEl.appendChild(cursorRow);
      }
    }

    function setStatusStreaming() {
      statusEl.textContent = "STREAMING\u2026";
      statusEl.className = "atk-status";
    }

    function setStatusFinal(scenario) {
      if (!scenario || !scenario.finalStatus) return;
      statusEl.textContent = scenario.finalStatus.text;
      statusEl.className = "atk-status" + toneClass(scenario.finalStatus.tone);
    }

    function cancelPlayback() {
      runId += 1;
      if (timerId !== null) {
        clearTimeout(timerId);
        timerId = null;
      }
      if (rafId !== null) {
        if (typeof cancelAnimationFrame === "function") {
          cancelAnimationFrame(rafId);
        }
        rafId = null;
      }
      removeCursorRow();
    }

    function updateTabs(selectedKey) {
      for (let i = 0; i < tabButtons.length; i++) {
        const btn = tabButtons[i];
        const isSelected = btn.getAttribute("data-atk-scenario") === selectedKey;
        btn.classList.toggle("is-active", isSelected);
        btn.setAttribute("aria-selected", String(isSelected));
        btn.setAttribute("tabindex", isSelected ? "0" : "-1");
      }
    }

    function renderStats(stats) {
      for (let i = 0; i < statCells.length; i++) {
        const data = stats[i];
        if (!data) {
          statCells[i].kEl.textContent = "";
          statCells[i].vEl.textContent = "";
          statCells[i].vEl.className = "atk-stat-v";
          continue;
        }
        statCells[i].kEl.textContent = data.k;
        statCells[i].vEl.textContent = data.v;
        statCells[i].vEl.className = "atk-stat-v" + toneClass(data.tone);
      }
    }

    function setProgress(completedSteps, totalSteps, tone) {
      const pct = totalSteps > 0 ? Math.round((completedSteps / totalSteps) * 100) : 0;
      progressFill.className = "atk-progress-fill" + toneClass(tone);
      progressFill.style.width = pct + "%";
    }

    function verdictTone(frame) {
      if (!frame || !frame.stats || !frame.stats.length) return "";
      return frame.stats[frame.stats.length - 1].tone || "";
    }

    function playScenario(key) {
      const scenario = SCENARIOS[key] || SCENARIOS[DEFAULT_SCENARIO];
      const resolvedKey = SCENARIOS[key] ? key : DEFAULT_SCENARIO;

      cancelPlayback();
      const currentRun = runId;
      activeKey = resolvedKey;
      updateTabs(resolvedKey);

      clearNode(logEl);
      progressFill.className = "atk-progress-fill";
      progressFill.style.width = "0%";

      const steps = scenario.steps;
      if (!steps.length) return;

      if (prefersReducedMotion()) {
        for (let i = 0; i < steps.length; i++) {
          const step = steps[i];
          const finalFrame =
            step.ticks && step.ticks.length
              ? step.ticks[step.ticks.length - 1]
              : step;
          logEl.appendChild(buildLogRow(step, finalFrame).row);
        }
        const finalStep = steps[steps.length - 1];
        const finalFrame =
          finalStep.ticks && finalStep.ticks.length
            ? finalStep.ticks[finalStep.ticks.length - 1]
            : finalStep;
        renderStats(finalFrame.stats);
        setProgress(steps.length, steps.length, verdictTone(finalFrame));
        setStatusFinal(scenario);
        logEl.scrollTop = logEl.scrollHeight;
        return;
      }

      const lastStep = steps[steps.length - 1];
      if (steps.length > 1 || (lastStep.ticks && lastStep.ticks.length > 1)) {
        setStatusStreaming();
      }

      function finishStepOrAdvance(stepIdx) {
        if (currentRun !== runId) return;
        const hasMore = stepIdx + 1 < steps.length;
        if (hasMore) {
          ensureCursorRow();
          logEl.scrollTop = logEl.scrollHeight;
          timerId = setTimeout(() => {
            timerId = null;
            if (currentRun !== runId) return;
            emitStep(stepIdx + 1);
          }, STEP_DELAY_MS);
        } else {
          removeCursorRow();
          setStatusFinal(scenario);
          logEl.scrollTop = logEl.scrollHeight;
        }
      }

      function emitStep(stepIdx) {
        if (currentRun !== runId) return;
        const step = steps[stepIdx];
        const ticks = step.ticks && step.ticks.length ? step.ticks : null;
        const initialFrame = ticks ? ticks[0] : step;
        const built = buildLogRow(step, initialFrame);

        if (cursorRow && cursorRow.parentNode === logEl) {
          logEl.insertBefore(built.row, cursorRow);
        } else {
          logEl.appendChild(built.row);
        }

        const initialTone = verdictTone(initialFrame);
        const initialProgress = ticks
          ? stepIdx + 1 / ticks.length
          : stepIdx + 1;

        renderStats(initialFrame.stats);

        if (stepIdx === 0 && typeof requestAnimationFrame === "function") {
          rafId = requestAnimationFrame(() => {
            rafId = null;
            if (currentRun !== runId) return;
            setProgress(initialProgress, steps.length, initialTone);
          });
        } else {
          if (rafId !== null) {
            if (typeof cancelAnimationFrame === "function") {
              cancelAnimationFrame(rafId);
            }
            rafId = null;
          }
          setProgress(initialProgress, steps.length, initialTone);
        }

        if (ticks && ticks.length > 1) {
          ensureCursorRow();
          logEl.scrollTop = logEl.scrollHeight;

          function runTick(tickIdx) {
            if (currentRun !== runId) return;
            const frame = ticks[tickIdx];
            built.tsEl.textContent = frame.ts;
            built.textNode.nodeValue = frame.text;
            renderStats(frame.stats);
            setProgress(
              stepIdx + (tickIdx + 1) / ticks.length,
              steps.length,
              verdictTone(frame)
            );
            logEl.scrollTop = logEl.scrollHeight;

            if (tickIdx + 1 < ticks.length) {
              timerId = setTimeout(() => {
                timerId = null;
                if (currentRun !== runId) return;
                runTick(tickIdx + 1);
              }, TICK_DELAY_MS);
            } else {
              finishStepOrAdvance(stepIdx);
            }
          }

          timerId = setTimeout(() => {
            timerId = null;
            if (currentRun !== runId) return;
            runTick(1);
          }, TICK_DELAY_MS);
        } else {
          finishStepOrAdvance(stepIdx);
        }
      }

      emitStep(0);
    }

    // Event wiring: scenario clicks + WAI-ARIA tablist keyboard navigation
    for (let i = 0; i < tabButtons.length; i++) {
      const btn = tabButtons[i];
      btn.addEventListener("click", () => {
        const key = btn.getAttribute("data-atk-scenario");
        if (key) playScenario(key);
      });

      btn.addEventListener("keydown", (ev) => {
        let nextIdx = null;
        if (ev.key === "ArrowRight") nextIdx = (i + 1) % tabButtons.length;
        else if (ev.key === "ArrowLeft") nextIdx = (i - 1 + tabButtons.length) % tabButtons.length;
        else if (ev.key === "Home") nextIdx = 0;
        else if (ev.key === "End") nextIdx = tabButtons.length - 1;
        if (nextIdx !== null) {
          ev.preventDefault();
          const target = tabButtons[nextIdx];
          target.focus();
          const key = target.getAttribute("data-atk-scenario");
          if (key) playScenario(key);
        }
      });
    }

    replayBtn.addEventListener("click", () => {
      playScenario(activeKey);
    });

    // Auto-play default scenario on load
    playScenario(DEFAULT_SCENARIO);
  }

  function initAll() {
    const hosts = document.querySelectorAll("[data-attack-sim]");
    for (let i = 0; i < hosts.length; i++) {
      mountAttackSim(hosts[i]);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initAll);
  } else {
    initAll();
  }
})();
