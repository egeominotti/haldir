(() => {
  "use strict";

  const THEME_KEY = "haldir-theme";
  const SUN_ICON =
    '<svg width="15" height="15" viewBox="0 0 20 20" fill="none" aria-hidden="true">' +
    '<circle cx="10" cy="10" r="3.4" stroke="currentColor" stroke-width="1.6"/>' +
    '<path d="M10 2.2v2.2M10 15.6v2.2M2.2 10h2.2M15.6 10h2.2M4.5 4.5l1.6 1.6M13.9 13.9l1.6 1.6M15.5 4.5l-1.6 1.6M6.1 13.9l-1.6 1.6" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>' +
    "</svg>";
  const MOON_ICON =
    '<svg width="15" height="15" viewBox="0 0 20 20" fill="none" aria-hidden="true">' +
    '<path d="M16.2 12.6A6.4 6.4 0 0 1 7.4 3.8a6.6 6.6 0 1 0 8.8 8.8Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>' +
    "</svg>";

  /* ------------------------------------------------------------------------
     Helpers
     ------------------------------------------------------------------------ */
  function getSiteRoot() {
    const meta = document.querySelector('meta[name="haldir-root"]');
    let raw = meta ? (meta.getAttribute("content") || "").trim() : "./";
    if (!raw) raw = "./";
    if (!raw.endsWith("/")) raw += "/";
    return raw;
  }

  function resolveSitePath(relPath) {
    const root = getSiteRoot();
    const cleaned = String(relPath || "").replace(/^\/+/, "");
    if (!cleaned) return root;
    return root + cleaned;
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function highlightTerms(text, terms) {
    const safe = escapeHtml(text);
    if (!terms.length) return safe;
    const escaped = terms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
    return safe.replace(new RegExp("(" + escaped.join("|") + ")", "gi"), "<mark>$1</mark>");
  }

  function isEditableTarget(el) {
    if (!el) return false;
    const tag = (el.tagName || "").toLowerCase();
    return tag === "input" || tag === "textarea" || tag === "select" || Boolean(el.isContentEditable);
  }

  /* ------------------------------------------------------------------------
     1. Theme Persistence (default: dark)
     ------------------------------------------------------------------------ */
  function readStoredTheme() {
    try {
      const saved =
        localStorage.getItem(THEME_KEY) || localStorage.getItem("haldir-docs-theme");
      if (saved === "light" || saved === "dark") return saved;
    } catch (_) {
      // Ignore restricted storage environments.
    }
    return "dark";
  }

  function applyTheme(theme, persist) {
    const resolved = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", resolved);
    if (persist) {
      try {
        localStorage.setItem(THEME_KEY, resolved);
      } catch (_) {
        // Ignore storage write errors.
      }
    }
    const isLight = resolved === "light";
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) {
      metaTheme.setAttribute("content", isLight ? "#ffffff" : "#09090b");
    }
    document.querySelectorAll("[data-theme-toggle]").forEach((btn) => {
      const label = isLight ? "Switch to dark theme" : "Switch to light theme";
      btn.setAttribute("aria-pressed", String(isLight));
      btn.setAttribute("aria-label", label);
      btn.setAttribute("title", label);
      const iconSlot = btn.querySelector("[data-theme-icon]");
      const textSlot = btn.querySelector("[data-theme-label]");
      if (iconSlot) iconSlot.innerHTML = isLight ? MOON_ICON : SUN_ICON;
      if (textSlot) textSlot.textContent = isLight ? "Dark" : "Light";
      if (!iconSlot && !textSlot && (btn.children.length === 0 || btn.dataset.themeAuto === "1")) {
        btn.dataset.themeAuto = "1";
        btn.innerHTML = isLight ? MOON_ICON : SUN_ICON;
      }
    });
  }

  function initTheme() {
    applyTheme(readStoredTheme(), false);
    document.querySelectorAll("[data-theme-toggle]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const current = document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
        applyTheme(current === "light" ? "dark" : "light", true);
      });
    });
  }

  /* ------------------------------------------------------------------------
     2. Universal Tabs ([data-tabs]) + Command Sync
     ------------------------------------------------------------------------ */
  function ownElements(root, selector) {
    return Array.from(root.querySelectorAll(selector)).filter((el) => el.closest("[data-tabs]") === root);
  }

  function getTabTargetId(tab) {
    return tab.getAttribute("data-tab-target") || tab.getAttribute("aria-controls") || "";
  }

  function findPanel(root, targetId) {
    if (!targetId) return null;
    const byId = document.getElementById(targetId);
    if (byId && root.contains(byId)) return byId;
    const panels = ownElements(root, "[data-tab-panel], [role='tabpanel']");
    return (
      panels.find((p) => p.id === targetId || p.getAttribute("data-tab-panel") === targetId) ||
      byId ||
      null
    );
  }

  function activateTab(root, tabBtn, moveFocus) {
    const tabs = ownElements(root, '[role="tab"]');
    const panels = ownElements(root, "[data-tab-panel], [role='tabpanel']");
    const targetId = getTabTargetId(tabBtn);
    const activePanel = findPanel(root, targetId);

    tabs.forEach((btn) => {
      const selected = btn === tabBtn;
      btn.setAttribute("aria-selected", String(selected));
      btn.setAttribute("tabindex", selected ? "0" : "-1");
      btn.classList.toggle("is-active", selected);
    });

    if (panels.length) {
      panels.forEach((panel) => {
        const show = panel === activePanel;
        panel.hidden = !show;
        panel.classList.toggle("is-active", show);
      });
    } else if (activePanel) {
      activePanel.hidden = false;
    }

    if (tabBtn.hasAttribute("data-tab-cmd")) {
      const cmd = tabBtn.getAttribute("data-tab-cmd") || "";
      ownElements(root, "[data-tab-cmd-display]").forEach((el) => {
        el.textContent = cmd;
      });
      ownElements(root, "[data-tab-cmd-copy], [data-copy-text]").forEach((btn) => {
        if (!btn.closest("[data-tab-panel], [role='tabpanel']")) {
          btn.setAttribute("data-copy-text", cmd);
        }
      });
    }

    if (moveFocus) tabBtn.focus();
  }

  function initTabs() {
    document.querySelectorAll("[data-tabs]").forEach((root) => {
      const tabs = ownElements(root, '[role="tab"]');
      if (!tabs.length) return;
      const initial =
        tabs.find((t) => t.getAttribute("aria-selected") === "true" || t.classList.contains("is-active")) ||
        tabs[0];
      activateTab(root, initial, false);

      tabs.forEach((tab, idx) => {
        tab.addEventListener("click", () => activateTab(root, tab, false));
        tab.addEventListener("keydown", (ev) => {
          let nextIdx = null;
          if (ev.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
          else if (ev.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
          else if (ev.key === "Home") nextIdx = 0;
          else if (ev.key === "End") nextIdx = tabs.length - 1;
          if (nextIdx !== null) {
            ev.preventDefault();
            activateTab(root, tabs[nextIdx], true);
          }
        });
      });
    });
  }

  function revealParentTab(el) {
    let cursor = el;
    while (cursor) {
      const panel = cursor.closest("[data-tab-panel], [role='tabpanel']");
      if (!panel) break;
      const root = panel.closest("[data-tabs]");
      if (!root) break;
      const panelKey = panel.id || panel.getAttribute("data-tab-panel") || "";
      if (panelKey) {
        const tab = ownElements(root, '[role="tab"]').find((t) => getTabTargetId(t) === panelKey);
        if (tab) activateTab(root, tab, false);
      }
      cursor = root.parentElement;
    }
  }

  /* ------------------------------------------------------------------------
     3. 1-Click Copy (Auto-inject + [data-copy] + [data-copy-text] + [data-copy-from])
     ------------------------------------------------------------------------ */
  async function writeClipboard(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_) {
        // Fallback to textarea execCommand below.
      }
    }
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.top = "-9999px";
    area.style.opacity = "0";
    area.style.pointerEvents = "none";
    document.body.appendChild(area);
    area.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (_) {
      ok = false;
    }
    document.body.removeChild(area);
    return ok;
  }

  function resolveCopyPayload(btn) {
    const fromSel = btn.getAttribute("data-copy-from");
    if (fromSel) {
      const src =
        document.querySelector(fromSel) ||
        document.getElementById(fromSel.replace(/^#/, ""));
      if (src) return (src.textContent || "").replace(/\n$/, "");
    }
    const explicit = btn.getAttribute("data-copy-text");
    if (explicit !== null && explicit !== "") {
      return explicit.replace(/\n$/, "");
    }
    const card = btn.closest(".code-card");
    if (card) {
      const code = card.querySelector("pre code") || card.querySelector("pre");
      if (code) return (code.textContent || "").replace(/\n$/, "");
    }
    const cmdbox = btn.closest(".hm-install-cmdbox, .hm-cmdpill");
    if (cmdbox) {
      const code = cmdbox.querySelector("[data-tab-cmd-display], code");
      if (code) return (code.textContent || "").replace(/\n$/, "");
    }
    return "";
  }

  function bindCopyButton(btn) {
    if (btn.dataset.copyBound === "1") return;
    btn.dataset.copyBound = "1";
    let timer = null;

    btn.addEventListener("click", async () => {
      const text = resolveCopyPayload(btn);
      if (!text) return;
      const ok = await writeClipboard(text);
      if (!ok) return;

      if (!btn.dataset.origLabel) {
        btn.dataset.origLabel = (btn.textContent || "Copy").trim() || "Copy";
      }
      btn.classList.add("is-copied");
      btn.textContent = "Copied ✓";
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        btn.classList.remove("is-copied");
        btn.textContent = btn.dataset.origLabel || "Copy";
      }, 1800);
    });
  }

  function initCopyButtons() {
    document.querySelectorAll(".code-card .code-header").forEach((header) => {
      if (header.querySelector(".copy-btn, [data-copy], [data-copy-text], [data-copy-from]")) {
        return;
      }
      const btn = document.createElement("button");
      btn.className = "copy-btn";
      btn.type = "button";
      btn.setAttribute("data-copy", "");
      btn.setAttribute("aria-label", "Copy code to clipboard");
      btn.textContent = "Copy";
      header.appendChild(btn);
    });

    document
      .querySelectorAll("[data-copy], [data-copy-text], [data-copy-from]")
      .forEach(bindCopyButton);
  }

  /* ------------------------------------------------------------------------
     4. Docs Right-Hand TOC + Scrollspy
     ------------------------------------------------------------------------ */
  function initDocsToc() {
    const tocList = document.querySelector("[data-toc-list]");
    if (!tocList) return;
    const prose = document.querySelector(".docs-prose");
    if (!prose) return;

    const headings = Array.from(prose.querySelectorAll("h2[id], h3[id]")).filter((h) => h.id);
    if (!headings.length) {
      const aside = tocList.closest(".docs-toc");
      if (aside) aside.hidden = true;
      return;
    }

    tocList.innerHTML = headings
      .map((h) => {
        const isH3 = h.tagName.toLowerCase() === "h3";
        const label = (h.textContent || "").replace(/^\s*#\s*/, "").trim();
        return (
          '<li><a class="toc-link' +
          (isH3 ? " is-h3" : "") +
          '" href="#' +
          escapeHtml(h.id) +
          '">' +
          escapeHtml(label) +
          "</a></li>"
        );
      })
      .join("");

    const links = Array.from(tocList.querySelectorAll("a.toc-link"));
    const items = headings.map((el, i) => ({ id: el.id, el, link: links[i] }));
    let activeId = items[0].id;

    const setActive = (id) => {
      activeId = id;
      items.forEach((item) => {
        const current = item.id === id;
        item.link.classList.toggle("is-active", current);
        if (current) item.link.setAttribute("aria-current", "location");
        else item.link.removeAttribute("aria-current");
      });
    };

    const syncFromScroll = () => {
      const nearBottom =
        window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 32;
      if (nearBottom) {
        setActive(items[items.length - 1].id);
        return;
      }
      const cutoff = 112;
      let current = items[0].id;
      for (const item of items) {
        if (item.el.getBoundingClientRect().top <= cutoff) {
          current = item.id;
        }
      }
      if (current !== activeId) setActive(current);
    };

    if ("IntersectionObserver" in window) {
      const io = new IntersectionObserver(
        () => syncFromScroll(),
        { rootMargin: "-76px 0px -68% 0px", threshold: [0, 1] }
      );
      items.forEach((item) => io.observe(item.el));
    }

    window.addEventListener("scroll", syncFromScroll, { passive: true });
    setActive(activeId);
    syncFromScroll();
  }

  /* ------------------------------------------------------------------------
     5. Mobile Navigation Drawer (Docs Sidebar OR Auto-Built Homepage Drawer)
     ------------------------------------------------------------------------ */
  function buildHomepageMobileDrawer() {
    let drawer = document.getElementById("mobile-nav-drawer");
    if (drawer) return drawer;

    const navLinks = Array.from(document.querySelectorAll(".top-nav a"));
    drawer = document.createElement("aside");
    drawer.id = "mobile-nav-drawer";
    drawer.className = "mobile-nav-drawer";
    drawer.setAttribute("aria-label", "Mobile navigation");

    const linksHtml = navLinks
      .map((a) => {
        const href = a.getAttribute("href") || "#";
        const text = (a.textContent || "").trim();
        const active = a.classList.contains("is-active") ? " is-active" : "";
        const external = a.target === "_blank" ? ' target="_blank" rel="noopener"' : "";
        return '<li><a class="sidebar-link' + active + '" href="' + escapeHtml(href) + '"' + external + ">" + escapeHtml(text) + "</a></li>";
      })
      .join("");

    drawer.innerHTML =
      '<div class="mobile-drawer-head">' +
      '<span class="brand-name"><span class="brand-prefix">[&gt;]</span> HALDIR</span>' +
      '<button type="button" class="icon-btn" data-drawer-close aria-label="Close navigation">&times;</button>' +
      "</div>" +
      '<div class="sidebar-group">' +
      '<div class="sidebar-group-title">Navigation</div>' +
      '<ul class="sidebar-list">' +
      linksHtml +
      "</ul>" +
      "</div>" +
      '<div class="mobile-drawer-actions">' +
      '<button type="button" class="btn-secondary" data-search-open data-drawer-close>Search Docs (⌘K)</button>' +
      "</div>";

    document.body.appendChild(drawer);
    return drawer;
  }

  function initDrawer() {
    const triggers = Array.from(
      document.querySelectorAll("[data-drawer-open], [data-sidebar-toggle], #mobile-menu-btn")
    );
    if (!triggers.length) return;

    let backdrop = document.getElementById("drawer-backdrop");
    if (!backdrop) {
      backdrop = document.createElement("div");
      backdrop.id = "drawer-backdrop";
      backdrop.className = "drawer-backdrop";
      backdrop.setAttribute("aria-hidden", "true");
      document.body.appendChild(backdrop);
    }

    const drawer =
      document.getElementById("docs-sidebar") ||
      document.querySelector(".docs-sidebar") ||
      buildHomepageMobileDrawer();

    const setOpen = (open) => {
      drawer.classList.toggle("is-open", open);
      backdrop.classList.toggle("is-open", open);
      document.body.classList.toggle("is-drawer-open", open);
      triggers.forEach((btn) => btn.setAttribute("aria-expanded", String(open)));
    };

    triggers.forEach((btn) => {
      btn.addEventListener("click", () => setOpen(!drawer.classList.contains("is-open")));
    });

    backdrop.addEventListener("click", () => setOpen(false));
    drawer
      .querySelectorAll("a, [data-drawer-close], [data-sidebar-close], #drawer-close-btn")
      .forEach((el) => {
        el.addEventListener("click", () => setOpen(false));
      });

    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape" && drawer.classList.contains("is-open")) {
        setOpen(false);
      }
    });

    window.addEventListener("resize", () => {
      if (window.innerWidth >= 900 && drawer.classList.contains("is-open")) {
        setOpen(false);
      }
    });
  }

  /* ------------------------------------------------------------------------
     6. Global Search Modal (Cmd+K / Ctrl+K / / / [data-search-open])
     ------------------------------------------------------------------------ */
  function ensureSearchModalDom() {
    let modal = document.getElementById("search-modal");
    if (modal) return modal;

    modal = document.createElement("div");
    modal.id = "search-modal";
    modal.className = "search-modal";
    modal.setAttribute("role", "dialog");
    modal.setAttribute("aria-modal", "true");
    modal.setAttribute("aria-labelledby", "search-modal-label");
    modal.hidden = true;
    modal.innerHTML =
      '<div class="search-dialog">' +
      '<h2 id="search-modal-label" class="sr-only">Search Haldir documentation</h2>' +
      '<div class="search-input-wrap">' +
      '<span class="search-prompt" aria-hidden="true">/</span>' +
      '<input id="search-input" class="search-input" type="search" placeholder="Search docs, proxies, CLI flags, traps, benchmarks..." autocomplete="off" spellcheck="false">' +
      "<kbd>ESC</kbd>" +
      "</div>" +
      '<ul id="search-results" class="search-results" role="listbox" aria-label="Search results"></ul>' +
      '<div class="search-footer">' +
      '<span id="search-count">0 results</span>' +
      '<span class="search-hints"><kbd>↑</kbd><kbd>↓</kbd> move &middot; <kbd>↵</kbd> open &middot; <kbd>esc</kbd> close</span>' +
      "</div>" +
      "</div>";
    document.body.appendChild(modal);
    return modal;
  }

  function loadSearchEntries() {
    const raw = Array.isArray(window.HALDIR_SEARCH_INDEX) ? window.HALDIR_SEARCH_INDEX : [];
    if (raw.length) {
      return raw.map((item) => ({
        path: item.path || "",
        title: item.title || "",
        section: item.section || "Docs",
        keywords: item.keywords || "",
        snippet: item.snippet || "",
        haystack: (
          (item.title || "") +
          " " +
          (item.section || "") +
          " " +
          (item.keywords || "") +
          " " +
          (item.snippet || "")
        ).toLowerCase()
      }));
    }

    // Minimal fallback if search-index.js is not loaded on a page.
    return Array.from(document.querySelectorAll("section[id], h2[id], h3[id]")).map((el) => {
      const title = (el.matches("section") ? el.querySelector("h1, h2")?.textContent : el.textContent) || el.id;
      return {
        path: "#" + el.id,
        title: title.trim(),
        section: "Page",
        keywords: el.id,
        snippet: (el.querySelector("p")?.textContent || "").trim().slice(0, 140),
        haystack: (title + " " + el.id).toLowerCase()
      };
    });
  }

  function initSearch() {
    const modal = ensureSearchModalDom();
    const input = modal.querySelector("#search-input") || modal.querySelector(".search-input");
    const resultsEl = modal.querySelector("#search-results") || modal.querySelector(".search-results");
    const countEl = modal.querySelector("#search-count");
    if (!input || !resultsEl) return;

    let entries = loadSearchEntries();
    let matches = [];
    let activeIdx = 0;
    let lastFocus = null;

    const scoreEntry = (entry, terms) => {
      if (!terms.every((t) => entry.haystack.includes(t))) return -1;
      const titleLow = entry.title.toLowerCase();
      const kwLow = entry.keywords.toLowerCase();
      const secLow = entry.section.toLowerCase();
      let score = 0;
      for (const t of terms) {
        if (titleLow === t) score += 30;
        else if (titleLow.startsWith(t)) score += 20;
        else if (titleLow.includes(t)) score += 12;
        if (kwLow.includes(t)) score += 8;
        if (secLow.includes(t)) score += 5;
        score += 2;
      }
      return score;
    };

    const navigateTo = (entry) => {
      if (!entry) return;
      close();
      const targetUrl = resolveSitePath(entry.path);
      try {
        const resolved = new URL(targetUrl, window.location.href);
        const curPath = window.location.pathname.replace(/index\.html$/, "");
        const dstPath = resolved.pathname.replace(/index\.html$/, "");
        if (resolved.origin === window.location.origin && curPath === dstPath && resolved.hash) {
          const el = document.getElementById(resolved.hash.slice(1));
          if (el) {
            revealParentTab(el);
            revealElementAndAncestors(el);
            history.replaceState(null, "", resolved.hash);
            el.scrollIntoView({ behavior: "smooth", block: "start" });
            return;
          }
        }
      } catch (_) {
        // Fallback to direct navigation.
      }
      window.location.href = targetUrl;
    };

    const setActive = (idx) => {
      if (!matches.length) return;
      activeIdx = (idx + matches.length) % matches.length;
      const items = resultsEl.querySelectorAll(".search-item");
      items.forEach((btn, i) => {
        const isActive = i === activeIdx;
        btn.classList.toggle("is-active", isActive);
        btn.setAttribute("aria-selected", String(isActive));
        if (isActive) btn.scrollIntoView({ block: "nearest" });
      });
    };

    const render = (query) => {
      if (!entries.length) entries = loadSearchEntries();
      const q = (query || "").trim().toLowerCase();
      const terms = q ? q.split(/\s+/).filter(Boolean) : [];

      if (!terms.length) {
        matches = entries.slice(0, 10);
      } else {
        matches = entries
          .map((item) => ({ item, score: scoreEntry(item, terms) }))
          .filter((r) => r.score >= 0)
          .sort((a, b) => b.score - a.score)
          .slice(0, 14)
          .map((r) => r.item);
      }

      activeIdx = 0;
      if (countEl) {
        countEl.textContent =
          matches.length === 1 ? "1 result" : matches.length + " results";
      }

      if (!matches.length) {
        resultsEl.innerHTML =
          '<li class="search-empty">No matching documentation sections, proxies, or CLI commands.</li>';
        return;
      }

      resultsEl.innerHTML = matches
        .map((m, idx) => {
          const activeClass = idx === 0 ? " is-active" : "";
          return (
            '<li role="option" aria-selected="' +
            (idx === 0 ? "true" : "false") +
            '">' +
            '<button type="button" class="search-item' +
            activeClass +
            '" data-search-idx="' +
            idx +
            '">' +
            '<span class="search-item-head">' +
            '<span class="search-item-title">' +
            highlightTerms(m.title, terms) +
            "</span>" +
            '<span class="search-item-section">' +
            escapeHtml(m.section) +
            "</span>" +
            "</span>" +
            '<span class="search-item-snippet">' +
            highlightTerms(m.snippet, terms) +
            "</span>" +
            "</button>" +
            "</li>"
          );
        })
        .join("");

      resultsEl.querySelectorAll("[data-search-idx]").forEach((btn) => {
        const idx = Number(btn.getAttribute("data-search-idx"));
        btn.addEventListener("click", () => navigateTo(matches[idx]));
        btn.addEventListener("mouseenter", () => {
          activeIdx = idx;
          resultsEl.querySelectorAll(".search-item").forEach((b, i) => {
            b.classList.toggle("is-active", i === activeIdx);
          });
        });
      });
    };

    const open = () => {
      if (!modal.hidden) return;
      lastFocus = document.activeElement;
      modal.hidden = false;
      document.body.classList.add("is-modal-open");
      input.value = "";
      render("");
      requestAnimationFrame(() => input.focus());
    };

    const close = () => {
      if (modal.hidden) return;
      modal.hidden = true;
      document.body.classList.remove("is-modal-open");
      if (lastFocus && typeof lastFocus.focus === "function") {
        lastFocus.focus();
      }
    };

    document.addEventListener("click", (ev) => {
      const opener = ev.target && ev.target.closest ? ev.target.closest("[data-search-open]") : null;
      if (opener) {
        ev.preventDefault();
        open();
      }
    });

    modal.addEventListener("click", (ev) => {
      if (ev.target === modal) close();
    });

    input.addEventListener("input", () => render(input.value));
    input.addEventListener("keydown", (ev) => {
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        setActive(activeIdx + 1);
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        setActive(activeIdx - 1);
      } else if (ev.key === "Enter" && matches[activeIdx]) {
        ev.preventDefault();
        navigateTo(matches[activeIdx]);
      } else if (ev.key === "Escape") {
        ev.preventDefault();
        close();
      }
    });

    document.addEventListener("keydown", (ev) => {
      if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k") {
        ev.preventDefault();
        if (modal.hidden) open();
        else close();
        return;
      }
      if (ev.key === "Escape" && !modal.hidden) {
        ev.preventDefault();
        close();
        return;
      }
      if (ev.key === "/" && !ev.metaKey && !ev.ctrlKey && !ev.altKey) {
        if (!isEditableTarget(document.activeElement) && modal.hidden) {
          ev.preventDefault();
          open();
        }
      }
    });

    window.HaldirUI = { openSearch: open, closeSearch: close, setTheme: (t) => applyTheme(t, true) };
  }

  /* ------------------------------------------------------------------------
     7. Interactive Animated Flow Diagram (#architecture)
     ------------------------------------------------------------------------ */
  const FLOW_TRACES = {
    all: {
      badge: "ALL PATHS",
      tone: "",
      text: "GET / \u2192 :9091/_haldir/check (<1ms) \u00b7 Real users get 200 OK; AI agents enter :8080 maze; scanners get dropped."
    },
    human: {
      badge: "200 OK",
      tone: "is-ok",
      text: "GET /pricing \u2192 :9091/_haldir/check (0.98ms) \u2192 200 OK from your app (:3000) \u00b7 Zero friction, 0.00% false positives."
    },
    ai: {
      badge: "TARPIT",
      tone: "is-inv",
      text: "AI obeys hidden HTML comment \u2192 x-haldir-action: tarpit \u2192 endless fake maze (:8080) \u00b7 0 LLM calls, 0 app hits."
    },
    waf: {
      badge: "BLOCK / DROP",
      tone: "is-warn",
      text: "Scanner or WAF alert \u2192 :9090/_haldir/ingest/waf-alert \u2192 tarpitted or dropped at proxy, firewall, or Cloudflare."
    }
  };

  function initFlowDiagram() {
    document.querySelectorAll("[data-flow-diagram]").forEach((card) => {
      const buttons = Array.from(card.querySelectorAll("[data-flow-mode]"));
      const branches = Array.from(card.querySelectorAll("[data-flow-branch]"));
      const badgeEl = card.querySelector("[data-flow-status-badge]");
      const textEl = card.querySelector("[data-flow-status]");
      if (!buttons.length) return;

      const setMode = (mode, moveFocus) => {
        const resolved = Object.prototype.hasOwnProperty.call(FLOW_TRACES, mode) ? mode : "all";
        card.setAttribute("data-flow-active", resolved);

        buttons.forEach((btn) => {
          const active = btn.getAttribute("data-flow-mode") === resolved;
          btn.classList.toggle("is-active", active);
          btn.setAttribute("aria-selected", String(active));
          btn.setAttribute("tabindex", active ? "0" : "-1");
          if (active && moveFocus) btn.focus();
        });

        const info = FLOW_TRACES[resolved];
        if (badgeEl) {
          badgeEl.textContent = info.badge;
          badgeEl.className = "hm-flow-status-badge" + (info.tone ? " " + info.tone : "");
        }
        if (textEl) {
          textEl.textContent = info.text;
        }
      };

      buttons.forEach((btn, idx) => {
        btn.addEventListener("click", () => {
          setMode(btn.getAttribute("data-flow-mode") || "all", false);
        });
        btn.addEventListener("keydown", (ev) => {
          let nextIdx = null;
          if (ev.key === "ArrowRight") nextIdx = (idx + 1) % buttons.length;
          else if (ev.key === "ArrowLeft") nextIdx = (idx - 1 + buttons.length) % buttons.length;
          else if (ev.key === "Home") nextIdx = 0;
          else if (ev.key === "End") nextIdx = buttons.length - 1;
          if (nextIdx !== null) {
            ev.preventDefault();
            setMode(buttons[nextIdx].getAttribute("data-flow-mode") || "all", true);
          }
        });
      });

      branches.forEach((branch) => {
        branch.addEventListener("click", () => {
          const target = branch.getAttribute("data-flow-branch") || "all";
          const current = card.getAttribute("data-flow-active") || "all";
          setMode(current === target ? "all" : target, false);
        });
      });

      setMode(card.getAttribute("data-flow-active") || "all", false);
    });
  }

  /* ------------------------------------------------------------------------
     8. Interactive 5-Template Maze Mini-Preview
     ------------------------------------------------------------------------ */
  function initMazePreview() {
    document.querySelectorAll("[data-maze-preview-root]").forEach((root) => {
      const pills = Array.from(root.querySelectorAll("[data-maze-preview]"));
      const output = root.querySelector("[data-maze-output]");
      if (!pills.length || !output) return;

      const selectPill = (pill, moveFocus) => {
        pills.forEach((btn) => {
          const active = btn === pill;
          btn.classList.toggle("is-active", active);
          btn.setAttribute("aria-selected", String(active));
          btn.setAttribute("tabindex", active ? "0" : "-1");
        });
        const line = pill.getAttribute("data-maze-line");
        if (line) output.textContent = line;
        if (moveFocus) pill.focus();
      };

      pills.forEach((pill, idx) => {
        pill.addEventListener("click", () => selectPill(pill, false));
        pill.addEventListener("keydown", (ev) => {
          let nextIdx = null;
          if (ev.key === "ArrowRight") nextIdx = (idx + 1) % pills.length;
          else if (ev.key === "ArrowLeft") nextIdx = (idx - 1 + pills.length) % pills.length;
          else if (ev.key === "Home") nextIdx = 0;
          else if (ev.key === "End") nextIdx = pills.length - 1;
          if (nextIdx !== null) {
            ev.preventDefault();
            selectPill(pills[nextIdx], true);
          }
        });
      });
    });
  }

  /* ------------------------------------------------------------------------
     9. Subtle Mouse-Tracking Monochrome Spotlight (.hm-bento-card, .hm-proof-item)
     ------------------------------------------------------------------------ */
  function initCardSpotlights() {
    if (window.matchMedia && window.matchMedia("(pointer: coarse)").matches) return;
    document.querySelectorAll(".hm-bento-card, .hm-proof-item").forEach((el) => {
      el.addEventListener("pointermove", (ev) => {
        const rect = el.getBoundingClientRect();
        el.style.setProperty("--mx", (ev.clientX - rect.left).toFixed(1) + "px");
        el.style.setProperty("--my", (ev.clientY - rect.top).toFixed(1) + "px");
      });
    });
  }

  /* ------------------------------------------------------------------------
     10. Progressive Scroll-Settle (.js-ready .hm-reveal -> .is-visible)
     ------------------------------------------------------------------------ */
  function revealElementAndAncestors(el) {
    if (!el) return;
    if (el.classList && el.classList.contains("hm-reveal")) {
      el.classList.add("is-visible");
    }
    const ancestor = el.closest ? el.closest(".hm-reveal") : null;
    if (ancestor) ancestor.classList.add("is-visible");
    if (el.querySelectorAll) {
      el.querySelectorAll(".hm-reveal").forEach((node) => node.classList.add("is-visible"));
    }
  }

  function initScrollReveal() {
    const items = Array.from(document.querySelectorAll(".hm-reveal"));
    if (!items.length) return;

    const reducedMotion = Boolean(
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches
    );
    if (reducedMotion || !("IntersectionObserver" in window)) {
      items.forEach((el) => el.classList.add("is-visible"));
      return;
    }

    const viewportH = window.innerHeight || document.documentElement.clientHeight || 800;
    const pending = [];
    items.forEach((el) => {
      const rect = el.getBoundingClientRect();
      if (rect.top < viewportH * 0.96) {
        el.classList.add("is-visible");
      } else {
        pending.push(el);
      }
    });

    if (!pending.length) return;
    document.documentElement.classList.add("js-ready");

    const io = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            io.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.06, rootMargin: "0px 0px -24px 0px" }
    );
    pending.forEach((el) => io.observe(el));
  }

  /* ------------------------------------------------------------------------
     11. Hash Reveal on Load (Auto-open Tab Containing Target Anchor)
     ------------------------------------------------------------------------ */
  function revealInitialHash() {
    if (!window.location.hash || window.location.hash.length < 2) return;
    const target = document.getElementById(window.location.hash.slice(1));
    if (target) {
      revealParentTab(target);
      revealElementAndAncestors(target);
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    initTabs();
    initCopyButtons();
    initDocsToc();
    initDrawer();
    initSearch();
    initFlowDiagram();
    initMazePreview();
    initCardSpotlights();
    initScrollReveal();
    revealInitialHash();
  });
})();
