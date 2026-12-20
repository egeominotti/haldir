(() => {
  "use strict";

  const THEME_KEY = "haldir-docs-theme";
  const COPY_ICON =
    '<svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">' +
    '<rect x="5" y="5" width="9" height="9" rx="1.8" stroke="currentColor" stroke-width="1.5"/>' +
    '<path d="M11 3.5V3a1.5 1.5 0 0 0-1.5-1.5H3A1.5 1.5 0 0 0 1.5 3v6.5A1.5 1.5 0 0 0 3 11h.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>' +
    "</svg>";
  const CHECK_ICON =
    '<svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">' +
    '<path d="M3 8.5L6.5 12L13 4.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>' +
    "</svg>";
  const SUN_ICON =
    '<svg width="15" height="15" viewBox="0 0 20 20" fill="none" aria-hidden="true">' +
    '<circle cx="10" cy="10" r="3.6" stroke="currentColor" stroke-width="1.6"/>' +
    '<path d="M10 2v2M10 16v2M2 10h2M16 10h2M4.3 4.3l1.4 1.4M14.3 14.3l1.4 1.4M15.7 4.3l-1.4 1.4M5.7 14.3l-1.4 1.4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>' +
    "</svg>";
  const MOON_ICON =
    '<svg width="15" height="15" viewBox="0 0 20 20" fill="none" aria-hidden="true">' +
    '<path d="M16.2 12.6A6.8 6.8 0 0 1 7.4 3.8a6.8 6.8 0 1 0 8.8 8.8Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>' +
    "</svg>";

  /* ------------------------------------------------------------------------
     1. Theme Persistence (Dark / Light)
     ------------------------------------------------------------------------ */
  function readStoredTheme() {
    try {
      const saved = localStorage.getItem(THEME_KEY);
      if (saved === "light" || saved === "dark") return saved;
    } catch (_) {
      // Ignore storage errors in restricted environments.
    }
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches
      ? "light"
      : "dark";
  }

  function applyTheme(theme, persist) {
    document.documentElement.setAttribute("data-theme", theme);
    if (persist) {
      try {
        localStorage.setItem(THEME_KEY, theme);
      } catch (_) {
        // Ignore storage errors.
      }
    }
    const isLight = theme === "light";
    document.querySelectorAll("[data-theme-toggle]").forEach((btn) => {
      btn.setAttribute("aria-pressed", String(isLight));
      btn.setAttribute("aria-label", isLight ? "Switch to dark theme" : "Switch to light theme");
      btn.setAttribute("title", isLight ? "Switch to dark theme" : "Switch to light theme");
      const iconSlot = btn.querySelector("[data-theme-icon]");
      if (iconSlot) iconSlot.innerHTML = isLight ? MOON_ICON : SUN_ICON;
      const labelSlot = btn.querySelector("[data-theme-label]");
      if (labelSlot) labelSlot.textContent = isLight ? "Dark" : "Light";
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
     2. 1-Click Copy on Every <pre><code> Block
     ------------------------------------------------------------------------ */
  async function writeClipboard(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_) {
        // Fall through to execCommand fallback.
      }
    }
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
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

  function bindCopyButton(btn, codeEl) {
    let resetTimer = null;
    btn.addEventListener("click", async () => {
      const text = (codeEl.textContent || "").replace(/\n$/, "");
      const copied = await writeClipboard(text);
      if (!copied) return;
      btn.classList.add("is-copied");
      btn.innerHTML = `${CHECK_ICON}<span>Copied!</span>`;
      if (resetTimer) clearTimeout(resetTimer);
      resetTimer = setTimeout(() => {
        btn.classList.remove("is-copied");
        btn.innerHTML = `${COPY_ICON}<span>Copy</span>`;
      }, 1600);
    });
  }

  function initCopyButtons() {
    document.querySelectorAll("pre > code").forEach((codeEl) => {
      const pre = codeEl.parentElement;
      if (!pre) return;
      let card = pre.closest(".code-card");
      let btn = card ? card.querySelector(".copy-btn") : null;
      if (!card) {
        card = document.createElement("div");
        card.className = "code-card";
        const header = document.createElement("div");
        header.className = "code-header";
        header.innerHTML = '<span class="code-label"><span class="lang-dot"></span>code</span>';
        pre.parentNode.insertBefore(card, pre);
        card.appendChild(header);
        card.appendChild(pre);
      }
      if (!btn) {
        const header = card.querySelector(".code-header");
        btn = document.createElement("button");
        btn.type = "button";
        btn.className = "copy-btn";
        btn.setAttribute("aria-label", "Copy code to clipboard");
        btn.innerHTML = `${COPY_ICON}<span>Copy</span>`;
        if (header) header.appendChild(btn);
      } else {
        btn.innerHTML = `${COPY_ICON}<span>Copy</span>`;
      }
      bindCopyButton(btn, codeEl);
    });
  }

  /* ------------------------------------------------------------------------
     3. Accessible Tab Switchers (Click + Arrow / Home / End Keys)
     ------------------------------------------------------------------------ */
  function activateTab(container, tabBtn, moveFocus) {
    const tabs = Array.from(container.querySelectorAll('[role="tab"]'));
    const targetId = tabBtn.getAttribute("aria-controls");
    tabs.forEach((btn) => {
      const selected = btn === tabBtn;
      btn.setAttribute("aria-selected", String(selected));
      btn.setAttribute("tabindex", selected ? "0" : "-1");
      const panelId = btn.getAttribute("aria-controls");
      const panel = panelId ? document.getElementById(panelId) : null;
      if (panel) {
        panel.hidden = !selected;
      }
    });
    if (moveFocus) tabBtn.focus();
    return targetId ? document.getElementById(targetId) : null;
  }

  function initTabs() {
    document.querySelectorAll("[data-tabs]").forEach((container) => {
      const tabs = Array.from(container.querySelectorAll('[role="tab"]'));
      if (!tabs.length) return;
      const initial = tabs.find((t) => t.getAttribute("aria-selected") === "true") || tabs[0];
      activateTab(container, initial, false);

      tabs.forEach((tab, idx) => {
        tab.addEventListener("click", () => activateTab(container, tab, false));
        tab.addEventListener("keydown", (ev) => {
          let nextIdx = null;
          if (ev.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
          else if (ev.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
          else if (ev.key === "Home") nextIdx = 0;
          else if (ev.key === "End") nextIdx = tabs.length - 1;
          if (nextIdx !== null) {
            ev.preventDefault();
            activateTab(container, tabs[nextIdx], true);
          }
        });
      });
    });
  }

  function revealParentTab(el) {
    const panel = el.closest('[role="tabpanel"]');
    if (!panel || !panel.id) return;
    const container = panel.closest("[data-tabs]");
    if (!container) return;
    const tabBtn = container.querySelector(`[role="tab"][aria-controls="${panel.id}"]`);
    if (tabBtn) activateTab(container, tabBtn, false);
  }

  /* ------------------------------------------------------------------------
     4. Mobile Sidebar Drawer
     ------------------------------------------------------------------------ */
  function initDrawer() {
    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("drawer-backdrop");
    const openBtn = document.getElementById("mobile-menu-btn");
    const closeBtn = document.getElementById("drawer-close-btn");
    if (!sidebar || !backdrop || !openBtn) return;

    const setOpen = (open) => {
      sidebar.classList.toggle("is-open", open);
      backdrop.classList.toggle("is-open", open);
      openBtn.setAttribute("aria-expanded", String(open));
      document.body.style.overflow = open ? "hidden" : "";
    };

    openBtn.addEventListener("click", () => setOpen(!sidebar.classList.contains("is-open")));
    backdrop.addEventListener("click", () => setOpen(false));
    if (closeBtn) closeBtn.addEventListener("click", () => setOpen(false));

    sidebar.querySelectorAll("a.nav-link").forEach((link) => {
      link.addEventListener("click", () => setOpen(false));
    });

    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape" && sidebar.classList.contains("is-open")) {
        setOpen(false);
      }
    });
  }

  /* ------------------------------------------------------------------------
     5. Scroll-Spy for Left Sidebar Navigation
     ------------------------------------------------------------------------ */
  function initScrollSpy() {
    const navLinks = Array.from(document.querySelectorAll(".sidebar-nav a.nav-link[href^='#']"));
    const targets = navLinks
      .map((link) => {
        const id = link.getAttribute("href").slice(1);
        const el = document.getElementById(id);
        return el ? { id, link, el } : null;
      })
      .filter(Boolean);

    if (!targets.length) return;

    let activeId = targets[0].id;
    const setActive = (id) => {
      activeId = id;
      targets.forEach((t) => {
        const isCurrent = t.id === id;
        t.link.classList.toggle("is-active", isCurrent);
        if (isCurrent) t.link.setAttribute("aria-current", "location");
        else t.link.removeAttribute("aria-current");
      });
    };

    const updateByScroll = () => {
      const nearBottom =
        window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 40;
      if (nearBottom) {
        setActive(targets[targets.length - 1].id);
        return;
      }
      const threshold = 130;
      let current = targets[0].id;
      for (const item of targets) {
        if (item.el.getBoundingClientRect().top <= threshold) {
          current = item.id;
        }
      }
      if (current !== activeId) setActive(current);
    };

    if ("IntersectionObserver" in window) {
      const io = new IntersectionObserver(
        () => updateByScroll(),
        { rootMargin: "-12% 0px -70% 0px", threshold: [0, 1] }
      );
      targets.forEach((t) => io.observe(t.el));
    }

    window.addEventListener("scroll", updateByScroll, { passive: true });
    updateByScroll();
  }

  /* ------------------------------------------------------------------------
     6. Instant Search Modal (/ or Cmd+K / Ctrl+K)
     ------------------------------------------------------------------------ */
  function escapeHtml(str) {
    return str
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function highlightTerms(text, terms) {
    const safe = escapeHtml(text);
    if (!terms.length) return safe;
    const pattern = terms
      .map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
      .join("|");
    return safe.replace(new RegExp(`(${pattern})`, "gi"), "<mark>$1</mark>");
  }

  function buildSearchIndex() {
    const items = [];
    const seen = new Set();

    const addItem = (el, title, section, keywords, snippet) => {
      const key = `${title}::${section}::${snippet.slice(0, 40)}`;
      if (seen.has(key)) return;
      seen.add(key);
      items.push({
        el,
        title: title.trim(),
        section: section.trim(),
        snippet: snippet.trim().replace(/\s+/g, " ").slice(0, 140),
        haystack: `${title} ${section} ${keywords} ${snippet}`.toLowerCase(),
      });
    };

    const sectionTitleFor = (node) => {
      const sec = node.closest("section[data-section-title]");
      return sec ? sec.getAttribute("data-section-title") || "Overview" : "Overview";
    };

    document.querySelectorAll("section[id], h2[id], h3[id], [data-search-title]").forEach((el) => {
      const customTitle = el.getAttribute("data-search-title");
      const title =
        customTitle ||
        (el.matches("section")
          ? (el.querySelector("h1, h2")?.textContent || el.getAttribute("data-section-title") || el.id)
          : el.textContent || "");
      if (!title.trim()) return;
      const section = sectionTitleFor(el);
      const keywords = el.getAttribute("data-search-keywords") || "";
      const textSource = el.matches("section")
        ? (el.querySelector(".section-intro, p")?.textContent || "")
        : (el.textContent || "");
      addItem(el, title, section, keywords, textSource);
    });

    document.querySelectorAll('[role="tabpanel"]').forEach((panel) => {
      const section = sectionTitleFor(panel);
      const container = panel.closest("[data-tabs]");
      const tabBtn = container ? container.querySelector(`[role="tab"][aria-controls="${panel.id}"]`) : null;
      const label = tabBtn ? tabBtn.textContent.trim() : panel.id;
      const codeText = Array.from(panel.querySelectorAll("code"))
        .map((c) => c.textContent)
        .join(" ");
      const metaText = panel.getAttribute("data-search-keywords") || "";
      addItem(panel, label, section, metaText, codeText || panel.textContent || "");
    });

    document.querySelectorAll("tbody tr").forEach((row) => {
      const cells = Array.from(row.querySelectorAll("td"));
      if (cells.length < 2) return;
      const first = cells[0].textContent.trim();
      const rest = cells.slice(1).map((c) => c.textContent.trim()).join(" — ");
      if (!first) return;
      addItem(row, first, sectionTitleFor(row), "", rest);
    });

    return items;
  }

  function initSearch() {
    const modal = document.getElementById("search-modal");
    const input = document.getElementById("search-input");
    const resultsEl = document.getElementById("search-results");
    const countEl = document.getElementById("search-count");
    if (!modal || !input || !resultsEl) return;

    const index = buildSearchIndex();
    let matches = [];
    let selectedIdx = 0;
    let lastFocus = null;

    const render = (query) => {
      const q = query.trim().toLowerCase();
      const terms = q ? q.split(/\s+/).filter(Boolean) : [];
      if (!terms.length) {
        matches = index.slice(0, 10);
      } else {
        matches = index
          .map((item) => {
            if (!terms.every((t) => item.haystack.includes(t))) return null;
            let score = 0;
            const titleLow = item.title.toLowerCase();
            for (const t of terms) {
              if (titleLow === t) score += 20;
              else if (titleLow.startsWith(t)) score += 12;
              else if (titleLow.includes(t)) score += 8;
              else score += 2;
            }
            return { item, score };
          })
          .filter(Boolean)
          .sort((a, b) => b.score - a.score)
          .slice(0, 14)
          .map((entry) => entry.item);
      }

      selectedIdx = 0;
      if (countEl) {
        countEl.textContent = matches.length === 1 ? "1 match" : `${matches.length} matches`;
      }

      if (!matches.length) {
        resultsEl.innerHTML = '<li class="search-empty">No matching sections, flags, or commands.</li>';
        return;
      }

      resultsEl.innerHTML = matches
        .map(
          (m, idx) =>
            `<li><button type="button" class="search-result-btn${idx === 0 ? " is-active" : ""}" data-result-idx="${idx}">` +
            `<span class="search-result-top"><span class="search-result-title">${highlightTerms(m.title, terms)}</span>` +
            `<span class="search-result-sec">${escapeHtml(m.section)}</span></span>` +
            `<span class="search-result-snippet">${highlightTerms(m.snippet, terms)}</span>` +
            "</button></li>"
        )
        .join("");

      resultsEl.querySelectorAll("[data-result-idx]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const idx = Number(btn.getAttribute("data-result-idx"));
          jumpTo(matches[idx]);
        });
      });
    };

    const setActiveResult = (idx) => {
      if (!matches.length) return;
      selectedIdx = (idx + matches.length) % matches.length;
      const btns = resultsEl.querySelectorAll(".search-result-btn");
      btns.forEach((b, i) => {
        const active = i === selectedIdx;
        b.classList.toggle("is-active", active);
        if (active) b.scrollIntoView({ block: "nearest" });
      });
    };

    const open = () => {
      lastFocus = document.activeElement;
      modal.hidden = false;
      document.body.style.overflow = "hidden";
      input.value = "";
      render("");
      requestAnimationFrame(() => input.focus());
    };

    const close = () => {
      if (modal.hidden) return;
      modal.hidden = true;
      document.body.style.overflow = "";
      if (lastFocus && typeof lastFocus.focus === "function") {
        lastFocus.focus();
      }
    };

    const jumpTo = (entry) => {
      if (!entry || !entry.el) return;
      close();
      revealParentTab(entry.el);
      entry.el.scrollIntoView({ behavior: "smooth", block: "center" });
      entry.el.classList.remove("jump-highlight");
      void entry.el.offsetWidth;
      entry.el.classList.add("jump-highlight");
      setTimeout(() => entry.el.classList.remove("jump-highlight"), 1500);
    };

    document.querySelectorAll("[data-search-open]").forEach((btn) => {
      btn.addEventListener("click", open);
    });

    modal.addEventListener("click", (ev) => {
      if (ev.target === modal) close();
    });

    input.addEventListener("input", () => render(input.value));
    input.addEventListener("keydown", (ev) => {
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        setActiveResult(selectedIdx + 1);
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        setActiveResult(selectedIdx - 1);
      } else if (ev.key === "Enter" && matches[selectedIdx]) {
        ev.preventDefault();
        jumpTo(matches[selectedIdx]);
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
      if (ev.key === "/" && !ev.metaKey && !ev.ctrlKey && !ev.altKey) {
        const tag = (document.activeElement && document.activeElement.tagName || "").toLowerCase();
        const editable = document.activeElement && document.activeElement.isContentEditable;
        if (tag !== "input" && tag !== "textarea" && tag !== "select" && !editable) {
          ev.preventDefault();
          open();
        }
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    initCopyButtons();
    initTabs();
    initDrawer();
    initScrollSpy();
    initSearch();
  });
})();
