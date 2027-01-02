# `@haldir/beacon`

Ultra-lightweight (`3.48 KB` minified / `1.56 KB` gzip, zero dependencies, zero cookies, zero PII, zero canvas fingerprinting) passive browser micro-sensor for **Haldir** (`[http.beacon]`) and **`@haldir/edge`**.

## What It Detects
- `navigator.webdriver` & non-native prototype overrides
- Playwright / Puppeteer / Selenium / CDP automation markers
- Headless viewport / empty-languages / `HeadlessChrome` anomalies
- Browser-reported `User-Agent` vs HTTP header mismatch (verified server-side)
- Synthetic (`isTrusted === false`) or zero-pointer-movement click bursts
- **Invisible DOM honeypot canaries** (`aria-hidden="true"`, `tabindex="-1"`, off-screen — never touched by humans or screen readers, immediately tripped by AI browser agents and form fillers)

## Drop-In Usage
```html
<script defer src="/_haldir/b/b.js"></script>
```

## Build & Test (Bun)
```bash
bun --cwd packages/haldir-beacon run build
bun --cwd packages/haldir-beacon test
```
