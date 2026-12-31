#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

FAILURES=0

fail() {
    echo "FAIL: $1" >&2
    FAILURES=$((FAILURES + 1))
}

pass() {
    echo "PASS: $1"
}

strip_toml_comments() {
    grep -vnE '^[[:space:]]*#' "$1" || true
}

strip_rust_comments() {
    grep -vnE '^[[:space:]]*//' "$1" || true
}

# Collect all Cargo.toml manifests (root + workspace/excluded crates).
CARGO_TOMLS=()
while IFS= read -r line; do
    CARGO_TOMLS+=("${line}")
done < <(find . -maxdepth 3 -name 'Cargo.toml' -not -path './target/*' | sort)

# 1. Zero Mocks: forbid mockall, mockito, wiremock in any Cargo.toml.
mock_hits=""
for manifest in "${CARGO_TOMLS[@]}"; do
    hits="$(strip_toml_comments "${manifest}" | grep -E '(^|[^A-Za-z0-9_-])(mockall|mockito|wiremock)([^A-Za-z0-9_-]|$)' || true)"
    if [[ -n "${hits}" ]]; then
        mock_hits+="${manifest}:"$'\n'"${hits}"$'\n'
    fi
done
if [[ -n "${mock_hits}" ]]; then
    fail "forbidden mock crate(s) found in Cargo.toml:"$'\n'"${mock_hits}"
else
    pass "zero mock crates (mockall/mockito/wiremock) in Cargo.toml manifests"
fi

# 2. Module size cap: <= 300 lines per crates/**/src/**/*.rs file.
oversized=""
checked_rs=0
while IFS= read -r rs_file; do
    checked_rs=$((checked_rs + 1))
    lines="$(wc -l < "${rs_file}" | tr -d ' ')"
    if (( lines > 300 )); then
        oversized+="  ${rs_file}: ${lines} lines (max 300)"$'\n'
    fi
done < <(find crates -path '*/src/*.rs' -type f | sort)
if [[ -n "${oversized}" ]]; then
    fail "source file(s) exceed 300-line limit:"$'\n'"${oversized}"
else
    pass "all ${checked_rs} Rust source files under crates/**/src/ are <= 300 lines"
fi

# 3. haldir-core pure Sans-IO boundary.
core_dep_hits="$(strip_toml_comments "crates/haldir-core/Cargo.toml" | grep -E '(^|[^A-Za-z0-9_-])(tokio|hyper|reqwest|rusqlite)([^A-Za-z0-9_-]|$)' || true)"
core_io_hits=""
while IFS= read -r rs_file; do
    hits="$(strip_rust_comments "${rs_file}" | grep -E 'SystemTime::now\(|(^|[^A-Za-z0-9_])(thread_rng|OsRng)([^A-Za-z0-9_]|$)' || true)"
    if [[ -n "${hits}" ]]; then
        core_io_hits+="${rs_file}:"$'\n'"${hits}"$'\n'
    fi
done < <(find crates/haldir-core/src -name '*.rs' -type f | sort)
if [[ -n "${core_dep_hits}" || -n "${core_io_hits}" ]]; then
    msg="haldir-core violates Sans-IO purity:"
    [[ -n "${core_dep_hits}" ]] && msg+=$'\n'"  Cargo.toml:"$'\n'"${core_dep_hits}"
    [[ -n "${core_io_hits}" ]] && msg+=$'\n'"${core_io_hits}"
    fail "${msg}"
else
    pass "haldir-core is pure Sans-IO (no tokio/hyper/reqwest/rusqlite/SystemTime::now/thread_rng/OsRng)"
fi

# 4. Compile-time passive boundary: SafeDeceptionPayload( only in sanitizer.rs.
SANITIZER_FILE="crates/haldir-core/src/tarpit/sanitizer.rs"
payload_hits=""
if [[ ! -f "${SANITIZER_FILE}" ]]; then
    payload_hits+="missing ${SANITIZER_FILE}"$'\n'
elif ! grep -qF 'pub struct SafeDeceptionPayload(String);' "${SANITIZER_FILE}"; then
    payload_hits+="${SANITIZER_FILE} must define 'pub struct SafeDeceptionPayload(String);'"$'\n'
fi
while IFS= read -r rs_file; do
    if [[ "${rs_file}" == "${SANITIZER_FILE}" || "${rs_file}" == "./${SANITIZER_FILE}" ]]; then
        continue
    fi
    hits="$(strip_rust_comments "${rs_file}" | grep -F 'SafeDeceptionPayload(' || true)"
    if [[ -n "${hits}" ]]; then
        payload_hits+="${rs_file}:"$'\n'"${hits}"$'\n'
    fi
done < <(find crates -path '*/src/*.rs' -type f | sort)
if [[ -n "${payload_hits}" ]]; then
    fail "SafeDeceptionPayload constructor boundary violated:"$'\n'"${payload_hits}"
else
    pass "SafeDeceptionPayload( is restricted exclusively to ${SANITIZER_FILE}"
fi

# 5. Panic-free userspace lints + workspace unsafe_code = "forbid".
lint_missing=""
if ! grep -qE '^[[:space:]]*unsafe_code[[:space:]]*=[[:space:]]*"forbid"[[:space:]]*$' Cargo.toml; then
    lint_missing+="  Cargo.toml: missing unsafe_code = \"forbid\""$'\n'
fi
LINT_TARGETS=()
while IFS= read -r entry_rs; do
    LINT_TARGETS+=("${entry_rs}")
done < <(find crates -maxdepth 3 \( -path '*/src/lib.rs' -o -path '*/src/main.rs' \) ! -path 'crates/haldir-ebpf/*' -type f | sort)
if (( ${#LINT_TARGETS[@]} == 0 )); then
    lint_missing+="  no userspace crate entrypoints discovered under crates/"$'\n'
fi
for target in "${LINT_TARGETS[@]}"; do
    if ! grep -qF 'deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)' "${target}"; then
        lint_missing+="  ${target}: missing deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)"$'\n'
    fi
done
if [[ -n "${lint_missing}" ]]; then
    fail "required safety lints missing:"$'\n'"${lint_missing}"
else
    pass "unsafe_code = \"forbid\" and deny(unwrap_used, expect_used, panic) present across all ${#LINT_TARGETS[@]} userspace entrypoints"
fi

# 6. No sibling adapter coupling between haldir-http and haldir-ssh.
sibling_hits=""
http_to_ssh="$(strip_toml_comments "crates/haldir-http/Cargo.toml" | grep -E '(^|[^A-Za-z0-9_-])haldir-ssh([^A-Za-z0-9_-]|$)' || true)"
ssh_to_http="$(strip_toml_comments "crates/haldir-ssh/Cargo.toml" | grep -E '(^|[^A-Za-z0-9_-])haldir-http([^A-Za-z0-9_-]|$)' || true)"
[[ -n "${http_to_ssh}" ]] && sibling_hits+="  crates/haldir-http/Cargo.toml -> haldir-ssh:"$'\n'"${http_to_ssh}"$'\n'
[[ -n "${ssh_to_http}" ]] && sibling_hits+="  crates/haldir-ssh/Cargo.toml -> haldir-http:"$'\n'"${ssh_to_http}"$'\n'
if [[ -n "${sibling_hits}" ]]; then
    fail "sibling adapter coupling detected:"$'\n'"${sibling_hits}"
else
    pass "no sibling adapter coupling (haldir-http <-> haldir-ssh)"
fi

# 7. NIST PQ-Crypto policy: forbid enabling ring dependencies/features in Cargo.toml.
RING_RE='^[0-9]+:[[:space:]]*ring[[:space:]]*=|^[0-9]+:[[:space:]]*\[([^]]*\.)?ring(\.[^]]*)?\]|['"'"'"]([^'"'"'"]*[-_])?ring([-_][^'"'"'"]*)?['"'"'"]'
ring_hits=""
for manifest in "${CARGO_TOMLS[@]}"; do
    hits="$(strip_toml_comments "${manifest}" | grep -E "${RING_RE}" || true)"
    if [[ -n "${hits}" ]]; then
        ring_hits+="${manifest}:"$'\n'"${hits}"$'\n'
    fi
done
if [[ -n "${ring_hits}" ]]; then
    fail "forbidden 'ring' crypto dependency/feature found (use aws-lc-rs):"$'\n'"${ring_hits}"
else
    pass "no 'ring' dependency or feature enabled in any Cargo.toml"
fi

# 8. Harness Engineering system-of-record files & feature_list.json schema integrity.
HARNESS_FILES=(
    "ARCHITECTURE.md"
    "AGENTS.md"
    "CLAUDE.md"
    "scripts/init.sh"
    "feature_list.json"
    "claude-progress.md"
    "docs/SECURITY.md"
    "docs/RELIABILITY.md"
    "docs/QUALITY_SCORE.md"
    "docs/PLANS.md"
    "docs/design-docs/index.md"
    "docs/design-docs/core-beliefs.md"
    "docs/product-specs/index.md"
)
harness_errors=""
for hf in "${HARNESS_FILES[@]}"; do
    if [[ ! -f "${hf}" ]]; then
        harness_errors+="  missing required Harness file: ${hf}"$'\n'
    fi
done
if [[ -f "scripts/init.sh" && ! -x "scripts/init.sh" ]]; then
    harness_errors+="  scripts/init.sh must be executable (chmod +x scripts/init.sh)"$'\n'
fi
if [[ -f "feature_list.json" ]]; then
    if ! command -v python3 >/dev/null 2>&1; then
        harness_errors+="  python3 is required to validate feature_list.json"$'\n'
    else
        fl_err="$(python3 - "feature_list.json" 2>&1 <<'PY' || true
import json, sys

path = sys.argv[1]
try:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
except Exception as exc:
    print(f"invalid JSON in {path}: {exc}")
    sys.exit(0)

if not isinstance(data, list) or len(data) == 0:
    print(f"{path} must be a non-empty JSON array")
    sys.exit(0)

seen_ids = set()
errors = []
for idx, entry in enumerate(data):
    if not isinstance(entry, dict):
        errors.append(f"entry[{idx}] must be an object")
        continue
    for field in ("id", "category", "description"):
        val = entry.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"entry[{idx}].{field} must be a non-empty string")
    fid = entry.get("id")
    if isinstance(fid, str) and fid.strip():
        if fid in seen_ids:
            errors.append(f"duplicate feature id '{fid}'")
        seen_ids.add(fid)
    ver = entry.get("verification")
    if (
        not isinstance(ver, list)
        or len(ver) == 0
        or any(not isinstance(step, str) or not step.strip() for step in ver)
    ):
        errors.append(f"entry[{idx}].verification must be a non-empty list of strings")
    if not isinstance(entry.get("passes"), bool):
        errors.append(f"entry[{idx}].passes must be a boolean")

if errors:
    print("; ".join(errors))
PY
)"
        if [[ -n "${fl_err}" ]]; then
            harness_errors+="  feature_list.json schema error: ${fl_err}"$'\n'
        fi
    fi
fi
if [[ -n "${harness_errors}" ]]; then
    fail "Harness Engineering system-of-record check failed:"$'\n'"${harness_errors}"
else
    pass "Harness Engineering system-of-record files (${#HARNESS_FILES[@]}) and feature_list.json schema valid"
fi

if (( FAILURES > 0 )); then
    echo "Agent invariant checks FAILED (${FAILURES} violation group(s))." >&2
    exit 1
fi

echo "All 8 agent invariant checks PASSED."
