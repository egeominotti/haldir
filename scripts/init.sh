#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

MODE="check-only"
for arg in "$@"; do
    case "${arg}" in
        --check-only) MODE="check-only" ;;
        --full) MODE="full" ;;
        -h|--help)
            cat <<'EOF'
Usage: ./scripts/init.sh [--check-only | --full]

Deterministic, non-destructive Haldir session startup & baseline health check.
  --check-only  Fast baseline verification (< 3s): repo state, tools, invariants, feature ledger (default)
  --full        Also runs `cargo check --workspace --all-targets`
EOF
            exit 0
            ;;
        *)
            echo "error: unknown flag '${arg}' (use --check-only or --full)" >&2
            exit 2
            ;;
    esac
done

echo "==> Haldir Harness Bootstrap (${MODE})"
echo "Repo root:   ${REPO_ROOT}"

branch="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)"
obj_fmt="$(git rev-parse --show-object-format 2>/dev/null || echo unknown)"
echo "Git branch:  ${branch} (object-format: ${obj_fmt})"
if [[ "${obj_fmt}" != "sha256" ]]; then
    echo "WARN: expected Git object-format 'sha256', got '${obj_fmt}'" >&2
fi

dirty_count="$(git status --short 2>/dev/null | wc -l | tr -d ' ')"
if [[ "${dirty_count}" == "0" ]]; then
    echo "Git status:  clean"
else
    echo "Git status:  ${dirty_count} modified/untracked path(s)"
fi

echo "==> Checking required tools"
missing_tools=0
for tool in rustc cargo python3; do
    if command -v "${tool}" >/dev/null 2>&1; then
        ver="$("${tool}" --version 2>&1 | head -n 1)"
        echo "  OK  ${tool}: ${ver}"
    else
        echo "  ERR missing required tool: ${tool}" >&2
        missing_tools=$((missing_tools + 1))
    fi
done
if (( missing_tools > 0 )); then
    echo "FAIL: missing ${missing_tools} required tool(s)" >&2
    exit 1
fi

echo "==> Running mechanical agent invariants"
./scripts/check-agent-invariants.sh

echo "==> Feature ledger summary (feature_list.json)"
python3 - "${REPO_ROOT}/feature_list.json" <<'PY'
import json, sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as fh:
    items = json.load(fh)

total = len(items)
passed = sum(1 for item in items if item.get("passes") is True)
pending = [item for item in items if item.get("passes") is not True]
print(f"  Verified features: {passed}/{total} passing")
if pending:
    print("  Remaining (passes: false):")
    for item in pending:
        print(f"    - [{item['id']}] ({item['category']}) {item['description']}")
else:
    print("  All tracked features currently marked passing.")
PY

if [[ "${MODE}" == "full" ]]; then
    echo "==> Running workspace compile check (--all-targets)"
    cargo check --workspace --all-targets
fi

echo ""
echo "Next verification commands:"
echo "  cargo test --workspace --locked"
echo "  ./scripts/verify-all.sh"
