#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CONFIG_PATH="${REPO_ROOT}/.config/mutants.toml"

usage() {
    cat <<'EOF'
Usage: ./scripts/run-mutants.sh [MODE] [-- <extra cargo-mutants args>]

Modes:
  --in-diff [DIFF_FILE]   Mutate only lines touched in DIFF_FILE (or git diff against
                          origin/main when omitted). Default when diff against
                          origin/main is non-empty.
  --file <PATH>           Mutate a specific Rust source file (repeatable).
  --security-core         Mutate all security-critical modules configured in
                          .config/mutants.toml.
  -h, --help              Show this help message.

Examples:
  ./scripts/run-mutants.sh
  ./scripts/run-mutants.sh --in-diff
  ./scripts/run-mutants.sh --file crates/haldir-core/src/tarpit/sanitizer.rs
  ./scripts/run-mutants.sh --security-core -- --no-shuffle
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi

cd "${REPO_ROOT}"

if ! command -v cargo-mutants >/dev/null 2>&1 && ! cargo mutants --version >/dev/null 2>&1; then
    cat >&2 <<'EOF'
ERROR: cargo-mutants is not installed.
Install it with:
  cargo install --locked cargo-mutants
EOF
    exit 1
fi

MODE=""
DIFF_FILE=""
FILES=()
EXTRA_ARGS=()

while (( $# > 0 )); do
    case "$1" in
        --in-diff)
            if [[ -n "${MODE}" && "${MODE}" != "in-diff" ]]; then
                echo "ERROR: conflicting modes (${MODE} and --in-diff)" >&2
                exit 2
            fi
            MODE="in-diff"
            if (( $# >= 2 )) && [[ "$2" != -* ]]; then
                DIFF_FILE="$2"
                shift 2
            else
                shift
            fi
            ;;
        --file)
            if [[ -n "${MODE}" && "${MODE}" != "file" ]]; then
                echo "ERROR: conflicting modes (${MODE} and --file)" >&2
                exit 2
            fi
            if (( $# < 2 )); then
                echo "ERROR: --file requires a path argument" >&2
                exit 2
            fi
            MODE="file"
            FILES+=("$2")
            shift 2
            ;;
        --security-core)
            if [[ -n "${MODE}" && "${MODE}" != "security-core" ]]; then
                echo "ERROR: conflicting modes (${MODE} and --security-core)" >&2
                exit 2
            fi
            MODE="security-core"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            EXTRA_ARGS+=("$@")
            break
            ;;
        *)
            echo "ERROR: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

TMP_DIFF=""
cleanup() {
    if [[ -n "${TMP_DIFF}" && -f "${TMP_DIFF}" ]]; then
        rm -f "${TMP_DIFF}"
    fi
}
trap cleanup EXIT

generate_git_diff() {
    local out_file="$1"
    if git rev-parse --verify --quiet origin/main >/dev/null 2>&1; then
        git diff origin/main -- > "${out_file}"
    elif git rev-parse --verify --quiet HEAD >/dev/null 2>&1; then
        git diff HEAD -- > "${out_file}"
    else
        : > "${out_file}"
    fi
}

if [[ -z "${MODE}" ]]; then
    TMP_DIFF="$(mktemp "${TMPDIR:-/tmp}/haldir-mutants-diff.XXXXXX")"
    generate_git_diff "${TMP_DIFF}"
    if [[ -s "${TMP_DIFF}" ]]; then
        MODE="in-diff"
        DIFF_FILE="${TMP_DIFF}"
        echo "==> Auto-selected --in-diff (non-empty git diff against origin/main)"
    else
        MODE="security-core"
        echo "==> No diff against origin/main; running --security-core"
    fi
fi

CMD=(cargo mutants --config "${CONFIG_PATH}")

case "${MODE}" in
    in-diff)
        if [[ -z "${DIFF_FILE}" ]]; then
            TMP_DIFF="$(mktemp "${TMPDIR:-/tmp}/haldir-mutants-diff.XXXXXX")"
            generate_git_diff "${TMP_DIFF}"
            DIFF_FILE="${TMP_DIFF}"
        elif [[ ! -f "${DIFF_FILE}" ]]; then
            echo "ERROR: diff file not found: ${DIFF_FILE}" >&2
            exit 2
        fi
        if [[ ! -s "${DIFF_FILE}" ]]; then
            echo "No diff content in ${DIFF_FILE}; skipping diff-scoped mutation testing."
            exit 0
        fi
        CMD+=(--in-diff "${DIFF_FILE}")
        ;;
    file)
        for path in "${FILES[@]}"; do
            CMD+=(--file "${path}")
        done
        ;;
    security-core)
        ;;
esac

if (( ${#EXTRA_ARGS[@]} > 0 )); then
    CMD+=("${EXTRA_ARGS[@]}")
fi

echo "==> Running: ${CMD[*]}"
# Not `exec`: the EXIT trap has to remove the temporary diff.
"${CMD[@]}"
