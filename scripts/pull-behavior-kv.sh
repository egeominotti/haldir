#!/usr/bin/env bash
# Pulls zero-PII compressed Action|Reaction behavioral KV logs and operator hard-benign
# unban hashes from a Haldir fleet (or local directories), builds per-node domain-balanced
# .hds Sentinel datasets + Action|Reaction 32+16 embedding JSONL.GZ files, and writes REPORT.md.
set -euo pipefail

OUT_DIR=""
FLEET_FILE=""
TRAINER="${HALDIR_SENTINEL_TRAIN:-}"
MIN_EVENTS=6
REMOTE_KV_BASE="/var/lib/haldir/behavior.kv.gz"
REMOTE_CONFIG="/etc/haldir/haldir.toml"
NODES=()
LOCAL_NODES=()

usage() {
    cat <<'EOF'
Usage: pull-behavior-kv.sh --out-dir <DIR> [OPTIONS]

Sources (at least one required):
  --node <name|ssh_target|max_windows>      Pull from SSH host (max_windows=0 means unlimited; repeatable)
  --fleet <file>                            File with lines: name|ssh_target|max_windows (# comments allowed)
  --local-node <name|dir|max_windows>       Read local behavior.kv.gz* + optional hard_benign.txt (repeatable)

Options:
  --out-dir <dir>                           Output directory for raw/, datasets/, and REPORT.md (required)
  --trainer <bin>                           Path to haldir-sentinel-train binary
  --min-events <N>                          Minimum events per .hds window (default: 6)
  --remote-kv-base <path>                   Remote KV log path (default: /var/lib/haldir/behavior.kv.gz)
  --remote-config <path>                    Remote haldir.toml path (default: /etc/haldir/haldir.toml)
  -h, --help                                Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out-dir) OUT_DIR="$2"; shift 2 ;;
        --fleet) FLEET_FILE="$2"; shift 2 ;;
        --node) NODES+=("$2"); shift 2 ;;
        --local-node) LOCAL_NODES+=("$2"); shift 2 ;;
        --trainer) TRAINER="$2"; shift 2 ;;
        --min-events) MIN_EVENTS="$2"; shift 2 ;;
        --remote-kv-base) REMOTE_KV_BASE="$2"; shift 2 ;;
        --remote-config) REMOTE_CONFIG="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown option '$1'" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ -n "${FLEET_FILE}" ]]; then
    while IFS= read -r line || [[ -n "${line}" ]]; do
        trimmed="${line%%#*}"
        trimmed="$(printf '%s' "${trimmed}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
        [[ -z "${trimmed}" ]] && continue
        NODES+=("${trimmed}")
    done < "${FLEET_FILE}"
fi

if [[ -z "${OUT_DIR}" || ( ${#NODES[@]} -eq 0 && ${#LOCAL_NODES[@]} -eq 0 ) ]]; then
    echo "error: --out-dir and at least one --node, --fleet, or --local-node are required" >&2
    usage >&2
    exit 2
fi

if [[ -z "${TRAINER}" ]]; then
    if command -v haldir-sentinel-train >/dev/null 2>&1; then
        TRAINER="$(command -v haldir-sentinel-train)"
    elif [[ -x "./target/release/haldir-sentinel-train" ]]; then
        TRAINER="./target/release/haldir-sentinel-train"
    elif [[ -x "./target/debug/haldir-sentinel-train" ]]; then
        TRAINER="./target/debug/haldir-sentinel-train"
    else
        echo "error: haldir-sentinel-train not found (pass --trainer <path> or build it first)" >&2
        exit 1
    fi
fi

mkdir -p "${OUT_DIR}/raw" "${OUT_DIR}/hard_benign" "${OUT_DIR}/datasets"
REPORT="${OUT_DIR}/REPORT.md"
{
    echo "# Haldir Behavioral KV Fleet Dataset Report"
    echo
    echo "| Node | Logs | Hard-Benign Hashes | Max Windows | Summary |"
    echo "| --- | ---: | ---: | ---: | --- |"
} > "${REPORT}"

TRAIN_BENIGN_ARGS=()
TRAIN_ATTACK_ARGS=()

# Order rotated logs oldest-first (.N ... .2 .1, then active base file) so sessions stay whole.
ordered_kv_files() {
    local dir="$1"
    python3 - "${dir}" <<'PY'
import pathlib, re, sys
root = pathlib.Path(sys.argv[1])
files = [p for p in root.iterdir() if p.is_file() and (".kv" in p.name)]
def sort_key(p):
    m = re.search(r'\.(\d+)$', p.name)
    # Rotated numeric suffixes come oldest-first (highest number first); active file comes last.
    return (0, -int(m.group(1)), p.name) if m else (1, 0, p.name)
for p in sorted(files, key=sort_key):
    print(p)
PY
}

process_node() {
    local name="$1"
    local raw_dir="$2"
    local hb_file="$3"
    local max_win="${4:-0}"

    local ds_dir="${OUT_DIR}/datasets/${name}"
    mkdir -p "${ds_dir}"

    local log_args=()
    local log_count=0
    while IFS= read -r f; do
        [[ -z "${f}" ]] && continue
        log_args+=(--log "${f}")
        log_count=$((log_count + 1))
    done < <(ordered_kv_files "${raw_dir}")

    if (( log_count == 0 )); then
        echo "| \`${name}\` | 0 | 0 | ${max_win} | skipped (no .kv/.kv.gz files found) |" >> "${REPORT}"
        return 0
    fi

    local hb_count=0
    local hb_args=()
    if [[ -s "${hb_file}" ]]; then
        hb_count="$(grep -cvE '^[[:space:]]*(#|$)' "${hb_file}" || true)"
        if (( hb_count > 0 )); then
            hb_args+=(--hard-benign-file "${hb_file}")
        fi
    fi

    local cap_args=()
    if [[ "${max_win}" =~ ^[1-9][0-9]*$ ]]; then
        cap_args+=(--max-windows "${max_win}")
    fi

    local benign_hds="${ds_dir}/benign.hds"
    local attacks_hds="${ds_dir}/attacks.hds"
    local emb_gz="${ds_dir}/ar_embeddings.jsonl.gz"

    local cmd=("${TRAINER}" extract-kv)
    for arg in "${log_args[@]}"; do cmd+=("${arg}"); done
    if (( ${#hb_args[@]} > 0 )); then
        for arg in "${hb_args[@]}"; do cmd+=("${arg}"); done
    fi
    if (( ${#cap_args[@]} > 0 )); then
        for arg in "${cap_args[@]}"; do cmd+=("${arg}"); done
    fi
    cmd+=(--min-events "${MIN_EVENTS}" --out-benign "${benign_hds}" --out-attacks "${attacks_hds}" --out-embeddings "${emb_gz}")

    local summary
    summary="$("${cmd[@]}")"

    echo "[${name}] ${summary}"
    echo "| \`${name}\` | ${log_count} | ${hb_count} | ${max_win} | ${summary} |" >> "${REPORT}"
    TRAIN_BENIGN_ARGS+=(--benign "${benign_hds}")
    TRAIN_ATTACK_ARGS+=(--attacks "${attacks_hds}")
}

if (( ${#NODES[@]} > 0 )); then
for spec in "${NODES[@]}"; do
    IFS='|' read -r name ssh_target max_win <<< "${spec}"
    max_win="${max_win:-0}"
    raw_dir="${OUT_DIR}/raw/${name}"
    hb_file="${OUT_DIR}/hard_benign/${name}.txt"
    mkdir -p "${raw_dir}"

    remote_files="$(ssh -n -o BatchMode=yes -o ConnectTimeout=10 "${ssh_target}" \
        "ls -1 '${REMOTE_KV_BASE}'* 2>/dev/null || true")"
    while IFS= read -r rf; do
        [[ -z "${rf}" ]] && continue
        scp -q -o BatchMode=yes -o ConnectTimeout=10 "${ssh_target}:${rf}" "${raw_dir}/"
    done <<< "${remote_files}"

    ssh -n -o BatchMode=yes -o ConnectTimeout=10 "${ssh_target}" \
        "haldir bans hard-benign --config '${REMOTE_CONFIG}' 2>/dev/null || true" > "${hb_file}"

    process_node "${name}" "${raw_dir}" "${hb_file}" "${max_win}"
done
fi

if (( ${#LOCAL_NODES[@]} > 0 )); then
for spec in "${LOCAL_NODES[@]}"; do
    IFS='|' read -r name local_dir max_win <<< "${spec}"
    max_win="${max_win:-0}"
    raw_dir="${OUT_DIR}/raw/${name}"
    hb_file="${OUT_DIR}/hard_benign/${name}.txt"
    mkdir -p "${raw_dir}"

    for f in "${local_dir}"/*.kv "${local_dir}"/*.kv.gz "${local_dir}"/*.kv.gz.*; do
        [[ -f "${f}" ]] && cp "${f}" "${raw_dir}/"
    done
    if [[ -f "${local_dir}/hard_benign.txt" ]]; then
        cp "${local_dir}/hard_benign.txt" "${hb_file}"
    else
        : > "${hb_file}"
    fi

    process_node "${name}" "${raw_dir}" "${hb_file}" "${max_win}"
done
fi

{
    echo
    echo "## Closed-Loop Training Command"
    echo
    echo '```bash'
    printf '%q train' "${TRAINER}"
    if (( ${#TRAIN_BENIGN_ARGS[@]} > 0 )); then
        for arg in "${TRAIN_BENIGN_ARGS[@]}"; do printf ' %q' "${arg}"; done
    fi
    if (( ${#TRAIN_ATTACK_ARGS[@]} > 0 )); then
        for arg in "${TRAIN_ATTACK_ARGS[@]}"; do printf ' %q' "${arg}"; done
    fi
    echo ' --sim /tmp/sim.hds --sk ~/.haldir-sentinel-pki/sentinel-model-mldsa65.sk --out ./sentinel-v5.hmdl'
    echo '```'
} >> "${REPORT}"

echo "Wrote fleet dataset report to ${REPORT}"
