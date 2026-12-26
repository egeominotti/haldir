#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TLA_DIR="${REPO_ROOT}/formal/tla"

# Keep downloaded tooling outside the repository so the working tree stays clean.
EVERYSTATE_VERSION="${HALDIR_EVERYSTATE_VERSION:-v0.4.13}"
TLA_VERSION="${HALDIR_TLA_VERSION:-v1.8.0}"
TLA_PINNED_V1_8_0_SHA256="b6cd3c359d6b9f5ee8af6699fb8e0e87606cbbff644954fbe79fd8f4b68da6f7"
if [[ -n "${HALDIR_TLA_SHA256:-}" ]]; then
    TLA_EXPECTED_SHA256="${HALDIR_TLA_SHA256}"
elif [[ "${TLA_VERSION}" == "v1.8.0" && -z "${HALDIR_TLA_URL:-}" ]]; then
    TLA_EXPECTED_SHA256="${TLA_PINNED_V1_8_0_SHA256}"
else
    TLA_EXPECTED_SHA256=""
fi
TLA_URL="${HALDIR_TLA_URL:-https://github.com/tlaplus/tlaplus/releases/download/${TLA_VERSION}/tla2tools.jar}"
if [[ -n "${XDG_CACHE_HOME:-}" ]]; then
    DEFAULT_CACHE_DIR="${XDG_CACHE_HOME}/haldir/tla"
elif [[ -n "${HOME:-}" ]]; then
    DEFAULT_CACHE_DIR="${HOME}/.cache/haldir/tla"
else
    DEFAULT_CACHE_DIR="${TMPDIR:-/tmp}/haldir-tla-cache-$(id -u)"
fi
CACHE_DIR="${HALDIR_TLA_CACHE:-${DEFAULT_CACHE_DIR}}"
SAFE_TLA_VERSION="${TLA_VERSION//[^A-Za-z0-9._-]/_}"
CACHED_JAR="${CACHE_DIR}/tla2tools-${SAFE_TLA_VERSION}.jar"
SAFE_ES_VERSION="${EVERYSTATE_VERSION//[^A-Za-z0-9._-]/_}"
CACHED_EVERYSTATE="${CACHE_DIR}/everystate-${SAFE_ES_VERSION}"
DOCKER_IMAGE="${HALDIR_TLA_DOCKER_IMAGE:-eclipse-temurin:21-jre}"
TLC_WORKERS="${TLC_WORKERS:-auto}"
REQUESTED_RUNNER="${HALDIR_TLA_RUNNER:-auto}"

if [[ $# -gt 0 ]]; then
    SPECS=("$@")
else
    SPECS=("HaldirSafety" "HaldirRouter" "HaldirOutbox" "HaldirRelease" "HaldirOffense" "HaldirSafetyTrace")
fi

# Note: Passing `-deadlock` *disables* deadlock checking.
# Set HALDIR_TLC_NO_DEADLOCK_CHECK=1 only if you explicitly want to disable it.
TLC_BASE_ARGS=(-workers "${TLC_WORKERS}" -cleanup)
ES_BASE_ARGS=(-workers "${TLC_WORKERS}")
if [[ "${HALDIR_TLC_NO_DEADLOCK_CHECK:-0}" == "1" ]]; then
    TLC_BASE_ARGS+=(-deadlock)
    ES_BASE_ARGS+=(-deadlock)
fi

sha256_file() {
    local file_path="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${file_path}" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "${file_path}" | awk '{print $1}'
    else
        echo "error: neither sha256sum nor shasum found to verify ${file_path}" >&2
        return 1
    fi
}

everystate_asset_and_sha256() {
    local os arch
    os="$(uname -s)"
    arch="$(uname -m)"
    if [[ "${EVERYSTATE_VERSION}" != "v0.4.13" ]]; then
        if [[ -z "${HALDIR_EVERYSTATE_SHA256:-}" ]]; then
            return 1
        fi
    fi
    case "${os}:${arch}" in
        Linux:x86_64)
            ES_ASSET="everystate-linux-x64.tar.gz"
            ES_SHA256="${HALDIR_EVERYSTATE_SHA256:-5eed54097e679e41b8e669b2b701eaf6c9b56167fd51589d611f8330968f9691}"
            ;;
        Linux:aarch64|Linux:arm64)
            ES_ASSET="everystate-linux-arm64.tar.gz"
            ES_SHA256="${HALDIR_EVERYSTATE_SHA256:-932de13ec3686c40b46abca388408d611f9de7dba7a893144565ea3f658e16231}"
            ;;
        Darwin:arm64)
            ES_ASSET="everystate-darwin-arm64.tar.gz"
            ES_SHA256="${HALDIR_EVERYSTATE_SHA256:-007c7ecf51531580a227f0f8521ed36103b04bd64941be615057389d8305fb40}"
            ;;
        Darwin:x86_64)
            ES_ASSET="everystate-darwin-x64.tar.gz"
            ES_SHA256="${HALDIR_EVERYSTATE_SHA256:-e6eea418ad3e926ff9e45f1d95915716656205ae026ac507a4f1b4ed2110d7d9}"
            ;;
        *)
            return 1
            ;;
    esac
    return 0
}

ensure_everystate() {
    if [[ -n "${EVERYSTATE_BIN:-}" && -x "${EVERYSTATE_BIN}" ]]; then
        return 0
    fi
    if command -v everystate >/dev/null 2>&1; then
        EVERYSTATE_BIN="$(command -v everystate)"
        return 0
    fi
    if [[ -x "${CACHED_EVERYSTATE}" ]]; then
        EVERYSTATE_BIN="${CACHED_EVERYSTATE}"
        return 0
    fi
    if ! everystate_asset_and_sha256; then
        return 1
    fi
    mkdir -p "${CACHE_DIR}"
    local url="${HALDIR_EVERYSTATE_URL:-https://github.com/mattzcarey/everystate/releases/download/${EVERYSTATE_VERSION}/${ES_ASSET}}"
    TMP_ES_DIR="$(mktemp -d "${CACHE_DIR}/everystate-${SAFE_ES_VERSION}.XXXXXX")"
    echo "Downloading everystate (${EVERYSTATE_VERSION}, ${ES_ASSET}) to ${CACHED_EVERYSTATE}..." >&2
    if ! curl -fsSL --retry 3 --max-time 120 -o "${TMP_ES_DIR}/${ES_ASSET}" "${url}"; then
        rm -rf "${TMP_ES_DIR}"
        TMP_ES_DIR=""
        return 1
    fi
    local actual
    actual="$(sha256_file "${TMP_ES_DIR}/${ES_ASSET}")"
    if [[ "${actual}" != "${ES_SHA256}" ]]; then
        echo "error: SHA-256 mismatch for ${ES_ASSET} (expected ${ES_SHA256}, got ${actual})" >&2
        rm -rf "${TMP_ES_DIR}"
        TMP_ES_DIR=""
        return 1
    fi
    tar -xzf "${TMP_ES_DIR}/${ES_ASSET}" -C "${TMP_ES_DIR}"
    if [[ ! -f "${TMP_ES_DIR}/everystate" ]]; then
        echo "error: extracted ${ES_ASSET} did not contain 'everystate' binary" >&2
        rm -rf "${TMP_ES_DIR}"
        TMP_ES_DIR=""
        return 1
    fi
    chmod 0755 "${TMP_ES_DIR}/everystate"
    mv "${TMP_ES_DIR}/everystate" "${CACHED_EVERYSTATE}"
    rm -rf "${TMP_ES_DIR}"
    TMP_ES_DIR=""
    EVERYSTATE_BIN="${CACHED_EVERYSTATE}"
    return 0
}

verify_jar_checksum() {
    local jar_path="$1"
    if [[ -z "${TLA_EXPECTED_SHA256}" ]]; then
        if [[ "${HALDIR_TLA_ALLOW_UNVERIFIED:-0}" == "1" ]]; then
            echo "warning: skipping SHA-256 verification for ${jar_path} (HALDIR_TLA_ALLOW_UNVERIFIED=1)" >&2
            return 0
        fi
        echo "error: refusing unverified tla2tools.jar (${TLA_VERSION} from ${TLA_URL})" >&2
        echo "  set HALDIR_TLA_SHA256=<sha256> to verify, or HALDIR_TLA_ALLOW_UNVERIFIED=1 to override" >&2
        return 1
    fi
    local actual
    actual="$(sha256_file "${jar_path}")"
    if [[ "${actual}" != "${TLA_EXPECTED_SHA256}" ]]; then
        echo "error: SHA-256 mismatch for ${jar_path}" >&2
        echo "  expected: ${TLA_EXPECTED_SHA256}" >&2
        echo "  actual:   ${actual}" >&2
        return 1
    fi
}

ensure_tla_jar() {
    local jar_path="${TLA2TOOLS_JAR:-${CACHED_JAR}}"
    if [[ -f "${jar_path}" && -s "${jar_path}" ]]; then
        if [[ -z "${TLA2TOOLS_JAR:-}" ]]; then
            verify_jar_checksum "${jar_path}"
        fi
        JAR_PATH="${jar_path}"
        return 0
    fi

    if [[ -n "${TLA2TOOLS_JAR:-}" ]]; then
        echo "error: TLA2TOOLS_JAR is set to '${TLA2TOOLS_JAR}', but file is missing or empty" >&2
        return 1
    fi

    if [[ -z "${TLA_EXPECTED_SHA256}" && "${HALDIR_TLA_ALLOW_UNVERIFIED:-0}" != "1" ]]; then
        echo "error: refusing unverified download of tla2tools.jar (${TLA_VERSION} from ${TLA_URL})" >&2
        echo "  set HALDIR_TLA_SHA256=<sha256> to verify, or HALDIR_TLA_ALLOW_UNVERIFIED=1 to override" >&2
        return 1
    fi

    mkdir -p "${CACHE_DIR}"
    TMP_JAR="$(mktemp "${CACHE_DIR}/tla2tools-${SAFE_TLA_VERSION}.jar.XXXXXX")"
    echo "Downloading tla2tools.jar (${TLA_VERSION}) to ${CACHED_JAR}..." >&2
    if ! curl -fsSL --retry 3 --max-time 120 -o "${TMP_JAR}" "${TLA_URL}"; then
        rm -f "${TMP_JAR}"
        TMP_JAR=""
        echo "error: failed to download tla2tools.jar from ${TLA_URL}" >&2
        return 1
    fi
    if ! verify_jar_checksum "${TMP_JAR}"; then
        rm -f "${TMP_JAR}"
        TMP_JAR=""
        return 1
    fi
    mv "${TMP_JAR}" "${CACHED_JAR}"
    TMP_JAR=""
    JAR_PATH="${CACHED_JAR}"
}

normalize_spec_name() {
    local raw="$1"
    raw="${raw##*/}"
    raw="${raw%.tla}"
    printf '%s\n' "${raw}"
}

RUNNER=""
EVERYSTATE_BIN="${EVERYSTATE_BIN:-}"
JAR_PATH=""
TMP_META=""
TMP_JAR=""
TMP_ES_DIR=""
TRACE_DIR=""

cleanup() {
    if [[ -n "${TMP_META}" && -d "${TMP_META}" ]]; then
        rm -rf "${TMP_META}"
    fi
    if [[ -n "${TRACE_DIR}" && -d "${TRACE_DIR}" ]]; then
        rm -rf "${TRACE_DIR}"
    fi
    if [[ -n "${TMP_JAR}" && -f "${TMP_JAR}" ]]; then
        rm -f "${TMP_JAR}"
    fi
    if [[ -n "${TMP_ES_DIR}" && -d "${TMP_ES_DIR}" ]]; then
        rm -rf "${TMP_ES_DIR}"
    fi
}
trap cleanup EXIT

case "${REQUESTED_RUNNER}" in
    everystate)
        ensure_everystate || { echo "error: unable to locate or download everystate (${EVERYSTATE_VERSION})" >&2; exit 1; }
        RUNNER="everystate"
        ;;
    tlc)
        command -v tlc >/dev/null 2>&1 || { echo "error: 'tlc' not found on PATH" >&2; exit 1; }
        RUNNER="tlc"
        ;;
    java)
        command -v java >/dev/null 2>&1 && java -version >/dev/null 2>&1 || { echo "error: 'java' not available" >&2; exit 1; }
        RUNNER="java"
        ensure_tla_jar
        ;;
    docker)
        command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 || { echo "error: 'docker' not available" >&2; exit 1; }
        RUNNER="docker"
        ensure_tla_jar
        ;;
    auto)
        if ensure_everystate; then
            RUNNER="everystate"
        elif command -v tlc >/dev/null 2>&1; then
            RUNNER="tlc"
        elif command -v java >/dev/null 2>&1 && java -version >/dev/null 2>&1; then
            RUNNER="java"
            ensure_tla_jar
        elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
            RUNNER="docker"
            ensure_tla_jar
        else
            echo "error: no TLA+ model checker available (everystate, tlc, OpenJDK + java, or Docker)" >&2
            exit 1
        fi
        ;;
    *)
        echo "error: unknown HALDIR_TLA_RUNNER='${REQUESTED_RUNNER}' (expected auto|everystate|tlc|java|docker)" >&2
        exit 1
        ;;
esac

echo "Using TLA+ model checker: ${RUNNER}"

run_tlc() {
    local work_dir="$1"
    local spec_name="$2"
    local cfg_name="${3:-${spec_name}}"
    case "${RUNNER}" in
        everystate)
            (
                cd "${work_dir}"
                "${EVERYSTATE_BIN}" "${ES_BASE_ARGS[@]}" -config "${cfg_name}.cfg" "${spec_name}.tla"
            )
            ;;
        tlc)
            TMP_META="$(mktemp -d "${TMPDIR:-/tmp}/haldir-tlc-meta.XXXXXX")"
            (
                cd "${work_dir}"
                tlc "${TLC_BASE_ARGS[@]}" -metadir "${TMP_META}" -config "${cfg_name}.cfg" "${spec_name}.tla"
            )
            rm -rf "${TMP_META}"
            TMP_META=""
            ;;
        java)
            TMP_META="$(mktemp -d "${TMPDIR:-/tmp}/haldir-tlc-meta.XXXXXX")"
            local -a java_opts=(-XX:+UseParallelGC)
            if [[ -n "${HALDIR_TLC_JAVA_OPTS:-}" ]]; then
                read -r -a java_opts <<< "${HALDIR_TLC_JAVA_OPTS}"
            fi
            (
                cd "${work_dir}"
                java "${java_opts[@]}" -cp "${JAR_PATH}" tlc2.TLC \
                    "${TLC_BASE_ARGS[@]}" -metadir "${TMP_META}" -config "${cfg_name}.cfg" "${spec_name}.tla"
            )
            rm -rf "${TMP_META}"
            TMP_META=""
            ;;
        docker)
            local jar_abs
            local jar_base
            jar_abs="$(cd "$(dirname "${JAR_PATH}")" && pwd)/$(basename "${JAR_PATH}")"
            jar_base="$(basename "${jar_abs}")"
            docker run --rm \
                -v "${work_dir}:/specs:ro" \
                -v "${jar_abs}:/tla/${jar_base}:ro" \
                -w /specs \
                "${DOCKER_IMAGE}" \
                java -XX:+UseParallelGC -cp "/tla/${jar_base}" tlc2.TLC \
                    "${TLC_BASE_ARGS[@]}" -metadir /tmp/tlc-meta -config "${cfg_name}.cfg" "${spec_name}.tla"
            ;;
    esac
}

check_safety_cfg_parity() {
    local tla_dir="$1"
    shift
    local -a role_names=("$@")
    if ! command -v python3 >/dev/null 2>&1; then
        echo "error: python3 is required to verify HaldirSafety.cfg parity" >&2
        exit 1
    fi
    python3 - "${tla_dir}" "${role_names[@]}" <<'PY'
from pathlib import Path
import re
import sys

tla_dir = Path(sys.argv[1])
role_names = sys.argv[2:]
ROLE_SETS = (
    "Allowlist",
    "BenignActors",
    "AiActors",
    "WorkloadActors",
    "ScannerActors",
    "HumanActors",
)
SHARED_CONSTS = ("Modes", "MaxTtl", "PassivePayloadSet", "ActivePayloadSet")
LIST_DIRECTIVES = ("INVARIANT", "PROPERTY")


def parse_cfg(path: Path):
    text = path.read_text(encoding="utf-8")
    # Strip TLC block comments (* ... *) and line comments \* ...
    text = re.sub(r"\(\*.*?\*\)", "", text, flags=re.S)
    lines = []
    for raw in text.splitlines():
        line = raw.split(r"\*", 1)[0].strip()
        if line:
            lines.append(line)

    spec = []
    directives = {k: [] for k in LIST_DIRECTIVES}
    other_directives = []
    consts = {}
    in_consts = False

    for line in lines:
        if line == "CONSTANTS" or line == "CONSTANT":
            in_consts = True
            continue
        if in_consts and "=" in line and not line.startswith(("INVARIANT ", "PROPERTY ", "SPECIFICATION ", "INIT ", "NEXT ", "VIEW ", "SYMMETRY ", "CONSTRAINT ", "ACTION_CONSTRAINT ", "CHECK_DEADLOCK ")):
            key, val = line.split("=", 1)
            key, val = key.strip(), val.strip()
            if key in consts:
                raise ValueError(f"{path.name}: duplicate constant {key}")
            consts[key] = val
            continue
        in_consts = False
        if line.startswith("SPECIFICATION "):
            spec.append(line.split(None, 1)[1].strip())
        elif line.startswith("INVARIANT "):
            directives["INVARIANT"].append(line.split(None, 1)[1].strip())
        elif line.startswith("PROPERTY "):
            directives["PROPERTY"].append(line.split(None, 1)[1].strip())
        else:
            other_directives.append(line)

    return spec, directives, other_directives, consts


def parse_set(val: str, ctx: str):
    if not (val.startswith("{") and val.endswith("}")):
        raise ValueError(f"{ctx}: expected set literal, got {val!r}")
    inner = val[1:-1].strip()
    if not inner:
        return set()
    items = [item.strip() for item in inner.split(",") if item.strip()]
    return set(items)


def fail(msg: str):
    print(f"error: HaldirSafety cfg parity check failed: {msg}", file=sys.stderr)
    sys.exit(1)


try:
    full_path = tla_dir / "HaldirSafety.cfg"
    full_spec, full_dirs, full_other, full_consts = parse_cfg(full_path)
    full_actors = parse_set(full_consts.get("Actors", ""), "HaldirSafety.cfg:Actors")
    full_roles = {
        r: parse_set(full_consts.get(r, ""), f"HaldirSafety.cfg:{r}") for r in ROLE_SETS
    }
    expected_role_keys = {"Actors", *ROLE_SETS, *SHARED_CONSTS}
    extra_full = set(full_consts) - expected_role_keys
    if extra_full:
        fail(f"HaldirSafety.cfg has unverified constant(s): {sorted(extra_full)}")

    seen_actors = {}
    union_roles = {r: set() for r in ROLE_SETS}

    for role in role_names:
        role_cfg = tla_dir / f"HaldirSafety{role}.cfg"
        if not role_cfg.is_file():
            fail(f"missing {role_cfg}")
        spec, dirs, other, consts = parse_cfg(role_cfg)
        if spec != full_spec:
            fail(f"{role_cfg.name}: SPECIFICATION {spec} != HaldirSafety.cfg {full_spec}")
        for key in LIST_DIRECTIVES:
            if dirs[key] != full_dirs[key]:
                fail(f"{role_cfg.name}: {key} {dirs[key]} != HaldirSafety.cfg {full_dirs[key]}")
        if other != full_other:
            fail(f"{role_cfg.name}: extra directives {other} != HaldirSafety.cfg {full_other}")
        if set(consts) != set(full_consts):
            fail(f"{role_cfg.name}: constants {sorted(consts)} != HaldirSafety.cfg {sorted(full_consts)}")
        for key in SHARED_CONSTS:
            if consts[key] != full_consts[key]:
                fail(f"{role_cfg.name}: {key} = {consts[key]!r} != HaldirSafety.cfg {full_consts[key]!r}")

        actors = parse_set(consts["Actors"], f"{role_cfg.name}:Actors")
        for actor in actors:
            if actor in seen_actors:
                fail(f"actor {actor!r} appears in both {seen_actors[actor]} and {role_cfg.name}")
            seen_actors[actor] = role_cfg.name

        role_sets = {r: parse_set(consts[r], f"{role_cfg.name}:{r}") for r in ROLE_SETS}
        for r in ROLE_SETS:
            if not role_sets[r].issubset(actors):
                fail(f"{role_cfg.name}: {r} {sorted(role_sets[r])} not subset of Actors {sorted(actors)}")
            union_roles[r] |= role_sets[r]

        for actor in actors:
            slice_sig = {r for r in ROLE_SETS if actor in role_sets[r]}
            full_sig = {r for r in ROLE_SETS if actor in full_roles[r]}
            if slice_sig != full_sig:
                fail(
                    f"{role_cfg.name}: actor {actor!r} role signature {sorted(slice_sig)} "
                    f"!= HaldirSafety.cfg {sorted(full_sig)}"
                )

    if set(seen_actors) != full_actors:
        fail(
            f"union of role Actors {sorted(seen_actors)} != HaldirSafety.cfg Actors {sorted(full_actors)}"
        )
    for r in ROLE_SETS:
        if union_roles[r] != full_roles[r]:
            fail(
                f"union of role {r} {sorted(union_roles[r])} != HaldirSafety.cfg {r} {sorted(full_roles[r])}"
            )
except ValueError as exc:
    fail(str(exc))
PY
}

for raw_spec in "${SPECS[@]}"; do
    spec_name="$(normalize_spec_name "${raw_spec}")"
    tla_file="${TLA_DIR}/${spec_name}.tla"
    cfg_file="${TLA_DIR}/${spec_name}.cfg"

    if [[ ! -f "${tla_file}" ]]; then
        echo "error: missing TLA+ spec: ${tla_file}" >&2
        exit 1
    fi
    if [[ ! -f "${cfg_file}" ]]; then
        echo "error: missing TLA+ config: ${cfg_file}" >&2
        exit 1
    fi

    if [[ "${spec_name}" == "HaldirSafety" && "${HALDIR_TLA_FULL_SAFETY:-0}" != "1" ]]; then
        # Actors in HaldirSafety.tla are strictly non-interfering (no cross-actor
        # reads/writes, immutable mode/shadow/blocked_ai_sink, write-only
        # last_outcome, decoupled emitted_payloads, pointwise invariants), so
        # verifying each role slice exhaustively avoids the ~1.7B-state joint
        # Cartesian product while preserving full safety & epoch-monotonicity coverage.
        # Set HALDIR_TLA_FULL_SAFETY=1 to invoke monolithic HaldirSafety.cfg directly.
        SAFETY_ROLES=(Benign Allowlist Ai Scanner Human Workload)
        check_safety_cfg_parity "${TLA_DIR}" "${SAFETY_ROLES[@]}"
        for role in "${SAFETY_ROLES[@]}"; do
            role_cfg_name="HaldirSafety${role}"
            role_cfg_file="${TLA_DIR}/${role_cfg_name}.cfg"
            if [[ ! -f "${role_cfg_file}" ]]; then
                echo "error: missing TLA+ config: ${role_cfg_file}" >&2
                exit 1
            fi
            echo "==> Verifying ${spec_name}.tla (config: ${role_cfg_name}.cfg)"
            run_tlc "${TLA_DIR}" "${spec_name}" "${role_cfg_name}"
        done
    elif [[ "${spec_name}" == "HaldirSafetyTrace" ]]; then
        TRACE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/haldir-tla-trace.XXXXXX")"
        echo "==> Exporting Rust execution trace for ${spec_name}.tla"
        (
            cd "${REPO_ROOT}"
            cargo run --quiet -p haldir-sim --example export_tla_trace -- "${TRACE_DIR}/HaldirRustTrace.tla"
        )
        cp "${TLA_DIR}/HaldirSafety.tla" "${TLA_DIR}/HaldirSafetyTrace.tla" "${TLA_DIR}/HaldirSafetyTrace.cfg" "${TRACE_DIR}/"
        echo "==> Verifying ${spec_name}.tla (config: ${spec_name}.cfg)"
        run_tlc "${TRACE_DIR}" "${spec_name}"
        rm -rf "${TRACE_DIR}"
        TRACE_DIR=""
    else
        echo "==> Verifying ${spec_name}.tla (config: ${spec_name}.cfg)"
        run_tlc "${TLA_DIR}" "${spec_name}"
        if [[ "${spec_name}" == "HaldirRouter" ]]; then
            # Without a tier-2 endpoint the router gets a tier-2 limit of zero.
            echo "==> Verifying ${spec_name}.tla (config: ${spec_name}Tier1Only.cfg)"
            run_tlc "${TLA_DIR}" "${spec_name}" "${spec_name}Tier1Only"
        elif [[ "${spec_name}" == "HaldirRelease" ]]; then
            # pf is a driver of this host whose entries have no time limit.
            echo "==> Verifying ${spec_name}.tla (config: ${spec_name}Pf.cfg)"
            run_tlc "${TLA_DIR}" "${spec_name}" "${spec_name}Pf"
        fi
    fi
done

echo "All TLA+ specifications passed formal model checking (${RUNNER})."
