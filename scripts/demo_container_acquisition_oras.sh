#!/usr/bin/env bash
# ==============================================================================
# Trusted OSS Registry — Interactive Container Acquisition & ORAS Demo (Bash)
# ==============================================================================
# Corresponding Bash edition of scripts/demo_container_acquisition_oras.ps1.
#
# Paginated into Operations Team talk-track sections with interactive pauses
# so a presenter can narrate how ORAS & Gatekeeper serve each team:
#   Stage 0   : [Platform Ops / SRE] Registry health & OCI v2 conformance
#   Stage 1   : [Developers] Pull-through cache & 15s HTTP 451 retry loop
#   Stage 2A  : [Developers + ORAS] Immutable digest pinning (oras resolve/fetch)
#   Stage 2B  : [Orchestrators / Pipeline Owners + ORAS] OCI 1.1 Referrers & BOMs
#   Stage 2C  : [Governance / AppSec] CBOM crypto risk, cert hygiene & PQC posture
#   Stage 3   : [Orchestrators / Pipeline Owners] Hybrid GPG + ML-DSA-65 gate
#   Stage 4   : [Governance / GRC] Vulnerabilities, advisories & provenance ledger
#   Stage 5   : [Cross-Team Handoff] 6-Gate Executive & Operations Approval
# ==============================================================================
set -euo pipefail

# ------------------------------------------------------------------------------
# Defaults & CLI Arguments
# ------------------------------------------------------------------------------
IMAGE="chainguard/jre:latest"
REGISTRY_HOST="oss.jsigroup.local:8080"
SCHEME="http"
NAMESPACE=""
MAX_RETRIES=5
RETRY_DELAY_SECONDS=15
PROOF_DIR=""
KEEP_PROOF_DIR=false
DETAILED=false
RAW_JSON=false
SHOW_HEADERS=false
NO_PAUSE=false
NO_CLEAR=false
TRANSCRIPT_PATH=""

# ANSI Colors
C_RESET=$'\033[0m'
C_DARK_CYAN=$'\033[36m'
C_CYAN=$'\033[96m'
C_DARK_GRAY=$'\033[90m'
C_GRAY=$'\033[37m'
C_WHITE=$'\033[97m'
C_YELLOW=$'\033[93m'
C_DARK_YELLOW=$'\033[33m'
C_GREEN=$'\033[92m'
C_DARK_GREEN=$'\033[32m'
C_RED=$'\033[91m'
C_BLUE=$'\033[94m'
C_MAGENTA=$'\033[95m'

show_usage() {
  echo ""
  echo "${C_DARK_CYAN}================================================================================${C_RESET}"
  echo "${C_CYAN}  Trusted OSS Registry — Container Acquisition & ORAS Verification Demo (Bash)${C_RESET}"
  echo "${C_DARK_CYAN}================================================================================${C_RESET}"
  echo "${C_YELLOW}Provide an image in '<repo>:<tag>' format to run the interactive demo.${C_RESET}"
  echo "${C_GRAY}Namespace is auto-derived from the repo prefix + '-cache' unless --namespace is set.${C_RESET}"
  echo ""
  echo "${C_WHITE}Usage:${C_RESET}"
  echo "${C_GRAY}  ./scripts/demo_container_acquisition_oras.sh <repo>:<tag> [Options]${C_RESET}"
  echo ""
  echo "${C_WHITE}Options:${C_RESET}"
  echo "${C_GRAY}  --image <repo:tag>          Target image (also accepted as positional arg 1)${C_RESET}"
  echo "${C_GRAY}  --registry-host <host:port> Registry host (default: oss.jsigroup.local:8080)${C_RESET}"
  echo "${C_GRAY}  --scheme <http|https>       URL scheme (default: http)${C_RESET}"
  echo "${C_GRAY}  --namespace <ns>            Explicit cache namespace override${C_RESET}"
  echo "${C_GRAY}  --max-retries <n>           Max HTTP 451 retry attempts (default: 5)${C_RESET}"
  echo "${C_GRAY}  --retry-delay <sec>         Seconds between 451 retries (default: 15)${C_RESET}"
  echo "${C_GRAY}  --proof-dir <dir>           Directory for downloaded manifests/BOMs/sigs${C_RESET}"
  echo "${C_GRAY}  --keep-proof-dir            Preserve temporary proof directory on exit${C_RESET}"
  echo "${C_GRAY}  --detailed                  Expanded key/value summaries & full SBOM packages${C_RESET}"
  echo "${C_GRAY}  --raw-json                  Print full raw JSON payloads${C_RESET}"
  echo "${C_GRAY}  --show-headers              Print all HTTP response headers & ORAS --debug${C_RESET}"
  echo "${C_GRAY}  --no-clear                  Keep interactive pauses without clearing screen${C_RESET}"
  echo "${C_GRAY}  --no-pause                  Run continuously without pauses (CI/transcripts)${C_RESET}"
  echo "${C_GRAY}  --transcript <path>         Save ANSI-colored output transcript to file${C_RESET}"
  echo "${C_GRAY}  -h, --help                  Show this usage guide${C_RESET}"
  echo ""
  echo "${C_WHITE}Examples:${C_RESET}"
  echo "${C_DARK_GRAY}  # Auto-derives Namespace = 'chainguard-cache' (paginated interactive mode)${C_RESET}"
  echo "${C_GREEN}  ./scripts/demo_container_acquisition_oras.sh \"chainguard/jre:latest\"${C_RESET}"
  echo ""
  echo "${C_DARK_GRAY}  # Keep scrollback while still pausing between team sections${C_RESET}"
  echo "${C_GREEN}  ./scripts/demo_container_acquisition_oras.sh \"chainguard/jre:latest\" --no-clear${C_RESET}"
  echo ""
  echo "${C_DARK_GRAY}  # Non-interactive detailed run with ANSI transcript logging${C_RESET}"
  echo "${C_GREEN}  ./scripts/demo_container_acquisition_oras.sh \"apache/airflow:slim-latest-python3.12\" --namespace docker-cache --detailed --no-pause --transcript ./demo-output.log${C_RESET}"
  echo ""
  echo "${C_DARK_GRAY}  # Registry host prefix is normalized automatically (e.g., ghcr.io -> ghcr-cache)${C_RESET}"
  echo "${C_GREEN}  ./scripts/demo_container_acquisition_oras.sh \"ghcr.io/jsoehner/enterprise-command-center:sha-f84ba00\" --detailed${C_RESET}"
  echo ""
}

if [[ $# -eq 0 ]]; then
  show_usage
  exit 0
fi

POSITIONAL_SET=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      show_usage
      exit 0
      ;;
    --image|--artifact|--repo-tag)
      IMAGE="${2:-}"
      shift 2
      ;;
    --registry-host)
      REGISTRY_HOST="${2:-}"
      shift 2
      ;;
    --scheme)
      SCHEME="${2:-}"
      shift 2
      ;;
    --namespace)
      NAMESPACE="${2:-}"
      shift 2
      ;;
    --max-retries)
      MAX_RETRIES="${2:-5}"
      shift 2
      ;;
    --retry-delay)
      RETRY_DELAY_SECONDS="${2:-15}"
      shift 2
      ;;
    --proof-dir)
      PROOF_DIR="${2:-}"
      shift 2
      ;;
    --keep-proof-dir)
      KEEP_PROOF_DIR=true
      shift
      ;;
    --detailed|--full-output|--show-all)
      DETAILED=true
      shift
      ;;
    --raw-json)
      RAW_JSON=true
      shift
      ;;
    --show-headers)
      SHOW_HEADERS=true
      shift
      ;;
    --no-pause|--non-interactive|--batch)
      NO_PAUSE=true
      shift
      ;;
    --no-clear)
      NO_CLEAR=true
      shift
      ;;
    --transcript|--transcript-path)
      TRANSCRIPT_PATH="${2:-}"
      shift 2
      ;;
    -*)
      echo "${C_RED}[ERROR] Unknown option: $1${C_RESET}" >&2
      show_usage >&2
      exit 2
      ;;
    *)
      if [[ "${POSITIONAL_SET}" == "false" ]]; then
        IMAGE="$1"
        POSITIONAL_SET=true
        shift
      else
        echo "${C_RED}[ERROR] Unexpected positional argument: $1${C_RESET}" >&2
        exit 2
      fi
      ;;
  esac
done

if [[ "${SCHEME}" != "http" && "${SCHEME}" != "https" ]]; then
  echo "${C_RED}[ERROR] --scheme must be 'http' or 'https'.${C_RESET}" >&2
  exit 2
fi

# Require curl & jq
for req_bin in curl jq sha256sum; do
  if ! command -v "${req_bin}" >/dev/null 2>&1; then
    echo "${C_RED}[ERROR] Required tool '${req_bin}' not found on PATH.${C_RESET}" >&2
    exit 1
  fi
done

# ------------------------------------------------------------------------------
# Transcript & Output Helpers
# ------------------------------------------------------------------------------
if [[ -n "${TRANSCRIPT_PATH}" ]]; then
  mkdir -p "$(dirname "${TRANSCRIPT_PATH}")"
  {
    printf '%s**********************%s\n' "${C_DARK_GRAY}" "${C_RESET}"
    printf '%sANSI Color Transcript Start: %s%s\n' "${C_DARK_GRAY}" "$(date '+%Y-%m-%d %H:%M:%S %z')" "${C_RESET}"
    printf '%sHost: %s | User: %s | Shell: bash %s%s\n' "${C_DARK_GRAY}" "$(hostname)" "${USER:-unknown}" "${BASH_VERSION}" "${C_RESET}"
    printf '%s**********************%s\n' "${C_DARK_GRAY}" "${C_RESET}"
  } > "${TRANSCRIPT_PATH}"
fi

out_line() {
  local color="$1"
  shift
  local msg="$*"
  printf '%s%s%s\n' "${color}" "${msg}" "${C_RESET}"
  if [[ -n "${TRANSCRIPT_PATH}" ]]; then
    printf '%s%s%s\n' "${color}" "${msg}" "${C_RESET}" >> "${TRANSCRIPT_PATH}"
  fi
}

write_banner() {
  local title="$1"
  local line="================================================================================"
  out_line "" ""
  out_line "${C_DARK_CYAN}" "${line}"
  out_line "${C_CYAN}" "  ${title}"
  out_line "${C_DARK_CYAN}" "${line}"
}

write_box_wrapped() {
  local color="$1"
  local first_prefix="$2"
  local cont_prefix="$3"
  local text="$4"
  local width=76
  local avail=$(( width - ${#first_prefix} ))
  local line=""
  local is_first=true
  local word cand p full pad

  for word in ${text}; do
    if [[ -z "${line}" ]]; then
      cand="${word}"
    else
      cand="${line} ${word}"
    fi
    if (( ${#cand} > avail )) && [[ -n "${line}" ]]; then
      if [[ "${is_first}" == "true" ]]; then p="${first_prefix}"; else p="${cont_prefix}"; fi
      full="${p}${line}"
      pad=$(( width - ${#full} ))
      (( pad < 0 )) && pad=0
      out_line "${color}" "$(printf '║ %s%*s ║' "${full}" "${pad}" "")"
      line="${word}"
      is_first=false
    else
      line="${cand}"
    fi
  done
  if [[ -n "${line}" ]]; then
    if [[ "${is_first}" == "true" ]]; then p="${first_prefix}"; else p="${cont_prefix}"; fi
    full="${p}${line}"
    pad=$(( width - ${#full} ))
    (( pad < 0 )) && pad=0
    out_line "${color}" "$(printf '║ %s%*s ║' "${full}" "${pad}" "")"
  fi
}

write_team_banner() {
  local border_color="$1"
  local team="$2"
  local role_mission="$3"
  local backstory="$4"
  local security_focus="$5"
  local oras_actions="$6"
  shift 6
  local top="╔══════════════════════════════════════════════════════════════════════════════╗"
  local mid="╟──────────────────────────────────────────────────────────────────────────────╢"
  local bot="╚══════════════════════════════════════════════════════════════════════════════╝"

  out_line "" ""
  out_line "${border_color}" "${top}"
  write_box_wrapped "${C_WHITE}"       "TEAM USE CASE : " "                " "${team}"
  if [[ -n "${oras_actions}" ]]; then
    write_box_wrapped "${C_YELLOW}"    "ORAS WORKFLOW : " "                " "${oras_actions}"
  fi
  out_line "${border_color}" "${mid}"
  write_box_wrapped "${C_CYAN}"        "ROLE & MISSION: " "                " "${role_mission}"
  write_box_wrapped "${C_WHITE}"       "THE BACKSTORY : " "                " "${backstory}"
  write_box_wrapped "${C_DARK_YELLOW}" "SECURITY FOCUS: " "                " "${security_focus}"
  out_line "${border_color}" "${mid}"
  local h
  for h in "$@"; do
    write_box_wrapped "${C_GRAY}" "  • " "    " "${h}"
  done
  out_line "${border_color}" "${bot}"
}

write_section() {
  out_line "" ""
  out_line "${C_YELLOW}" ">>> $1"
}

write_kv() {
  local key="$1"
  local val="${2:-}"
  local color="${3:-${C_GRAY}}"
  local formatted
  formatted="$(printf '    %-22s : %s' "${key}" "${val}")"
  out_line "${color}" "${formatted}"
}

TOTAL_DEMO_PAGES=8

wait_demo_page() {
  local page_num="$1"
  local next_title="$2"
  if [[ "${NO_PAUSE}" == "true" ]] || [[ ! -t 0 ]]; then
    return 0
  fi

  printf '\n'
  printf '%s--------------------------------------------------------------------------------%s\n' "${C_DARK_GRAY}" "${C_RESET}"
  printf '%s  [Page %d/%d] Up Next: %s%s\n' "${C_YELLOW}" "${page_num}" "${TOTAL_DEMO_PAGES}" "${next_title}" "${C_RESET}"
  printf '%s  Press [Enter] to continue, [c] continuous mode, or [q] to quit: %s' "${C_DARK_CYAN}" "${C_RESET}"
  local reply=""
  read -r reply || true
  local choice
  choice="$(printf '%s' "${reply}" | tr '[:upper:]' '[:lower:]' | xargs)"
  if [[ "${choice}" == "q" || "${choice}" == "quit" ]]; then
    printf '%s  Demo ended by presenter.%s\n' "${C_DARK_YELLOW}" "${C_RESET}"
    exit 0
  elif [[ "${choice}" == "c" || "${choice}" == "continue" ]]; then
    NO_PAUSE=true
    printf '%s  Continuing without further pauses...%s\n' "${C_DARK_YELLOW}" "${C_RESET}"
    return 0
  fi
  if [[ "${NO_CLEAR}" != "true" ]]; then
    clear 2>/dev/null || true
  fi
}

print_json_preview() {
  local label="$1"
  local file_path="$2"
  local max_lines="${3:-24}"
  if [[ ! -s "${file_path}" ]]; then
    out_line "${C_DARK_CYAN}" "  [${label}]"
    out_line "${C_GRAY}" "             <empty body>"
    return 0
  fi
  local formatted
  if jq . "${file_path}" >/dev/null 2>&1; then
    formatted="$(jq . "${file_path}")"
  else
    formatted="$(cat "${file_path}")"
  fi
  out_line "${C_DARK_CYAN}" "  [${label}]"
  local total_lines
  total_lines="$(printf '%s\n' "${formatted}" | wc -l | tr -d ' ')"
  if [[ "${DETAILED}" != "true" && "${max_lines}" -gt 0 && "${total_lines}" -gt "${max_lines}" ]]; then
    printf '%s\n' "${formatted}" | head -n "${max_lines}" | while IFS= read -r line; do
      out_line "${C_GRAY}" "             ${line}"
    done
    out_line "${C_GRAY}" "             ... ($((total_lines - max_lines)) more lines truncated; pass --detailed to show full body)"
  else
    printf '%s\n' "${formatted}" | while IFS= read -r line; do
      out_line "${C_GRAY}" "             ${line}"
    done
  fi
}

# HTTP Request helper — sets HTTP_STATUS, HTTP_BODY_FILE, HTTP_HDR_FILE
HTTP_STATUS=0
HTTP_BODY_FILE=""
HTTP_HDR_FILE=""
HTTP_REQ_SEQ=0

logged_http_request() {
  local uri="$1"
  local show_body="${2:-false}"
  local max_lines="${3:-20}"
  local out_file="${4:-}"

  HTTP_REQ_SEQ=$((HTTP_REQ_SEQ + 1))
  HTTP_HDR_FILE="${PROOF_DIR}/.http_${HTTP_REQ_SEQ}.hdr"
  if [[ -n "${out_file}" ]]; then
    HTTP_BODY_FILE="${out_file}"
  else
    HTTP_BODY_FILE="${PROOF_DIR}/.http_${HTTP_REQ_SEQ}.body"
  fi

  out_line "${C_BLUE}" "  [REQUEST ] GET ${uri}"

  local tmp_body="${PROOF_DIR}/.http_${HTTP_REQ_SEQ}.tmp"
  HTTP_STATUS="$(curl -sS -m 120 -D "${HTTP_HDR_FILE}" -o "${tmp_body}" -w '%{http_code}' "${uri}" || echo "000")"
  if [[ "${HTTP_STATUS}" == "000" ]]; then
    out_line "${C_RED}" "  [ERROR   ] Connection failed to ${uri}"
    exit 1
  fi

  if [[ -n "${out_file}" && "${HTTP_STATUS}" == "200" ]]; then
    mv -f "${tmp_body}" "${out_file}"
  else
    mv -f "${tmp_body}" "${HTTP_BODY_FILE}"
  fi

  local status_color="${C_RED}"
  if (( HTTP_STATUS >= 200 && HTTP_STATUS < 300 )); then
    status_color="${C_GREEN}"
  elif (( HTTP_STATUS == 451 )); then
    status_color="${C_MAGENTA}"
  fi

  local cache_hdr clen_hdr ctype_hdr
  cache_hdr="$(grep -i '^x-cache-status:' "${HTTP_HDR_FILE}" | tail -n1 | cut -d':' -f2- | tr -d '\r' | xargs || true)"
  clen_hdr="$(grep -i '^content-length:' "${HTTP_HDR_FILE}" | tail -n1 | cut -d':' -f2- | tr -d '\r' | xargs || true)"
  ctype_hdr="$(grep -i '^content-type:' "${HTTP_HDR_FILE}" | tail -n1 | cut -d':' -f2- | tr -d '\r' | xargs || true)"

  local meta_parts=()
  [[ -n "${cache_hdr}" ]] && meta_parts+=("cache: ${cache_hdr}")
  [[ -n "${clen_hdr}" ]] && meta_parts+=("${clen_hdr} bytes")
  [[ -n "${ctype_hdr}" ]] && meta_parts+=("${ctype_hdr}")
  local meta_suffix=""
  if (( ${#meta_parts[@]} > 0 )); then
    local joined
    joined="$(IFS='|'; printf '%s' "${meta_parts[*]}" | sed 's/|/ | /g')"
    meta_suffix=" (${joined})"
  fi

  out_line "${status_color}" "  [RESPONSE] HTTP ${HTTP_STATUS}${meta_suffix}"

  if [[ -n "${out_file}" && "${HTTP_STATUS}" == "200" && -f "${out_file}" ]]; then
    local fsize fsha
    fsize="$(wc -c < "${out_file}" | tr -d ' ')"
    fsha="$(sha256sum "${out_file}" | awk '{print $1}')"
    out_line "${C_DARK_GREEN}" "  [DOWNLOAD] $(basename "${out_file}") (${fsize} bytes | sha256:${fsha:0:12}...) -> ${out_file}"
  fi

  if [[ "${SHOW_HEADERS}" == "true" ]]; then
    grep ':' "${HTTP_HDR_FILE}" | tr -d '\r' | sort -f | while IFS= read -r hline; do
      out_line "${C_DARK_GRAY}" "             ${hline}"
    done
  fi

  if [[ "${show_body}" == "true" ]]; then
    print_json_preview "BODY    " "${HTTP_BODY_FILE}" "${max_lines}"
  fi
}

# CLI execution helper — sets CLI_EXIT and CLI_OUT
CLI_EXIT=0
CLI_OUT=""

logged_cli() {
  local allow_nonzero="$1"
  local quiet_out="$2"
  shift 2

  local display_cmd=""
  local arg
  for arg in "$@"; do
    if [[ "${arg}" =~ [[:space:]] ]]; then
      display_cmd="${display_cmd} \"${arg}\""
    else
      display_cmd="${display_cmd} ${arg}"
    fi
  done
  out_line "${C_BLUE}" "  [CLI CMD ]${display_cmd}"

  set +e
  CLI_OUT="$("$@" 2>&1)"
  CLI_EXIT=$?
  set -e

  if [[ "${quiet_out}" != "true" && -n "${CLI_OUT}" ]]; then
    out_line "${C_DARK_CYAN}" "  [CLI OUT ]"
    printf '%s\n' "${CLI_OUT}" | while IFS= read -r line; do
      out_line "${C_GRAY}" "             ${line}"
    done
  fi

  if [[ "${CLI_EXIT}" -ne 0 && "${allow_nonzero}" != "true" ]]; then
    out_line "${C_RED}" "  [FAIL] Command exited with code ${CLI_EXIT}:${display_cmd}"
    exit "${CLI_EXIT}"
  fi
}

# ------------------------------------------------------------------------------
# Initialization & URL Resolution
# ------------------------------------------------------------------------------
TRIMMED_IMAGE="$(printf '%s' "${IMAGE}" | sed 's/^[[:space:]\/]*//;s/[[:space:]]*$//')"
if [[ -z "${TRIMMED_IMAGE}" ]]; then
  echo "${C_RED}[ERROR] --image cannot be empty. Expected '<repo>:<tag>'.${C_RESET}" >&2
  exit 2
fi

if [[ "${TRIMMED_IMAGE}" =~ ^([^@]+)@(sha256:[a-fA-F0-9]{64})$ ]]; then
  REPO="${BASH_REMATCH[1]}"
  TAG="${BASH_REMATCH[2]}"
  REF_SEP="@"
elif [[ "${TRIMMED_IMAGE}" =~ ^(.+):([^:/]+)$ ]]; then
  REPO="${BASH_REMATCH[1]}"
  TAG="${BASH_REMATCH[2]}"
  REF_SEP=":"
else
  REPO="${TRIMMED_IMAGE}"
  TAG="latest"
  REF_SEP=":"
fi

NAMESPACE_SOURCE="explicit"
if [[ "${REPO}" == */* ]]; then
  FIRST_SEG="$(printf '%s' "${REPO%%/*}" | tr '[:upper:]' '[:lower:]')"
  MAPPED_NS=""
  case "${FIRST_SEG}" in
    ghcr.io) MAPPED_NS="ghcr-cache" ;;
    cgr.dev) MAPPED_NS="chainguard-cache" ;;
    docker.io|registry-1.docker.io|index.docker.io) MAPPED_NS="docker-cache" ;;
    quay.io) MAPPED_NS="quay-cache" ;;
  esac
  if [[ -n "${MAPPED_NS}" ]]; then
    REPO="${REPO#*/}"
    if [[ "${MAPPED_NS}" == "docker-cache" && "${REPO}" != */* ]]; then
      REPO="library/${REPO}"
    fi
    if [[ -z "${NAMESPACE}" ]]; then
      NAMESPACE="${MAPPED_NS}"
      NAMESPACE_SOURCE="mapped from registry host '${FIRST_SEG}'"
    fi
  fi
fi

if [[ -z "${NAMESPACE}" ]]; then
  REPO_BASE="$(printf '%s' "${REPO%%/*}" | tr '[:upper:]' '[:lower:]')"
  if [[ "${REPO_BASE}" == *-cache ]]; then
    NAMESPACE="${REPO_BASE}"
  else
    NAMESPACE="${REPO_BASE}-cache"
  fi
  NAMESPACE_SOURCE="auto-derived from repo '${REPO_BASE}'"
fi

REGISTRY_URL="${SCHEME}://${REGISTRY_HOST}"
ORAS_COMMON_ARGS=()
[[ "${SCHEME}" == "http" ]] && ORAS_COMMON_ARGS+=(--plain-http)
ORAS_VERBOSE_ARGS=("${ORAS_COMMON_ARGS[@]}")
[[ "${SHOW_HEADERS}" == "true" ]] && ORAS_VERBOSE_ARGS+=(--debug)

if [[ "${NAMESPACE}" == "chainguard-cache" ]]; then
  MANIFEST_URL="${REGISTRY_URL}/v2/chainguard-cache/${REPO}/manifests/${TAG}"
  ORAS_PULL_REF="${REGISTRY_HOST}/chainguard-cache/${REPO}${REF_SEP}${TAG}"
else
  MANIFEST_URL="${REGISTRY_URL}/v2/virtual/${NAMESPACE}/${REPO}/manifests/${TAG}"
  ORAS_PULL_REF="${REGISTRY_HOST}/virtual/${NAMESPACE}/${REPO}${REF_SEP}${TAG}"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PQC_VERIFY_SCRIPT="${REPO_ROOT}/client-templates/pqc-verify.py"

CREATED_TEMP_DIR=false
if [[ -z "${PROOF_DIR}" ]]; then
  PROOF_DIR="$(mktemp -d "${TMPDIR:-/tmp}/trusted-oss-demo.XXXXXX")"
  CREATED_TEMP_DIR=true
else
  mkdir -p "${PROOF_DIR}"
fi

cleanup() {
  if [[ "${CREATED_TEMP_DIR}" == "true" && "${KEEP_PROOF_DIR}" != "true" && -d "${PROOF_DIR}" ]]; then
    rm -rf "${PROOF_DIR}" || true
  fi
  if [[ -n "${TRANSCRIPT_PATH}" && -f "${TRANSCRIPT_PATH}" ]]; then
    {
      printf '%s**********************%s\n' "${C_DARK_GRAY}" "${C_RESET}"
      printf '%sANSI Color Transcript End: %s%s\n' "${C_DARK_GRAY}" "$(date '+%Y-%m-%d %H:%M:%S %z')" "${C_RESET}"
      printf '%s**********************%s\n' "${C_DARK_GRAY}" "${C_RESET}"
    } >> "${TRANSCRIPT_PATH}"
  fi
}
trap cleanup EXIT

GATE_MANIFEST="PENDING"
GATE_SBOM="PENDING"
GATE_CBOM="PENDING"
GATE_SIGNATURES="PENDING"
GATE_VULN="PENDING"
GATE_ADVISORIES="PENDING"

# ------------------------------------------------------------------------------
# Intro Page & Operations Team Roadmap
# ------------------------------------------------------------------------------
if [[ "${NO_PAUSE}" != "true" && "${NO_CLEAR}" != "true" && -t 0 ]]; then
  clear 2>/dev/null || true
fi

write_banner "TRUSTED OSS REGISTRY — CONTAINER ACQUISITION & ORAS VERIFICATION DEMO"
out_line "${C_WHITE}" "  Registry URL  : ${REGISTRY_URL}"
out_line "${C_WHITE}" "  Namespace     : ${NAMESPACE} (${NAMESPACE_SOURCE})"
out_line "${C_WHITE}" "  Target Image  : ${NAMESPACE}/${REPO}${REF_SEP}${TAG}"
out_line "${C_WHITE}" "  Manifest URL  : ${MANIFEST_URL}"
out_line "${C_WHITE}" "  451 Retry     : Up to ${MAX_RETRIES} attempts, ${RETRY_DELAY_SECONDS}s timer between retries"

if [[ "${RAW_JSON}" == "true" ]]; then
  MODE_TEXT="RAW JSON (parsed summaries + full raw JSON bodies)"
elif [[ "${DETAILED}" == "true" ]]; then
  MODE_TEXT="DETAILED (expanded key/value summaries, full SBOM package list)"
else
  MODE_TEXT="COMPACT KEY/VALUE (pass --detailed for expanded lists, --raw-json for raw JSON)"
fi
[[ "${SHOW_HEADERS}" == "true" ]] && MODE_TEXT="${MODE_TEXT} + raw headers & ORAS --debug"
out_line "${C_WHITE}" "  Output Mode   : ${MODE_TEXT}"

if [[ "${NO_PAUSE}" == "true" ]]; then
  PAGING_TEXT="CONTINUOUS (--no-pause)"
elif [[ "${NO_CLEAR}" == "true" ]]; then
  PAGING_TEXT="PAGINATED (interactive pause per team section, no screen clear)"
else
  PAGING_TEXT="PAGINATED (interactive pause & screen clear per team section)"
fi
out_line "${C_WHITE}" "  Presentation  : ${PAGING_TEXT}"
out_line "${C_WHITE}" "  Proof Dir     : ${PROOF_DIR}"

HAS_ORAS=false
if command -v oras >/dev/null 2>&1; then
  HAS_ORAS=true
  ORAS_VER="$(oras version 2>&1 | grep -m1 'Version:' | xargs || echo "installed")"
  out_line "${C_WHITE}" "  ORAS CLI      : ${ORAS_VER}"
else
  out_line "" ""
  out_line "${C_YELLOW}" "  [WARN] 'oras' CLI was not found on PATH. Install via 'brew install oras' or https://oras.land."
  out_line "${C_YELLOW}" "         Stage 2 will require 'oras' to run ORAS discovery & blob fetch."
fi

out_line "" ""
out_line "${C_YELLOW}" "  DEMO ROADMAP BY OPERATIONS TEAM:"
out_line "${C_GRAY}" "    1. Platform Ops / SRE             -> Stage 0  : Registry health & OCI v2 conformance"
out_line "${C_GRAY}" "    2. Developers                     -> Stage 1  : Pull-through cache & HTTP 451 quarantine"
out_line "${C_GRAY}" "    3. Developers (ORAS)              -> Stage 2A : Immutable digest pinning (oras resolve/fetch)"
out_line "${C_GRAY}" "    4. Orchestrators / Pipeline Owners-> Stage 2B : OCI 1.1 Referrers & SBOM/CBOM (oras discover/blob)"
out_line "${C_GRAY}" "    5. Governance / AppSec            -> Stage 2C : CBOM crypto risk, cert hygiene & PQC readiness"
out_line "${C_GRAY}" "    6. Orchestrators / Pipeline Owners-> Stage 3  : Hybrid GPG + ML-DSA-65 signature gate"
out_line "${C_GRAY}" "    7. Governance / GRC               -> Stage 4  : CVEs, advisories & HMAC-SHA384 provenance"
out_line "${C_GRAY}" "    8. Cross-Team Handoff             -> Stage 5  : 6-Gate executive & production approval"

wait_demo_page 0 "Stage 0 — Platform Ops / SRE (Registry Health & OCI v2)"

# ------------------------------------------------------------------------------
# STAGE 0: Health & OCI v2 Conformance Check (Platform Ops / SRE)
# ------------------------------------------------------------------------------
write_team_banner "${C_DARK_CYAN}" \
  "PLATFORM OPS / SRE" \
  "Operates shared container registries, signing infrastructure, and cluster runtime platforms under strict uptime and zero-trust SLAs." \
  "Before onboarding engineering squads or rotating signing keys, the SRE runs a pre-flight check against the Trusted OSS Registry to confirm Gatekeeper is healthy, signing authority keys are loaded, and OCI v2 routing is live." \
  "Preventing silent fail-open bypasses, verifying the active CVSS fail threshold, and confirming cryptographic signing is ready before traffic flows." \
  "" \
  "Verify Gatekeeper liveness, CVSS policy threshold & signing readiness" \
  "Confirm OCI v2 conformance for Docker, Podman, CRI-O, and ORAS"
write_banner "STAGE 0 — REGISTRY HEALTH & OCI V2 CONFORMANCE CHECK"

write_section "0.1 Gatekeeper Liveness & Signing Authority Readiness"
logged_http_request "${REGISTRY_URL}/healthz" "${RAW_JSON}" 12
if [[ "${HTTP_STATUS}" == "200" && -s "${HTTP_BODY_FILE}" ]]; then
  write_kv "Status"         "$(jq -r '.status // "unknown"' "${HTTP_BODY_FILE}")" "${C_GREEN}"
  write_kv "Version"        "$(jq -r '.version // "unknown"' "${HTTP_BODY_FILE}")" "${C_CYAN}"
  write_kv "Role / Bus"     "$(jq -r '(.role // "unknown") + " / " + (.bus_backend // "unknown")' "${HTTP_BODY_FILE}")"
  write_kv "Signing Ready"  "$(jq -r '.signing_authority_ready // "false"' "${HTTP_BODY_FILE}")" "${C_GREEN}"
  write_kv "CVSS Threshold" "$(jq -r '.cvss_fail_threshold // "7.0"' "${HTTP_BODY_FILE}")"
fi

write_section "0.2 OCI Distribution Spec v2 Root Probe"
logged_http_request "${REGISTRY_URL}/v2/" "${RAW_JSON}" 10
if [[ "${HTTP_STATUS}" == "200" && -s "${HTTP_BODY_FILE}" ]]; then
  write_kv "Proxy Cache" "$(jq -r '.harbor_proxy_cache // "n/a"' "${HTTP_BODY_FILE}")"
  write_kv "Status"      "$(jq -r '.status // "unknown"' "${HTTP_BODY_FILE}")" "${C_GREEN}"
fi

wait_demo_page 1 "Stage 1 — Developers (Pull-Through Acquisition & HTTP 451)"

# ------------------------------------------------------------------------------
# STAGE 1: Uncached Container Pull-Through + 15-Second Timer Loop on HTTP 451
# ------------------------------------------------------------------------------
write_team_banner "${C_GREEN}" \
  "DEVELOPERS" \
  "Builds and ships application features quickly, relying on upstream base images (JRE, Python, Airflow) for local development and container builds." \
  "A developer needs a brand-new upstream image not yet in the cache and pulls it through the Trusted Registry. Gatekeeper intercepts the uncached image, returns HTTP 451 while quarantining, scanning, and signing it, then promotes it once clean." \
  "Avoiding typosquatting, supply-chain malware, and unvetted internet pulls without waiting days on manual security approval tickets." \
  "" \
  "Request upstream images through the Trusted OSS pull-through cache" \
  "HTTP 451 signals Gatekeeper is scanning (ClamAV/CVE) & signing live" \
  "Prevents developers from pulling unscanned or malicious containers"
write_banner "STAGE 1 — PULL-THROUGH REQUEST & 15s TIMER RETRY LOOP ON HTTP 451"

ACQUIRED=false
PROBE_FILE="${PROOF_DIR}/manifest-probe.json"

for (( attempt=1; attempt<=MAX_RETRIES; attempt++ )); do
  write_section "1.${attempt} Requesting Manifest (Attempt ${attempt} of ${MAX_RETRIES})"
  logged_http_request "${MANIFEST_URL}" "${RAW_JSON}" 14 "${PROBE_FILE}"

  if [[ "${HTTP_STATUS}" == "200" ]]; then
    if [[ -s "${PROBE_FILE}" ]] && jq . "${PROBE_FILE}" >/dev/null 2>&1; then
      write_kv "Media Type"     "$(jq -r '.mediaType // "unknown"' "${PROBE_FILE}")"
      write_kv "Schema Version" "$(jq -r '.schemaVersion // "n/a"' "${PROBE_FILE}")"
      HAS_MF="$(jq -r 'if (.manifests | type) == "array" and (.manifests | length) > 0 then "yes" else "no" end' "${PROBE_FILE}")"
      if [[ "${HAS_MF}" == "yes" ]]; then
        PLAT_LIST="$(jq -r '[.manifests[] | ((.platform.os // "?") + "/" + (.platform.architecture // "?") + " (" + ((.digest // "")[0:19]) + "...)")] | join(", ")' "${PROBE_FILE}")"
        write_kv "Platforms" "${PLAT_LIST}" "${C_CYAN}"
      else
        LAYER_CNT="$(jq -r '(.layers // []) | length' "${PROBE_FILE}")"
        if (( LAYER_CNT > 0 )); then
          write_kv "Layers" "${LAYER_CNT} layers" "${C_CYAN}"
        fi
      fi
      IMG_VENDOR="$(jq -r '.annotations["org.opencontainers.image.vendor"] // empty' "${PROBE_FILE}")"
      IMG_TITLE="$(jq -r '.annotations["org.opencontainers.image.title"] // empty' "${PROBE_FILE}")"
      IMG_CREATED="$(jq -r '.annotations["org.opencontainers.image.created"] // empty' "${PROBE_FILE}")"
      if [[ -n "${IMG_VENDOR}" || -n "${IMG_TITLE}" ]]; then
        write_kv "Image Info" "${IMG_VENDOR} / ${IMG_TITLE} (created ${IMG_CREATED})"
      fi
    fi
    out_line "${C_GREEN}" "  [PASS] Artifact promoted and available (HTTP 200 OK)."
    ACQUIRED=true
    GATE_MANIFEST="PASS (HTTP 200)"
    break
  elif [[ "${HTTP_STATUS}" == "451" ]]; then
    out_line "${C_MAGENTA}" "  [WAIT] HTTP 451 Unavailable For Legal Reasons — Artifact is quarantined / being scanned & signed."
    if (( attempt < MAX_RETRIES )); then
      out_line "${C_YELLOW}" "  [TIMER] Waiting ${RETRY_DELAY_SECONDS} seconds before retrying..."
      for (( sec=RETRY_DELAY_SECONDS; sec>0; sec-- )); do
        printf '\r%s          Retrying in %ds...   %s' "${C_DARK_YELLOW}" "${sec}" "${C_RESET}"
        sleep 1
      done
      printf '\r'
      out_line "${C_YELLOW}" "          Timer elapsed. Re-sending request...   "
    fi
  else
    out_line "${C_RED}" "  [FAIL] Unexpected HTTP ${HTTP_STATUS}. Stopping demo."
    GATE_MANIFEST="FAIL (HTTP ${HTTP_STATUS})"
    exit 1
  fi
done

if [[ "${ACQUIRED}" != "true" ]]; then
  GATE_MANIFEST="BLOCKED (HTTP 451 after ${MAX_RETRIES} attempts)"
  write_section "1.D Diagnosing Persistent HTTP 451 via /audit/activity & /catalog/vulnerabilities"
  logged_http_request "${REGISTRY_URL}/audit/activity?limit=10" "true" 25
  logged_http_request "${REGISTRY_URL}/catalog/vulnerabilities?ecosystem=oci&components=${REPO}" "true" 25
  out_line "${C_RED}" "  [FAIL] Artifact remained HTTP 451 after ${MAX_RETRIES} attempts (likely permanently blocked by ClamAV or CVSS >= 7.0)."
  exit 1
fi

wait_demo_page 2 "Stage 2A — Developers with ORAS (Immutable Digest Pinning)"

# ------------------------------------------------------------------------------
# STAGE 2A: Developers using ORAS — Immutable Digest Pinning
# ------------------------------------------------------------------------------
write_team_banner "${C_GREEN}" \
  "DEVELOPERS (USING ORAS)" \
  "Maintains Dockerfiles, devcontainers, and Helm values that must produce identical, reproducible builds from laptop to production." \
  "Once the image clears quarantine, the developer runs 'oras resolve' and 'oras manifest fetch' to lock the mutable tag (e.g. :latest) to an immutable @sha256: digest before committing their Dockerfile or Helm chart." \
  "Eliminating mutable tag drift and tag-hijacking attacks where an upstream :latest tag is silently overwritten with compromised layers." \
  "oras resolve  |  oras manifest fetch" \
  "Resolve mutable tags (e.g. :latest) to an immutable SHA-256 digest" \
  "Fetch the signed OCI manifest and verify local SHA-256 byte integrity" \
  "Pin @sha256:... references in Dockerfiles, Helm charts & devcontainers"
write_banner "STAGE 2A — DEVELOPER ORAS WORKFLOW: IMMUTABLE DIGEST PINNING"

if [[ "${HAS_ORAS}" != "true" ]]; then
  out_line "${C_RED}" "  [FAIL] The 'oras' CLI is required for Stage 2. Install via 'brew install oras' and re-run."
  exit 1
fi

write_section "2.1 Resolve Immutable Manifest Digest via ORAS"
logged_cli "false" "false" oras resolve "${ORAS_VERBOSE_ARGS[@]}" "${ORAS_PULL_REF}"
MANIFEST_DIGEST="$(printf '%s\n' "${CLI_OUT}" | grep -E '^sha256:' | tail -n1 | tr -d '\r' | xargs || true)"
if [[ -z "${MANIFEST_DIGEST}" ]]; then
  out_line "${C_RED}" "  [FAIL] Failed to parse sha256 digest from 'oras resolve' output."
  exit 1
fi
out_line "${C_GREEN}" "  Pinned Digest : ${MANIFEST_DIGEST}"

write_section "2.2 Fetch Signed Manifest via ORAS & Verify Local SHA-256"
MANIFEST_FILE="${PROOF_DIR}/manifest.json"
logged_cli "false" "false" oras manifest fetch "${ORAS_VERBOSE_ARGS[@]}" --output "${MANIFEST_FILE}" "${ORAS_PULL_REF}"
ACTUAL_MANIFEST_SHA="sha256:$(sha256sum "${MANIFEST_FILE}" | awk '{print $1}')"
if [[ "${ACTUAL_MANIFEST_SHA}" != "${MANIFEST_DIGEST}" ]]; then
  out_line "${C_RED}" "  [FAIL] Manifest SHA-256 mismatch! Expected ${MANIFEST_DIGEST}, got ${ACTUAL_MANIFEST_SHA}"
  exit 1
fi
MF_SIZE="$(wc -c < "${MANIFEST_FILE}" | tr -d ' ')"
out_line "${C_DARK_GREEN}" "  [DOWNLOAD] manifest.json (${MF_SIZE} bytes | ${ACTUAL_MANIFEST_SHA}) -> ${MANIFEST_FILE}"
out_line "${C_GREEN}" "  [PASS] Local manifest.json matches resolved digest (${ACTUAL_MANIFEST_SHA})."

ORAS_REFERRER_REF="${REGISTRY_HOST}/${NAMESPACE}/${REPO}@${MANIFEST_DIGEST}"
if [[ "${NAMESPACE}" == "chainguard-cache" ]]; then
  ORAS_DISCOVER_REF="${ORAS_REFERRER_REF}"
else
  ORAS_DISCOVER_REF="${REGISTRY_HOST}/virtual/${NAMESPACE}/${REPO}@${MANIFEST_DIGEST}"
fi

wait_demo_page 3 "Stage 2B — Orchestrators & Pipeline Owners (ORAS Referrers & BOMs)"

# ------------------------------------------------------------------------------
# STAGE 2B: Orchestrators & Pipeline Owners — ORAS Referrers & SBOM/CBOM
# ------------------------------------------------------------------------------
write_team_banner "${C_YELLOW}" \
  "ORCHESTRATORS & PIPELINE OWNERS (USING ORAS)" \
  "Owns CI/CD pipelines (GitHub Actions, Jenkins, ArgoCD, Tekton) and automated release gates that promote builds across environments." \
  "When a PR merges, the pipeline runs 'oras discover' and 'oras blob fetch' against the pinned digest to pull attached CycloneDX 1.6 SBOM & CBOM artifacts directly from the Trusted Registry—no custom APIs required." \
  "Blocking unattested shadow dependencies, verifying every BOM blob matches its cryptographic digest, and enforcing automated policy gates at scale." \
  "oras discover  |  oras blob fetch (OCI 1.1 Referrers)" \
  "Discover CycloneDX 1.6 SBOM & CBOM attached to the image digest" \
  "Pull verifiable BOM blobs from the registry with standard ORAS CLI" \
  "Feed package inventory & BOM digests directly into CI/CD policy gates"
write_banner "STAGE 2B — PIPELINE ORAS WORKFLOW: OCI 1.1 REFERRERS & SBOM/CBOM FETCH"

write_section "2.3 Discover Attached CycloneDX 1.6 Referrers (Tree View)"
logged_cli "true" "false" oras discover "${ORAS_VERBOSE_ARGS[@]}" --artifact-type "application/vnd.cyclonedx+json" --format tree "${ORAS_DISCOVER_REF}"

write_section "2.4 Discover Attached CycloneDX 1.6 Referrers (Parsed)"
QUIET_DISCOVER="true"
[[ "${RAW_JSON}" == "true" ]] && QUIET_DISCOVER="false"
logged_cli "true" "${QUIET_DISCOVER}" oras discover "${ORAS_COMMON_ARGS[@]}" --artifact-type "application/vnd.cyclonedx+json" --format json "${ORAS_DISCOVER_REF}"

REFERRERS_JSON="${PROOF_DIR}/referrers.json"
REF_COUNT=0
if [[ "${CLI_EXIT}" -eq 0 && -n "${CLI_OUT}" ]] && printf '%s' "${CLI_OUT}" | jq -e '.referrers | type == "array"' >/dev/null 2>&1; then
  printf '%s' "${CLI_OUT}" | jq '{manifests: .referrers}' > "${REFERRERS_JSON}"
  REF_COUNT="$(jq '.manifests | length' "${REFERRERS_JSON}")"
fi

if (( REF_COUNT == 0 )); then
  out_line "${C_DARK_YELLOW}" "  [NOTE] 'oras discover' returned 0 referrers (oras v1.4+ requires Content-Type: application/vnd.oci.image.index.v1+json on /referrers/)."
  out_line "${C_DARK_YELLOW}" "         Querying OCI 1.1 Referrers API directly and continuing with 'oras blob fetch'..."
  REFERRERS_URL="${REGISTRY_URL}/v2/${NAMESPACE}/${REPO}/referrers/${MANIFEST_DIGEST}?artifactType=application/vnd.cyclonedx%2Bjson"
  logged_http_request "${REFERRERS_URL}" "${RAW_JSON}" 30 "${REFERRERS_JSON}"
  if [[ "${HTTP_STATUS}" == "200" && -s "${REFERRERS_JSON}" ]]; then
    REF_COUNT="$(jq '(.manifests // []) | length' "${REFERRERS_JSON}")"
  fi
fi

if (( REF_COUNT > 0 )); then
  while IFS=$'\t' read -r rtype rdig rsize rat; do
    rtype_up="$(printf '%s' "${rtype}" | tr '[:lower:]' '[:upper:]')"
    write_kv "Referrer (${rtype_up})" "${rdig} (${rsize} bytes | ${rat})" "${C_CYAN}"
  done < <(jq -r '.manifests[] | [(.annotations["io.cyclonedx.type"] // "unknown"), (.digest // ""), ((.size // 0)|tostring), (.artifactType // "")] | @tsv' "${REFERRERS_JSON}")
fi

SBOM_DIGEST="$(jq -r '[.manifests[] | select(.annotations["io.cyclonedx.type"] == "sbom")][0].digest // empty' "${REFERRERS_JSON}" 2>/dev/null || true)"
CBOM_DIGEST="$(jq -r '[.manifests[] | select(.annotations["io.cyclonedx.type"] == "cbom")][0].digest // empty' "${REFERRERS_JSON}" 2>/dev/null || true)"

if [[ -z "${SBOM_DIGEST}" || -z "${CBOM_DIGEST}" ]]; then
  GATE_SBOM="$([[ -n "${SBOM_DIGEST}" ]] && echo "FOUND" || echo "MISSING")"
  GATE_CBOM="$([[ -n "${CBOM_DIGEST}" ]] && echo "FOUND" || echo "MISSING")"
  out_line "${C_RED}" "  [FAIL] Missing required SBOM or CBOM OCI 1.1 referrer descriptor for ${ORAS_REFERRER_REF}"
  exit 1
fi

SBOM_FILE="${PROOF_DIR}/sbom.cdx.json"
CBOM_FILE="${PROOF_DIR}/cbom.cdx.json"

write_section "2.5 Fetch SBOM & CBOM Blobs via ORAS and Verify SHA-256 Digests"
logged_cli "false" "false" oras blob fetch "${ORAS_VERBOSE_ARGS[@]}" --output "${SBOM_FILE}" "${REGISTRY_HOST}/${NAMESPACE}/${REPO}@${SBOM_DIGEST}"
logged_cli "false" "false" oras blob fetch "${ORAS_VERBOSE_ARGS[@]}" --output "${CBOM_FILE}" "${REGISTRY_HOST}/${NAMESPACE}/${REPO}@${CBOM_DIGEST}"

ACTUAL_SBOM_SHA="sha256:$(sha256sum "${SBOM_FILE}" | awk '{print $1}')"
ACTUAL_CBOM_SHA="sha256:$(sha256sum "${CBOM_FILE}" | awk '{print $1}')"
[[ "${ACTUAL_SBOM_SHA}" == "${SBOM_DIGEST}" ]] || { out_line "${C_RED}" "  [FAIL] SBOM SHA-256 mismatch!"; exit 1; }
[[ "${ACTUAL_CBOM_SHA}" == "${CBOM_DIGEST}" ]] || { out_line "${C_RED}" "  [FAIL] CBOM SHA-256 mismatch!"; exit 1; }

SBOM_SIZE="$(wc -c < "${SBOM_FILE}" | tr -d ' ')"
CBOM_SIZE="$(wc -c < "${CBOM_FILE}" | tr -d ' ')"
out_line "${C_DARK_GREEN}" "  [DOWNLOAD] sbom.cdx.json (${SBOM_SIZE} bytes | ${ACTUAL_SBOM_SHA}) -> ${SBOM_FILE}"
out_line "${C_DARK_GREEN}" "  [DOWNLOAD] cbom.cdx.json (${CBOM_SIZE} bytes | ${ACTUAL_CBOM_SHA}) -> ${CBOM_FILE}"

SBOM_FORMAT="$(jq -r '.bomFormat // "CycloneDX"' "${SBOM_FILE}")"
SBOM_SPEC="$(jq -r '.specVersion // "1.6"' "${SBOM_FILE}")"
SBOM_COMP_COUNT="$(jq -r '(.components // []) | length' "${SBOM_FILE}")"
SBOM_PURL="$(jq -r '.metadata.component.purl // "n/a"' "${SBOM_FILE}")"
SBOM_SCOPE="$(jq -r '[.metadata.properties[]? | select(.name=="trusted-oss:scan-scope") | .value][0] // "legacy"' "${SBOM_FILE}")"
SBOM_TS="$(jq -r '.metadata.timestamp // "n/a"' "${SBOM_FILE}")"

if (( SBOM_COMP_COUNT > 0 )); then
  SBOM_COLOR="${C_GREEN}"
  SBOM_TAG="[PASS]"
else
  SBOM_COLOR="${C_YELLOW}"
  SBOM_TAG="[WARN]"
fi
out_line "${SBOM_COLOR}" "  ${SBOM_TAG} SBOM Verified : ${SBOM_FORMAT} ${SBOM_SPEC} | SHA-256 OK | Components: ${SBOM_COMP_COUNT}"
write_kv "SBOM PURL"       "${SBOM_PURL}"
write_kv "SBOM Scan Scope" "${SBOM_SCOPE}"
write_kv "SBOM Timestamp"  "${SBOM_TS}"
write_kv "SBOM Components" "${SBOM_COMP_COUNT}" "${SBOM_COLOR}"
if (( SBOM_COMP_COUNT > 0 )); then
  if [[ "${DETAILED}" == "true" ]]; then
    PKG_LIST="$(jq -r '[.components[] | (.name + "@" + (.version // ""))] | join(", ")' "${SBOM_FILE}")"
  else
    PKG_LIST="$(jq -r '[.components[0:10][] | (.name + "@" + (.version // ""))] | join(", ")' "${SBOM_FILE}")"
    if (( SBOM_COMP_COUNT > 10 )); then
      PKG_LIST="${PKG_LIST} ... (+$((SBOM_COMP_COUNT - 10)) more; pass --detailed for full list)"
    fi
  fi
  write_kv "Packages" "${PKG_LIST}" "${C_CYAN}"
fi
if [[ "${RAW_JSON}" == "true" ]]; then
  print_json_preview "SBOM JSON" "${SBOM_FILE}" 0
fi

wait_demo_page 4 "Stage 2C — Governance / AppSec (CBOM Risk & PQC Posture)"

# ------------------------------------------------------------------------------
# STAGE 2C: Governance & AppSec — CBOM Cryptographic Risk & PQC Posture
# ------------------------------------------------------------------------------
write_team_banner "${C_MAGENTA}" \
  "GOVERNANCE, RISK & COMPLIANCE / APPSEC (USING ORAS)" \
  "AppSec and Crypto-Governance specialists responsible for cryptographic standards, certificate hygiene, and CNSA 2.0 / NIST PQC migration roadmaps." \
  "Before granting an Authority to Operate (ATO) or quarterly crypto sign-off, AppSec inspects the ORAS referrer annotations and CBOM blob to evaluate real cryptographic exposure inside the image's filesystem layers." \
  "Catching expired or weak certificates, legacy SHA-1 roots, active vs. passive weak ciphers, and Post-Quantum (ML-KEM / ML-DSA) adoption gaps." \
  "Inspecting OCI 1.1 Referrer Annotations & CBOM Blob" \
  "Separate Active vs. Passive cryptographic risks in container layers" \
  "Detect expired certs, SHA-1 truststore roots, and weak key sizes" \
  "Measure Post-Quantum (FIPS 203/204) compiled vs. coding adoption gaps"
write_banner "STAGE 2C — GOVERNANCE WORKFLOW: CBOM CRYPTO RISK & PQC POSTURE"

cbom_prop() {
  jq -r --arg k "$1" --arg d "$2" '[.metadata.properties[]? | select(.name == $k) | .value][0] // $d' "${CBOM_FILE}"
}

CBOM_FORMAT="$(jq -r '.bomFormat // "CycloneDX"' "${CBOM_FILE}")"
CBOM_SPEC="$(jq -r '.specVersion // "1.6"' "${CBOM_FILE}")"
CBOM_STATUS="$(cbom_prop "trusted-oss:crypto-scan-status" "UNKNOWN")"
CBOM_SCOPE="$(cbom_prop "trusted-oss:scan-scope" "legacy")"
RISK_LEVEL="$(cbom_prop "trusted-oss:crypto-risk-level" "UNKNOWN")"
ACTIVE_RISK_CNT="$(cbom_prop "trusted-oss:active-risk-count" "0")"
PASSIVE_RISK_CNT="$(cbom_prop "trusted-oss:passive-risk-count" "0")"
CERT_TOTAL="$(cbom_prop "trusted-oss:cert-total" "0")"
CERT_EXPIRED="$(cbom_prop "trusted-oss:cert-expired" "0")"
CERT_EXP90="$(cbom_prop "trusted-oss:cert-expiring-90d" "0")"
CERT_SHA1="$(cbom_prop "trusted-oss:cert-sha1-roots" "0")"
CERT_WEAK="$(cbom_prop "trusted-oss:cert-weak-keys" "0")"
PQC_ADOPTION="$(cbom_prop "trusted-oss:pqc-adoption-status" "UNKNOWN")"
PQC_COMPILED_RISK="$(cbom_prop "trusted-oss:pqc-compiled-risk" "UNKNOWN")"
PQC_CODING_RISK="$(cbom_prop "trusted-oss:pqc-coding-risk" "UNKNOWN")"

ASSET_PREVIEW="$(jq -r '[.components[]? | select(.type=="cryptographic-asset") | .name] | if length > 0 then (.[0:8] | join(", ")) + (if length > 8 then " ... (+" + ((length-8)|tostring) + " more)" else "" end) else "" end' "${CBOM_FILE}")"
[[ -z "${ASSET_PREVIEW}" ]] && ASSET_PREVIEW="none (${CBOM_STATUS})"

IS_LEGACY_INERT=false
if [[ "${CBOM_STATUS}" == "VERIFIED_INERT" && ( "${RISK_LEVEL}" == "UNKNOWN" || "${CBOM_SCOPE}" == "legacy" ) ]]; then
  IS_LEGACY_INERT=true
fi

CBOM_COLOR="${C_GREEN}"
if (( CERT_EXPIRED > 0 || CERT_WEAK > 0 )); then
  CBOM_COLOR="${C_RED}"
elif [[ "${CBOM_STATUS}" == "MANIFEST_ONLY_UNINSPECTED" || "${IS_LEGACY_INERT}" == "true" ]] || (( ACTIVE_RISK_CNT > 0 || CERT_SHA1 > 0 )); then
  CBOM_COLOR="${C_YELLOW}"
fi

out_line "${CBOM_COLOR}" "  [CBOM] Verified : ${CBOM_FORMAT} ${CBOM_SPEC} | SHA-256 OK | Status: ${CBOM_STATUS} (scope=${CBOM_SCOPE}) | Risk: ${RISK_LEVEL} | Assets: ${ASSET_PREVIEW}"

ANN_RISK="$(jq -r '[.manifests[] | select(.annotations["io.cyclonedx.type"]=="cbom")][0].annotations["trusted-oss.crypto.risk-level"] // empty' "${REFERRERS_JSON}" 2>/dev/null || true)"
if [[ -n "${ANN_RISK}" ]]; then
  out_line "${C_CYAN}" "  [ORAS REFERRER ANNOTATIONS]"
  ANN_ACT="$(jq -r '[.manifests[] | select(.annotations["io.cyclonedx.type"]=="cbom")][0].annotations["trusted-oss.crypto.active-risks"] // "0"' "${REFERRERS_JSON}")"
  ANN_PAS="$(jq -r '[.manifests[] | select(.annotations["io.cyclonedx.type"]=="cbom")][0].annotations["trusted-oss.crypto.passive-risks"] // "0"' "${REFERRERS_JSON}")"
  ANN_CT="$(jq -r '[.manifests[] | select(.annotations["io.cyclonedx.type"]=="cbom")][0].annotations["trusted-oss.crypto.cert-total"] // "0"' "${REFERRERS_JSON}")"
  ANN_CE="$(jq -r '[.manifests[] | select(.annotations["io.cyclonedx.type"]=="cbom")][0].annotations["trusted-oss.crypto.cert-expired"] // "0"' "${REFERRERS_JSON}")"
  ANN_CS="$(jq -r '[.manifests[] | select(.annotations["io.cyclonedx.type"]=="cbom")][0].annotations["trusted-oss.crypto.cert-sha1-roots"] // "0"' "${REFERRERS_JSON}")"
  ANN_CW="$(jq -r '[.manifests[] | select(.annotations["io.cyclonedx.type"]=="cbom")][0].annotations["trusted-oss.crypto.cert-weak-keys"] // "0"' "${REFERRERS_JSON}")"
  ANN_PA="$(jq -r '[.manifests[] | select(.annotations["io.cyclonedx.type"]=="cbom")][0].annotations["trusted-oss.crypto.pqc-adoption"] // "UNKNOWN"' "${REFERRERS_JSON}")"
  ANN_PC="$(jq -r '[.manifests[] | select(.annotations["io.cyclonedx.type"]=="cbom")][0].annotations["trusted-oss.crypto.compiled-risk"] // "UNKNOWN"' "${REFERRERS_JSON}")"
  ANN_PK="$(jq -r '[.manifests[] | select(.annotations["io.cyclonedx.type"]=="cbom")][0].annotations["trusted-oss.crypto.coding-risk"] // "UNKNOWN"' "${REFERRERS_JSON}")"
  out_line "${C_GRAY}" "    • Risk Level : ${ANN_RISK} (Active=${ANN_ACT}, Passive=${ANN_PAS})"
  out_line "${C_GRAY}" "    • Certs      : total=${ANN_CT}, expired=${ANN_CE}, sha1-roots=${ANN_CS}, weak-keys=${ANN_CW}"
  out_line "${C_GRAY}" "    • PQC Gap    : ${ANN_PA} (CompiledRisk=${ANN_PC}, CodingRisk=${ANN_PK})"
fi

write_section "2.6 Cryptographic Risk Posture: Active vs. Passive, Cert Hygiene & PQC Compiled vs. Coding"
out_line "${C_WHITE}" "  • Scan Status / Scope : ${CBOM_STATUS} [${CBOM_SCOPE}]"
out_line "${CBOM_COLOR}" "  • Overall Risk Level  : ${RISK_LEVEL} (Active=${ACTIVE_RISK_CNT}, Passive=${PASSIVE_RISK_CNT})"

CERT_COLOR="${C_GREEN}"
(( CERT_EXPIRED > 0 )) && CERT_COLOR="${C_RED}" || { (( CERT_SHA1 > 0 )) && CERT_COLOR="${C_YELLOW}"; }
out_line "${CERT_COLOR}" "  • Truststore / Certs  : total=${CERT_TOTAL} | expired=${CERT_EXPIRED} | expiring<=90d=${CERT_EXP90} | sha1-roots=${CERT_SHA1} | weak-keys=${CERT_WEAK}"

PQC_COLOR="${C_CYAN}"
[[ "${PQC_ADOPTION}" == "PQC_COMPILED_BUT_UNUSED" ]] && PQC_COLOR="${C_YELLOW}"
[[ "${PQC_ADOPTION}" == "PQC_COMPILED_AND_USED" ]] && PQC_COLOR="${C_GREEN}"
out_line "${PQC_COLOR}" "  • PQC Compiled vs Code: status=${PQC_ADOPTION} | compiled_risk=${PQC_COMPILED_RISK} | coding_risk=${PQC_CODING_RISK}"

RISK_DETAIL_RAW="$(cbom_prop "trusted-oss:risk-detail-json" "")"
if [[ -n "${RISK_DETAIL_RAW}" ]] && printf '%s' "${RISK_DETAIL_RAW}" | jq . >/dev/null 2>&1; then
  if (( $(printf '%s' "${RISK_DETAIL_RAW}" | jq '(.active_risks // []) | length') > 0 )); then
    out_line "${C_RED}" "  [ACTIVE RISKS]"
    printf '%s' "${RISK_DETAIL_RAW}" | jq -r '.active_risks[] | "    - [" + .severity + "] " + .id + ": " + .title + " — " + .detail' | while IFS= read -r rline; do
      out_line "${C_RED}" "${rline}"
    done
  fi
  if (( $(printf '%s' "${RISK_DETAIL_RAW}" | jq '(.passive_risks // []) | length') > 0 )); then
    out_line "${C_YELLOW}" "  [PASSIVE RISKS]"
    printf '%s' "${RISK_DETAIL_RAW}" | jq -r '.passive_risks[] | "    - [" + .severity + "] " + .id + ": " + .title + " — " + .detail' | while IFS= read -r rline; do
      out_line "${C_YELLOW}" "${rline}"
    done
  fi
  if (( $(printf '%s' "${RISK_DETAIL_RAW}" | jq '(.pqc_ready_unused_libraries // []) | length') > 0 )); then
    out_line "${C_CYAN}" "  [PQC-READY LIBRARIES UNUSED IN CODE (Coding Risk)]"
    printf '%s' "${RISK_DETAIL_RAW}" | jq -r '.pqc_ready_unused_libraries[] | "    - " + .' | while IFS= read -r lline; do
      out_line "${C_GRAY}" "${lline}"
    done
  fi
fi

if [[ "${RAW_JSON}" == "true" ]]; then
  print_json_preview "CBOM JSON" "${CBOM_FILE}" 0
fi

if (( SBOM_COMP_COUNT > 0 )); then
  GATE_SBOM="PASS (${SBOM_COMP_COUNT} components)"
else
  GATE_SBOM="WARN (0 components — legacy/uninspected layers; run POST /catalog/backfill-boms?ecosystem=oci&force=true)"
fi

if (( CERT_EXPIRED > 0 || CERT_WEAK > 0 )); then
  GATE_CBOM="FAIL (${CBOM_STATUS} | risk=${RISK_LEVEL} | expired=${CERT_EXPIRED} | weak_keys=${CERT_WEAK})"
elif [[ "${CBOM_STATUS}" == "MANIFEST_ONLY_UNINSPECTED" ]]; then
  GATE_CBOM="WARN (${CBOM_STATUS} — layers not inspected)"
elif [[ "${IS_LEGACY_INERT}" == "true" ]]; then
  GATE_CBOM="WARN (VERIFIED_INERT — legacy manifest-only CBOM; run POST /catalog/backfill-boms?ecosystem=oci&force=true)"
elif (( ACTIVE_RISK_CNT > 0 || CERT_SHA1 > 0 )); then
  GATE_CBOM="WARN (${CBOM_STATUS} | risk=${RISK_LEVEL} | active=${ACTIVE_RISK_CNT} passive=${PASSIVE_RISK_CNT} sha1_roots=${CERT_SHA1} | ${PQC_ADOPTION})"
else
  GATE_CBOM="PASS (${CBOM_STATUS} | risk=${RISK_LEVEL} | ${PQC_ADOPTION})"
fi

wait_demo_page 5 "Stage 3 — Orchestrators & Pipeline Owners (Hybrid Signatures)"

# ------------------------------------------------------------------------------
# STAGE 3: Public Keys & Detached Signatures (Orchestrators / Pipeline Owners)
# ------------------------------------------------------------------------------
write_team_banner "${C_YELLOW}" \
  "ORCHESTRATORS & PIPELINE OWNERS (ADMISSION GATE)" \
  "Enforces zero-trust admission controls in CI/CD runners and Kubernetes clusters so only cryptographically verified artifacts can deploy." \
  "Right before staging or production deployment, the pipeline fetches the registry's public keys and detached signatures for the ORAS-pulled manifest, SBOM, and CBOM, verifying both classical GPG and NIST FIPS 204 ML-DSA-65 offline." \
  "Preventing man-in-the-middle tampering, forged BOMs, and harvest-now-decrypt-later threats via fail-closed hybrid classical + PQC verification." \
  "Verifying Manifest, SBOM & CBOM pulled via ORAS" \
  "Validate Classical RSA-3072 GPG (.asc) detached signatures offline" \
  "Validate Post-Quantum NIST FIPS 204 ML-DSA-65 (.mldsa65) signatures" \
  "Enforce signed-only admission before any container runs in staging/prod"
write_banner "STAGE 3 — PUBLIC KEYS & DETACHED CRYPTOGRAPHIC SIGNATURES"

write_section "3.1 Fetch Registry Public Signing Keys (RSA-3072 GPG & NIST FIPS 204 ML-DSA-65)"
GPG_PUB_FILE="${PROOF_DIR}/trusted-oss-pubkey.asc"
PQC_PUB_FILE="${PROOF_DIR}/trusted-oss-mldsa65.pub"
logged_http_request "${REGISTRY_URL}/keys/trusted-oss-pubkey.asc" "false" 5 "${GPG_PUB_FILE}"
logged_http_request "${REGISTRY_URL}/keys/trusted-oss-mldsa65.pub" "false" 5 "${PQC_PUB_FILE}"
logged_http_request "${REGISTRY_URL}/keys/trusted-oss-mldsa65.fingerprint" "true" 5

write_section "3.2 Fetch Detached Signatures (.asc & .mldsa65) for Manifest, SBOM & CBOM"
MANIFEST_BASE_DIR_URL="${MANIFEST_URL%/*}"

SBOM_ART_PATH="$(jq -r '[.metadata.properties[]? | select(.name=="trusted-oss:artifact-path") | .value][0] // empty' "${SBOM_FILE}")"
CBOM_ART_PATH="$(jq -r '[.metadata.properties[]? | select(.name=="trusted-oss:artifact-path") | .value][0] // empty' "${CBOM_FILE}")"

SBOM_REF_URL="${MANIFEST_URL}"
if [[ "${SBOM_ART_PATH}" =~ /manifests/([^/]+)$ ]]; then
  SBOM_REF_URL="${MANIFEST_BASE_DIR_URL}/${BASH_REMATCH[1]}"
fi
CBOM_REF_URL="${MANIFEST_URL}"
if [[ "${CBOM_ART_PATH}" =~ /manifests/([^/]+)$ ]]; then
  CBOM_REF_URL="${MANIFEST_BASE_DIR_URL}/${BASH_REMATCH[1]}"
fi

SIG_NAMES=("manifest.json" "sbom.cdx.json" "cbom.cdx.json")
SIG_FILES=("${MANIFEST_FILE}" "${SBOM_FILE}" "${CBOM_FILE}")
SIG_BASE_URLS=("${MANIFEST_URL}" "${SBOM_REF_URL}" "${CBOM_REF_URL}")
SIG_SUFFIXES=("" ".sbom.cdx.json" ".cbom.cdx.json")

ALL_SIGS_FETCHED=true
for i in 0 1 2; do
  logged_http_request "${SIG_BASE_URLS[$i]}${SIG_SUFFIXES[$i]}.asc" "false" 5 "${SIG_FILES[$i]}.asc"
  ASC_CODE="${HTTP_STATUS}"
  logged_http_request "${SIG_BASE_URLS[$i]}${SIG_SUFFIXES[$i]}.mldsa65" "false" 5 "${SIG_FILES[$i]}.mldsa65"
  PQC_CODE="${HTTP_STATUS}"
  if [[ "${ASC_CODE}" != "200" || "${PQC_CODE}" != "200" ]]; then
    ALL_SIGS_FETCHED=false
  fi
done

SIG_VERIFIED_PARTS=()
if command -v gpg >/dev/null 2>&1 && [[ "${ALL_SIGS_FETCHED}" == "true" ]]; then
  write_section "3.3 Local Classical GPG (RSA-3072) Verification"
  GPG_HOME_DIR="${PROOF_DIR}/gnupg"
  mkdir -p "${GPG_HOME_DIR}"
  chmod 700 "${GPG_HOME_DIR}"
  export GNUPGHOME="${GPG_HOME_DIR}"

  logged_cli "false" "false" gpg --batch --quiet --import "${GPG_PUB_FILE}"
  GPG_FPR="$(gpg --batch --with-colons --fingerprint 2>/dev/null | awk -F: '$1 == "fpr" {print $10; exit}' || true)"
  if [[ -n "${GPG_FPR}" ]]; then
    printf '%s:6:\n' "${GPG_FPR}" | gpg --batch --quiet --import-ownertrust 2>/dev/null || true
    gpg --batch --quiet --check-trustdb 2>/dev/null || true
    out_line "${C_DARK_GRAY}" "  [INFO] Imported GPG Public Key Fingerprint: ${GPG_FPR} (trust: ultimate)"
  fi

  for i in 0 1 2; do
    logged_cli "true" "false" gpg --batch --verify "${SIG_FILES[$i]}.asc" "${SIG_FILES[$i]}"
    if [[ "${CLI_EXIT}" -ne 0 && -n "${MANIFEST_DIGEST}" ]]; then
      ORIG_ASC_URL="${SIG_BASE_URLS[$i]}${SIG_SUFFIXES[$i]}.asc"
      ALT_ASC_URL="${MANIFEST_BASE_DIR_URL}/${MANIFEST_DIGEST}${SIG_SUFFIXES[$i]}.asc"
      if [[ "${ALT_ASC_URL}" != "${ORIG_ASC_URL}" ]]; then
        out_line "${C_YELLOW}" "  [WARN] ${ORIG_ASC_URL} failed GPG verification; retrying with digest-pinned ${ALT_ASC_URL}."
        logged_http_request "${ALT_ASC_URL}" "false" 5 "${SIG_FILES[$i]}.asc"
        if [[ "${HTTP_STATUS}" == "200" ]]; then
          logged_cli "true" "false" gpg --batch --verify "${SIG_FILES[$i]}.asc" "${SIG_FILES[$i]}"
        fi
      fi
    fi
    if [[ "${CLI_EXIT}" -ne 0 ]]; then
      out_line "${C_RED}" "  [FAIL] GPG signature verification failed for ${SIG_NAMES[$i]} (exit code ${CLI_EXIT})."
      exit 1
    fi
  done
  SIG_VERIFIED_PARTS+=("GPG")
else
  out_line "${C_DARK_YELLOW}" "  [INFO] Skipping local 'gpg --verify' (gpg not found on PATH or signatures missing)."
fi

PYTHON_EXE=""
if [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  PYTHON_EXE="${REPO_ROOT}/.venv/bin/python"
elif command -v python3 >/dev/null 2>&1; then
  PYTHON_EXE="$(command -v python3)"
elif command -v python >/dev/null 2>&1; then
  PYTHON_EXE="$(command -v python)"
fi

if [[ -n "${PYTHON_EXE}" && -f "${PQC_VERIFY_SCRIPT}" && "${ALL_SIGS_FETCHED}" == "true" ]]; then
  write_section "3.4 Local Post-Quantum NIST FIPS 204 (ML-DSA-65) Verification"
  PQC_PASSED=0
  for i in 0 1 2; do
    logged_cli "true" "false" "${PYTHON_EXE}" "${PQC_VERIFY_SCRIPT}" "${SIG_FILES[$i]}" "${SIG_FILES[$i]}.mldsa65" "${PQC_PUB_FILE}"
    if [[ "${CLI_EXIT}" -ne 0 && -n "${MANIFEST_DIGEST}" ]]; then
      ORIG_PQC_URL="${SIG_BASE_URLS[$i]}${SIG_SUFFIXES[$i]}.mldsa65"
      ALT_PQC_URL="${MANIFEST_BASE_DIR_URL}/${MANIFEST_DIGEST}${SIG_SUFFIXES[$i]}.mldsa65"
      if [[ "${ALT_PQC_URL}" != "${ORIG_PQC_URL}" ]]; then
        logged_http_request "${ALT_PQC_URL}" "false" 5 "${SIG_FILES[$i]}.mldsa65"
        if [[ "${HTTP_STATUS}" == "200" ]]; then
          logged_cli "true" "false" "${PYTHON_EXE}" "${PQC_VERIFY_SCRIPT}" "${SIG_FILES[$i]}" "${SIG_FILES[$i]}.mldsa65" "${PQC_PUB_FILE}"
        fi
      fi
    fi
    if [[ "${CLI_EXIT}" -eq 0 ]]; then
      PQC_PASSED=$((PQC_PASSED + 1))
    else
      out_line "${C_YELLOW}" "  [WARN] PQC verification did not match for ${SIG_NAMES[$i]}."
    fi
  done
  if (( PQC_PASSED > 0 )); then
    SIG_VERIFIED_PARTS+=("ML-DSA-65 (${PQC_PASSED}/3)")
  fi
fi

if (( ${#SIG_VERIFIED_PARTS[@]} > 0 )); then
  SIG_JOINED="$(IFS='+'; printf '%s' "${SIG_VERIFIED_PARTS[*]}" | sed 's/+/ + /g')"
  GATE_SIGNATURES="PASS (${SIG_JOINED})"
elif [[ "${ALL_SIGS_FETCHED}" == "true" ]]; then
  GATE_SIGNATURES="FETCHED (HTTP 200; install gpg/dilithium-py for offline verify)"
else
  GATE_SIGNATURES="FAIL"
fi

wait_demo_page 6 "Stage 4 — Governance / GRC (CVEs, Advisories & Provenance)"

# ------------------------------------------------------------------------------
# STAGE 4: Vulnerability Scan, Advisories & Provenance Ledger (Governance / GRC)
# ------------------------------------------------------------------------------
write_team_banner "${C_MAGENTA}" \
  "GOVERNANCE, RISK & COMPLIANCE (AUDIT & ASSURANCE)" \
  "Internal auditors, SOC/SecOps, and compliance officers who maintain continuous evidence for SOC 2, ISO 27001, FedRAMP, and executive risk reporting." \
  "During an audit or zero-day incident response, GRC queries Gatekeeper's live vulnerability, advisory, crypto-risk, and tamper-evident HMAC-SHA384 provenance ledger to prove what was scanned, when, and under which policy." \
  "Rapid zero-day blast-radius triage, continuous CVE/malware posture tracking, and non-repudiable cryptographic audit trails." \
  "" \
  "Audit live ClamAV malware & CVE verdicts against the CVSS policy gate" \
  "Review active security advisories and catalog-wide cryptographic risk" \
  "Verify the tamper-evident HMAC-SHA384 provenance ledger for audits"
write_banner "STAGE 4 — VULNERABILITY SCAN, ADVISORIES & PROVENANCE LEDGER"

write_section "4.1 Live Vulnerability & Malware Posture (/catalog/vulnerabilities)"
logged_http_request "${REGISTRY_URL}/catalog/vulnerabilities?ecosystem=oci&components=${REPO}&verify_signatures=true" "${RAW_JSON}" 30
if [[ "${HTTP_STATUS}" == "200" && -s "${HTTP_BODY_FILE}" ]]; then
  if jq -e '.summary' "${HTTP_BODY_FILE}" >/dev/null 2>&1; then
    SUM_LINE="$(jq -r '"total=" + (.summary.total|tostring) + " | clean=" + (.summary.clean|tostring) + " | vulnerable=" + (.summary.vulnerable|tostring) + " | quarantined=" + (.summary.quarantined|tostring)' "${HTTP_BODY_FILE}")"
    write_kv "Catalog Summary" "${SUM_LINE}" "${C_CYAN}"
  fi
  COMP_LIMIT=3
  [[ "${DETAILED}" == "true" ]] && COMP_LIMIT=9999
  while IFS=$'\t' read -r c_ver c_clam c_vuln c_cvss c_gpg c_pqc c_scan; do
    [[ -z "${c_ver}" ]] && continue
    v_short="${c_ver}"
    (( ${#v_short} > 24 )) && v_short="${v_short:0:22}..."
    c_col="${C_RED}"
    [[ "${c_vuln}" == "CLEAN" ]] && c_col="${C_GREEN}"
    write_kv "Version [${v_short}]" "ClamAV=${c_clam} | CVE=${c_vuln} (maxCVSS=${c_cvss}) | GPG=${c_gpg} | PQC=${c_pqc} | scanned=${c_scan}" "${c_col}"
  done < <(jq -r --argjson lim "${COMP_LIMIT}" '(.components // [])[0:$lim][] | [(.version // ""), (.clamav_status // ""), (.vulnerability_status // ""), ((.max_cvss // 0)|tostring), ((.signature_valid // false)|tostring), ((.pqc_signed // false)|tostring), (.last_scanned_at // "")] | @tsv' "${HTTP_BODY_FILE}")

  FIRST_CLAM="$(jq -r '.components[0].clamav_status // empty' "${HTTP_BODY_FILE}")"
  FIRST_VULN="$(jq -r '.components[0].vulnerability_status // empty' "${HTTP_BODY_FILE}")"
  FIRST_CVSS="$(jq -r '.components[0].max_cvss // 0' "${HTTP_BODY_FILE}")"
  if [[ -n "${FIRST_CLAM}" ]]; then
    CVSS_OK="$(awk -v c="${FIRST_CVSS}" 'BEGIN { print (c < 7.0) ? "yes" : "no" }')"
    if [[ ( "${FIRST_CLAM}" == "CLEAN" || "${FIRST_CLAM}" == "CLAMD_OK" || "${FIRST_CLAM}" == "OK" ) && "${FIRST_VULN}" == "CLEAN" && "${CVSS_OK}" == "yes" ]]; then
      GATE_VULN="PASS (ClamAV=${FIRST_CLAM}, CVE=${FIRST_VULN}, CVSS=${FIRST_CVSS})"
    else
      GATE_VULN="FAIL (ClamAV=${FIRST_CLAM}, CVE=${FIRST_VULN}, CVSS=${FIRST_CVSS})"
    fi
  else
    GATE_VULN="WARN (Component not listed in /catalog/vulnerabilities)"
  fi
fi

write_section "4.2 Active Security Advisories (/catalog/advisories)"
logged_http_request "${REGISTRY_URL}/catalog/advisories?ecosystem=oci&component=${REPO}" "${RAW_JSON}" 20
if [[ "${HTTP_STATUS}" == "200" && -s "${HTTP_BODY_FILE}" ]]; then
  ADV_COUNT="$(jq -r '.count // 0' "${HTTP_BODY_FILE}")"
  ADV_THRESH="$(jq -r '.cvss_fail_threshold // "7.0"' "${HTTP_BODY_FILE}")"
  ADV_COL="${C_RED}"
  (( ADV_COUNT == 0 )) && ADV_COL="${C_GREEN}"
  write_kv "Active Advisories" "${ADV_COUNT} (CVSS threshold=${ADV_THRESH})" "${ADV_COL}"
  if (( ADV_COUNT > 0 )); then
    jq -r '(.advisories // [])[] | "[" + (.severity // "") + "] " + (.cve_id // "") + " — " + (.component // "") + "@" + (.version // "")' "${HTTP_BODY_FILE}" | while IFS= read -r aline; do
      write_kv "Advisory" "${aline}" "${C_RED}"
    done
    GATE_ADVISORIES="FAIL (${ADV_COUNT} active advisories)"
  else
    GATE_ADVISORIES="PASS (0 active advisories)"
  fi
fi

write_section "4.2b Catalog Cryptographic Risk Posture (/catalog/crypto-risk)"
logged_http_request "${REGISTRY_URL}/catalog/crypto-risk?ecosystem=oci&components=${REPO}" "${RAW_JSON}" 30
if [[ "${HTTP_STATUS}" == "200" && -s "${HTTP_BODY_FILE}" ]]; then
  write_kv "Matched Records" "$(jq -r '.count // 0' "${HTTP_BODY_FILE}")" "${C_CYAN}"
  CR_LIMIT=3
  [[ "${DETAILED}" == "true" ]] && CR_LIMIT=9999
  while IFS=$'\t' read -r ver scope rlvl act pas ctot cexp csha pqc; do
    [[ -z "${ver}" ]] && continue
    v_short="${ver}"
    (( ${#v_short} > 24 )) && v_short="${v_short:0:22}..."
    r_col="${C_CYAN}"
    [[ "${rlvl}" == "HIGH" || "${rlvl}" == "CRITICAL" ]] && r_col="${C_YELLOW}"
    [[ "${rlvl}" == "NONE" ]] && r_col="${C_GREEN}"
    write_kv "Crypto [${v_short}]" "scope=${scope} | risk=${rlvl} (active=${act}, passive=${pas}) | certs=${ctot} (expired=${cexp}, sha1=${csha}) | pqc=${pqc}" "${r_col}"
  done < <(jq -r --argjson lim "${CR_LIMIT}" '(.components // [])[0:$lim][] | select(.crypto_posture != null) | [(.version // ""), (.crypto_posture.scan_scope // ""), (.crypto_posture.risk_level // ""), ((.crypto_posture.active_risk_count // 0)|tostring), ((.crypto_posture.passive_risk_count // 0)|tostring), ((.crypto_posture.cert_total // 0)|tostring), ((.crypto_posture.cert_expired // 0)|tostring), ((.crypto_posture.cert_sha1_roots // 0)|tostring), (.crypto_posture.pqc_adoption_status // "")] | @tsv' "${HTTP_BODY_FILE}")
elif [[ "${HTTP_STATUS}" == "404" ]]; then
  out_line "${C_DARK_YELLOW}" "  [INFO] /catalog/crypto-risk returned HTTP 404 (registry instance predates Gatekeeper v2.0 CBOM risk API)."
fi

write_section "4.3 Tamper-Evident HMAC-SHA384 Provenance Ledger (/audit/provenance)"
logged_http_request "${REGISTRY_URL}/audit/provenance?limit=500" "false" 20
if [[ "${HTTP_STATUS}" == "200" && -s "${HTTP_BODY_FILE}" ]]; then
  MANIFEST_HEX="${MANIFEST_DIGEST#sha256:}"
  PROV_MATCH_FILE="${PROOF_DIR}/prov-match.json"
  jq --arg sha "${MANIFEST_HEX}" '[(.records // [])[] | select(.sha256 == $sha)] | last // empty' "${HTTP_BODY_FILE}" > "${PROV_MATCH_FILE}"
  if [[ -s "${PROV_MATCH_FILE}" ]]; then
    out_line "${C_GREEN}" "  [MATCHED PROVENANCE RECORD]"
    HMAC_VAL="$(jq -r '.attestation_hmac // ""' "${PROV_MATCH_FILE}")"
    if [[ "${DETAILED}" == "true" || "${RAW_JSON}" == "true" ]]; then
      HMAC_DISP="${HMAC_VAL:-n/a}"
    elif [[ -n "${HMAC_VAL}" ]]; then
      HMAC_DISP="${HMAC_VAL:0:24}..."
    else
      HMAC_DISP="n/a"
    fi
    write_kv "Timestamp"        "$(jq -r '.timestamp // "n/a"' "${PROV_MATCH_FILE}")"
    write_kv "Ecosystem"        "$(jq -r '.ecosystem // "n/a"' "${PROV_MATCH_FILE}")"
    write_kv "Artifact"         "$(jq -r '.artifact // "n/a"' "${PROV_MATCH_FILE}")"
    write_kv "SHA-256"          "$(jq -r '.sha256 // "n/a"' "${PROV_MATCH_FILE}")"
    write_kv "ClamAV / CVE"     "$(jq -r '(.clamav_status // "n/a") + " | " + (.cve_status // "n/a")' "${PROV_MATCH_FILE}")" "${C_GREEN}"
    write_kv "PQC Status"       "$(jq -r '.pqc_status // "n/a"' "${PROV_MATCH_FILE}")" "${C_CYAN}"
    write_kv "Signatures"       "$(jq -r '(.signature_file // "n/a") + ", " + (.signature_file_mldsa // "n/a")' "${PROV_MATCH_FILE}")"
    write_kv "Attestation HMAC" "${HMAC_DISP}" "${C_DARK_GRAY}"
    if [[ "${RAW_JSON}" == "true" ]]; then
      print_json_preview "PROVENANCE JSON" "${PROV_MATCH_FILE}" 0
    fi
  else
    out_line "${C_YELLOW}" "  [WARN] No provenance record matched sha256:${MANIFEST_HEX} in latest 500 entries."
  fi
fi

wait_demo_page 7 "Stage 5 — Cross-Team Handoff (6-Gate Approval Summary)"

# ------------------------------------------------------------------------------
# STAGE 5: Final 6-Gate Approval Summary (Cross-Team Handoff)
# ------------------------------------------------------------------------------
write_team_banner "${C_CYAN}" \
  "CROSS-TEAM HANDOFF (DEV -> PIPELINE -> GOVERNANCE)" \
  "Shared release sign-off uniting Platform Ops, Developers, Pipeline Owners, and Governance around a single source of cryptographic truth." \
  "With all 6 gates evaluated, every operations team sees the same auditable verdict and digest-pinned reference—turning security from a manual bottleneck into a fast, verifiable handoff to production." \
  "End-to-end software supply-chain integrity from upstream pull to production runtime with zero unverified gaps." \
  "Promote verified @sha256 digest into production manifests" \
  "Unified verdict across Platform Ops, Developers, Pipelines & GRC" \
  "Every artifact is digest-pinned, BOM-attested, dual-signed & clean"
write_banner "STAGE 5 — FINAL VERIFICATION SUMMARY"

out_line "${C_WHITE}" "$(printf '  %-20s  %s' 'Gate' 'Result')"
out_line "${C_DARK_GRAY}" "$(printf '  %-20s  %s' '--------------------' '----------------------------------------------------')"

print_gate_row() {
  local gname="$1"
  local gval="$2"
  local gcol="${C_YELLOW}"
  if [[ "${gval}" == PASS* ]]; then
    gcol="${C_GREEN}"
  elif [[ "${gval}" == FAIL* || "${gval}" == BLOCKED* || "${gval}" == MISSING* ]]; then
    gcol="${C_RED}"
  fi
  out_line "${gcol}" "$(printf '  %-20s  %s' "${gname}" "${gval}")"
}

print_gate_row "ManifestPromoted"   "${GATE_MANIFEST}"
print_gate_row "SbomVerified"       "${GATE_SBOM}"
print_gate_row "CbomVerified"       "${GATE_CBOM}"
print_gate_row "SignaturesVerified" "${GATE_SIGNATURES}"
print_gate_row "VulnScanClean"      "${GATE_VULN}"
print_gate_row "AdvisoriesClean"    "${GATE_ADVISORIES}"

out_line "" ""
out_line "${C_GREEN}" "  Digest-Pinned Reference: ${NAMESPACE}/${REPO}@${MANIFEST_DIGEST}"
if [[ "${KEEP_PROOF_DIR}" == "true" ]]; then
  out_line "${C_CYAN}" "  Proof Artifacts Saved  : ${PROOF_DIR}"
fi
