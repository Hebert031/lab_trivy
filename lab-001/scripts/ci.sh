#!/usr/bin/env bash
set -euo pipefail

# -------------------------
# Config (HOST)
# -------------------------
IMAGE="${IMAGE:-sec-lab-app:0.1.0}"
SEVERITY="${SEVERITY:-HIGH,CRITICAL}"

CACHE_DIR="${TRIVY_CACHE_DIR:-$PWD/.trivycache}"
REPORT_DIR="${REPORT_DIR:-$PWD/reports}"

TEMPLATE_DIR="${TEMPLATE_DIR:-$PWD/templates}"
TEMPLATE_FILE="${TEMPLATE_FILE:-$TEMPLATE_DIR/html.tpl}"
TEMPLATE_URL="${TEMPLATE_URL:-https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/html.tpl}"

# K8s
K8S_SCAN="${K8S_SCAN:-1}"            # 1 = habilita scan do cluster
K8S_CONTEXT="${K8S_CONTEXT:-}"       # se vazio, pega do kubectl
K8S_SEVERITY="${K8S_SEVERITY:-}"     # se vazio, usa SEVERITY
K8S_EXIT_CODE="${K8S_EXIT_CODE:-0}"  # 0 = não quebra por findings no cluster

TRIVY_IMAGE="${TRIVY_IMAGE:-aquasec/trivy:latest}"

mkdir -p "$CACHE_DIR" "$REPORT_DIR" "$TEMPLATE_DIR"

# -------------------------
# Config (CONTAINER paths)
# -------------------------
WORKDIR_C="/work"
CACHE_DIR_C="/root/.cache"
REPORT_DIR_C="$WORKDIR_C/reports"
TEMPLATE_FILE_C="$WORKDIR_C/templates/html.tpl"

# -------------------------
# Helpers
# -------------------------
log() { printf "\n[%s] %s\n" "$(date '+%H:%M:%S')" "$*"; }

ensure_template() {
  if [[ -f "$TEMPLATE_FILE" ]]; then return 0; fi
  log "Baixando template HTML do Trivy -> $TEMPLATE_FILE"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$TEMPLATE_URL" -o "$TEMPLATE_FILE"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$TEMPLATE_FILE" "$TEMPLATE_URL"
  else
    echo "ERRO: preciso de curl ou wget para baixar o template: $TEMPLATE_URL" >&2
    exit 2
  fi
}

trivy_repo() {
  docker run --rm \
    -v "$PWD:$WORKDIR_C" -w "$WORKDIR_C" \
    -v "$CACHE_DIR:$CACHE_DIR_C" \
    -e TRIVY_NO_PROGRESS=true \
    "$TRIVY_IMAGE" "$@"
}

trivy_docker() {
  docker run --rm \
    -v /var/run/docker.sock:/var/run/docker.sock \
    -v "$PWD:$WORKDIR_C" -w "$WORKDIR_C" \
    -v "$CACHE_DIR:$CACHE_DIR_C" \
    -e TRIVY_NO_PROGRESS=true \
    "$TRIVY_IMAGE" "$@"
}

convert_html() {
  local json_c="$1"
  local html_c="$2"
  trivy_repo convert --format template --template "@$TEMPLATE_FILE_C" -o "$html_c" "$json_c" || true
}

# roda comando "gate" (exit-code 1) sem matar o script na primeira falha,
# pra ainda gerar os HTMLs e o dashboard
run_gate() {
  local label="$1"; shift
  set +e
  "$@"
  local rc=$?
  set -e
  if [[ $rc -ne 0 ]]; then
    log "Gate FAIL em: $label"
    status=1
  fi
  return 0
}

# -------------------------
# Pipeline
# -------------------------
ensure_template

log "1) Build image: $IMAGE"
docker build -t "$IMAGE" .

status=0

log "2) Trivy FS -> JSON + HTML"
FS_JSON_C="$REPORT_DIR_C/trivy-fs.json"
FS_HTML_C="$REPORT_DIR_C/trivy-fs.html"
run_gate "trivy fs" trivy_repo fs --scanners vuln,misconfig,secret --severity "$SEVERITY" --exit-code 1 --format json -o "$FS_JSON_C" .
convert_html "$FS_JSON_C" "$FS_HTML_C"

log "3) Trivy Config (k8s manifests) -> JSON + HTML"
CFG_JSON_C="$REPORT_DIR_C/trivy-config.json"
CFG_HTML_C="$REPORT_DIR_C/trivy-config.html"
run_gate "trivy config" trivy_repo config --severity "$SEVERITY" --exit-code 1 --format json -o "$CFG_JSON_C" ./k8s
convert_html "$CFG_JSON_C" "$CFG_HTML_C"

log "4) Trivy Image -> JSON + HTML"
IMG_JSON_C="$REPORT_DIR_C/trivy-image.json"
IMG_HTML_C="$REPORT_DIR_C/trivy-image.html"
run_gate "trivy image" trivy_docker image --ignore-unfixed --severity "$SEVERITY" --exit-code 1 --format json -o "$IMG_JSON_C" "$IMAGE"
convert_html "$IMG_JSON_C" "$IMG_HTML_C"

log "5) SBOM (CycloneDX) -> sbom.cdx.json"
trivy_docker image --format cyclonedx --output "$WORKDIR_C/sbom.cdx.json" "$IMAGE"

log "6) SARIF -> trivy-results.sarif"
trivy_docker image --format sarif --output "$WORKDIR_C/trivy-results.sarif" "$IMAGE"

# -------------------------
# K8s scan + HTML moderno (opcional)
# -------------------------
if [[ "$K8S_SCAN" == "1" ]]; then
  if [[ -z "${K8S_CONTEXT}" ]]; then
    K8S_CONTEXT="$(kubectl config current-context 2>/dev/null || true)"
  fi

  if [[ -n "${K8S_CONTEXT}" ]]; then
    [[ -z "${K8S_SEVERITY}" ]] && K8S_SEVERITY="$SEVERITY"

    log "7) Trivy K8s -> summary (txt) + HTML"
    K8S_TXT="$REPORT_DIR/trivy-k8s.txt"
    K8S_HTML="$REPORT_DIR/trivy-k8s.html"

    set +e
    docker run --rm --network host \
      -v /var/run/docker.sock:/var/run/docker.sock \
      -v "$HOME/.kube:/root/.kube:ro" \
      -v "$CACHE_DIR:$CACHE_DIR_C" \
      -e TRIVY_NO_PROGRESS=true \
      "$TRIVY_IMAGE" \
      k8s "$K8S_CONTEXT" --report summary --severity "$K8S_SEVERITY" --exit-code "$K8S_EXIT_CODE" \
      | tee "$K8S_TXT"
    rc=$?
    set -e
    [[ $rc -ne 0 && "$K8S_EXIT_CODE" == "1" ]] && status=1

    # HTML moderno: usa k8s_report.py se existir
    if [[ -x "./scripts/k8s_report.py" ]]; then
      ./scripts/k8s_report.py "$K8S_TXT" "$K8S_HTML" || true
    else
      # fallback simples (pre)
      python3 - <<'PY'
from pathlib import Path
import html, datetime
txt = Path("reports/trivy-k8s.txt").read_text(encoding="utf-8", errors="replace")
now = datetime.datetime.now().isoformat(timespec="seconds")
Path("reports/trivy-k8s.html").write_text(
  "<!doctype html><meta charset='utf-8'>"
  "<title>Trivy K8s</title>"
  "<pre style='white-space:pre-wrap;font-family:monospace'>" + html.escape(txt) + "</pre>",
  encoding="utf-8"
)
print("OK: reports/trivy-k8s.html")
PY
    fi
  else
    log "7) Trivy K8s: pulando (não achei context do kubectl)"
  fi
fi

# -------------------------
# SBOM HTML (opcional)
# -------------------------
if [[ -x "./scripts/sbom_report.py" && -f "sbom.cdx.json" ]]; then
  log "7.1) SBOM -> HTML"
  ./scripts/sbom_report.py sbom.cdx.json "$REPORT_DIR/sbom.html" || true
fi

# -------------------------
# Dashboard (opcional)
# -------------------------
if [[ -x "./scripts/make_dashboard.py" ]]; then
  log "7.2) Dashboard -> reports/index.html"
  ./scripts/make_dashboard.py || true
fi

# -------------------------
# Resultado
# -------------------------
log "8) Resultado"
echo "Relatórios:"
echo " - $REPORT_DIR/trivy-fs.html"
echo " - $REPORT_DIR/trivy-config.html"
echo " - $REPORT_DIR/trivy-image.html"
[[ -f "$REPORT_DIR/trivy-k8s.html" ]] && echo " - $REPORT_DIR/trivy-k8s.html"
[[ -f "$REPORT_DIR/sbom.html" ]] && echo " - $REPORT_DIR/sbom.html"
[[ -f "$REPORT_DIR/index.html" ]] && echo " - $REPORT_DIR/index.html (Dashboard)"
echo "Artefatos:"
echo " - $PWD/sbom.cdx.json"
echo " - $PWD/trivy-results.sarif"

if [[ $status -ne 0 ]]; then
  echo ""
  echo "❌ Gate falhou (findings em $SEVERITY). Veja: $REPORT_DIR"
  exit 1
fi

echo ""
echo "✅ OK: sem findings em $SEVERITY. Veja: $REPORT_DIR"