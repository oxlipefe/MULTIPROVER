#!/usr/bin/env bash
# El diferencial contra la spec ejecutable de Ethereum, como segundo juez además
# de revm: exporta los casos de `fixtures/diff/` y las semillas del fuzzer con lo
# que dieron los dos motores, y los corre por el `t8n` de `execution-specs`.
#
# Uso: scripts/spec-oracle.sh <dir-de-trabajo> [fork]
#
#   <dir-de-trabajo>  afuera del repo; ahí quedan el clon, el entorno de Python,
#                     los casos y el reporte (~400 MB). Se reusa entre corridas.
#   [fork]            corre todos los casos del motor en ese fork (`Amsterdam`)
#                     en vez del que declara cada uno.
#
# Sale con 0 solo si la spec corrió todos los casos, no menos que el piso medido,
# y los dos motores coinciden con ella en todos. No es parte de CI ni del build.
set -euo pipefail

# --- pineo ---
# El mismo release del que salen los fixtures (`fetch-eest.sh`), por commit: un
# tag se puede mover. Las dependencias salen del `uv.lock` de ese commit.
SPEC_REPO="https://github.com/ethereum/execution-specs"
SPEC_TAG="tests@v21.0.3"
SPEC_COMMIT="391d8a05d5cb182542ac7e7330c858b6ee03f990"
UV_VERSION="0.14.0"

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "uso: $0 <dir-de-trabajo> [fork]" >&2
  exit 2
fi
FORK="${2:-}"
case "${FORK}" in
  "" | Paris | Shanghai | Cancun | Prague | Osaka | BPO1 | BPO2 | Amsterdam) ;;
  *)
    echo "ERROR: fork desconocido: ${FORK}" >&2
    exit 2
    ;;
esac
# El entorno del usuario no puede cambiar qué spec se importa.
unset PYTHONPATH PYTHONHOME
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$1"
WORK="$(cd "$1" && pwd)"
SRC="${WORK}/src"
VENV="${WORK}/venv"
PYTHON="${PYTHON:-python3}"

if [[ ! -d "${SRC}/.git" ]]; then
  git clone --quiet --filter=blob:none --no-checkout "${SPEC_REPO}" "${SRC}"
fi
git -C "${SRC}" cat-file -e "${SPEC_COMMIT}^{commit}" 2>/dev/null ||
  git -C "${SRC}" fetch --quiet --tags origin "${SPEC_COMMIT}"
if [[ "$(git -C "${SRC}" rev-parse --verify --quiet "refs/tags/${SPEC_TAG}^{commit}")" != "${SPEC_COMMIT}" ]]; then
  echo "ERROR: el tag ${SPEC_TAG} no apunta a ${SPEC_COMMIT} (fail-closed)" >&2
  exit 1
fi
git -C "${SRC}" checkout --quiet --detach "${SPEC_COMMIT}"
# Un clon con cambios o archivos de más no es la spec pineada.
if [[ -n "$(git -C "${SRC}" status --porcelain --untracked-files=all)" ]]; then
  echo "ERROR: ${SRC} tiene cambios o archivos sin trackear sobre ${SPEC_COMMIT} (fail-closed)" >&2
  exit 1
fi

if [[ ! -x "${WORK}/boot/bin/uv" ]]; then
  "${PYTHON}" -m venv "${WORK}/boot"
  "${WORK}/boot/bin/pip" install --quiet --no-cache-dir --disable-pip-version-check \
    "uv==${UV_VERSION}"
fi
UV_CACHE_DIR="${WORK}/uv-cache" UV_PROJECT_ENVIRONMENT="${VENV}" \
  UV_PYTHON_DOWNLOADS=never "${WORK}/boot/bin/uv" sync --quiet --project "${SRC}" \
  --frozen --no-dev --package ethereum-execution-testing --python "${PYTHON}"

run_python() { "${VENV}/bin/python" -I -B "$@"; }
export_cases() {
  # Sin el `rm`, una exportación que falla dejaría juzgar los casos de otra corrida.
  rm -f "$1"
  cargo run --quiet --release --manifest-path "${REPO_ROOT}/Cargo.toml" \
    -p conformance --features diff-revm -- --spec-export "$@"
}

CASES="${WORK}/cases.jsonl"
export_cases "${CASES}"
run_python "${REPO_ROOT}/scripts/spec-oracle-check.py" "${CASES}"
if [[ -n "${FORK}" ]]; then
  CASES="${WORK}/cases-${FORK}.jsonl"
  export_cases "${CASES}" "${FORK}"
fi

REPORT="${WORK}/report${FORK:+-${FORK}}.txt"
rm -f "${REPORT}"
echo "spec: ${SPEC_TAG} (${SPEC_COMMIT}); reporte: ${REPORT}"
run_python "${REPO_ROOT}/scripts/spec-oracle.py" "${CASES}" ${FORK:+"${FORK}"} | tee "${REPORT}"
