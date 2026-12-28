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
# Sale con 0 solo si la spec corrió todos los casos y los dos motores coinciden
# con ella en todos. No es parte de CI ni del build.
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
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$1"
WORK="$(cd "$1" && pwd)"
FORK="${2:-}"
SRC="${WORK}/src"
VENV="${WORK}/venv"
PYTHON="${PYTHON:-python3}"

if [[ ! -d "${SRC}/.git" ]]; then
  git clone --quiet --filter=blob:none --no-checkout "${SPEC_REPO}" "${SRC}"
fi
git -C "${SRC}" cat-file -e "${SPEC_COMMIT}^{commit}" 2>/dev/null ||
  git -C "${SRC}" fetch --quiet origin "${SPEC_COMMIT}"
git -C "${SRC}" checkout --quiet --detach "${SPEC_COMMIT}"
# Un clon con cambios locales no es la spec pineada.
if [[ -n "$(git -C "${SRC}" status --porcelain --untracked-files=no)" ]]; then
  echo "ERROR: ${SRC} tiene cambios sobre ${SPEC_COMMIT} (fail-closed)" >&2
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

CASES="${WORK}/cases${FORK:+-${FORK}}.jsonl"
REPORT="${WORK}/report${FORK:+-${FORK}}.txt"
# Sin esto, una exportación que falla dejaría juzgar los casos de otra corrida.
rm -f "${CASES}" "${REPORT}"
cargo run --quiet --release --manifest-path "${REPO_ROOT}/Cargo.toml" \
  -p conformance --features diff-revm -- --spec-export "${CASES}" ${FORK:+"${FORK}"}

echo "spec: ${SPEC_TAG} (${SPEC_COMMIT}); reporte: ${REPORT}"
"${VENV}/bin/python" "${REPO_ROOT}/scripts/spec-oracle.py" "${CASES}" | tee "${REPORT}"
