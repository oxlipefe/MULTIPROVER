#!/usr/bin/env bash
# Deja lista una caja Ubuntu 24.04 x86_64 recién creada para correr
# `scripts/box-run.sh`: paquetes, Docker, driver de NVIDIA (si es de GPU), las
# imágenes de `ere` por digest, el árbol, los ELF pineados y los bloques.
#
# Se corre como root desde el paquete que arma `scripts/box-pack.sh`:
#   nohup bash provision.sh <gpu|cpu> --seguir > /dev/null 2>&1 &
#
#   --seguir   al terminar arranca la corrida. Si el driver pide un reinicio, la
#              caja se reinicia sola y retoma acá (una línea en /etc/cron.d).
#   --ensayo   no instala, no baja imágenes y no reinicia: verifica el paquete,
#              arma el árbol y compila. Sirve en cualquier máquina.
#
# Es reanudable: cada paso deja una marca y no se repite. Todo lo que la caja
# produce va a un solo directorio, `$BASE/resultados`.
set -Eeuo pipefail

CAJA="${1:-}"
[[ "$CAJA" == gpu || "$CAJA" == cpu ]] || { echo "uso: provision.sh <gpu|cpu> [--seguir] [--ensayo]" >&2; exit 2; }
shift
SEGUIR=0
ENSAYO=0
for a in "$@"; do
  case "$a" in
    --seguir) SEGUIR=1 ;;
    --ensayo) ENSAYO=1 ;;
    *) echo "error: argumento desconocido: $a" >&2; exit 2 ;;
  esac
done

PAQUETE=$(cd -- "$(dirname -- "$0")" && pwd)
BASE="${MULTIPROVER_BASE:-/opt/multiprover}"
RES="$BASE/resultados"
MARCAS="$RES/provision"
ARBOL="$BASE/repo"
CRON=/etc/cron.d/multiprover-caja
REGISTRO=ghcr.io/eth-act/ere
TAG=4d21321
# Un reinicio alcanza para cargar el driver; dos es un driver que no anda.
MAX_REINICIOS=1
DRIVER_PROBADO=595-server
mkdir -p "$MARCAS"
exec >> "$MARCAS/log" 2>&1
echo "== $(date -u +%FT%TZ) provision $CAJA (ensayo=$ENSAYO)"

sha256_verificar() { if command -v sha256sum >/dev/null 2>&1; then sha256sum -c "$1"; else shasum -a 256 -c "$1"; fi; }

fallo() {
  echo "error: provision: $*"
  echo "$(date -u +%FT%TZ) $*" > "$RES/PROVISION-FALLO"
  exit 1
}
trap 'fallo "línea $LINENO"' ERR

# El reloj de la caja: su plazo corre desde que arrancó, no desde este script.
if [[ ! -f "$RES/inicio" ]]; then
  if [[ $ENSAYO -eq 0 ]]; then date -d "$(uptime -s)" +%s > "$RES/inicio"; else date +%s > "$RES/inicio"; fi
fi

paso() { # $1=nombre $2...=comando; no repite lo ya hecho
  local n="$1" t0; shift
  [[ -f "$MARCAS/$n.ok" ]] && { echo "-- $n: ya hecho"; return 0; }
  t0=$(date +%s)
  echo "-- $n"
  "$@"
  echo "$(( $(date +%s) - t0 )) s" > "$MARCAS/$n.ok"
  echo "-- $n: $(cat "$MARCAS/$n.ok")"
}

apt_() {
  DEBIAN_FRONTEND=noninteractive timeout 900 apt-get -y -o Acquire::http::Timeout=20 \
    -o Acquire::Retries=5 -o DPkg::Lock::Timeout=300 "$@"
}
paquete() { (cd "$PAQUETE" && sha256_verificar SHA256SUMS); }
base_apt() {
  # Una actualización automática a mitad de corrida reinicia Docker o cambia el
  # driver debajo de un `prove`.
  systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service || true
  apt_ update
  apt_ install build-essential pkg-config libssl-dev git curl ca-certificates gnupg docker.io
  systemctl enable --now docker
}
driver() {
  local v
  apt_ install ubuntu-drivers-common
  # La serie con la que ya se probó en una A100; si el archivo no la trae, la que
  # recomiende la distribución.
  timeout 1200 ubuntu-drivers install --gpgpu "nvidia:$DRIVER_PROBADO" || timeout 1200 ubuntu-drivers install --gpgpu
  # `--gpgpu` no trae `nvidia-smi`: va en otro paquete, de la misma versión.
  v=$(dpkg-query -W -f '${Package} ${db:Status-Abbrev}\n' 'nvidia-compute-utils-*' \
    | awk '$2 == "ii" { print $1; exit }')
  [[ -n "$v" ]] || fallo "ubuntu-drivers no instaló nvidia-compute-utils"
  apt_ install "nvidia-utils-${v#nvidia-compute-utils-}"
}
toolkit() {
  local k=/usr/share/keyrings/nvidia-container-toolkit-keyring.gpg
  curl -fsSL --retry 5 https://nvidia.github.io/libnvidia-container/gpgkey | gpg --batch --yes --dearmor -o "$k"
  echo "deb [signed-by=$k] https://nvidia.github.io/libnvidia-container/stable/deb/amd64 /" \
    > /etc/apt/sources.list.d/nvidia-container-toolkit.list
  apt_ update
  apt_ install nvidia-container-toolkit
  nvidia-ctk runtime configure --runtime=docker
  systemctl restart docker
}
gpu_viva() { local l; modprobe nvidia 2>/dev/null || true; l=$(nvidia-smi -L 2>/dev/null) && [[ "$l" == "GPU "* ]]; }
reiniciar_si_hace_falta() {
  local n
  gpu_viva && return 0
  n=$(cat "$MARCAS/reinicios" 2>/dev/null || echo 0)
  [[ $n -lt $MAX_REINICIOS ]] || fallo "el driver no ve la GPU después de $n reinicio(s)"
  echo $((n + 1)) > "$MARCAS/reinicios"
  local extra=""
  [[ $SEGUIR -eq 1 ]] && extra=" --seguir"
  echo "@reboot root nohup bash $PAQUETE/provision.sh $CAJA$extra > /dev/null 2>&1" > "$CRON"
  echo "-- reinicio para cargar el driver"
  sync
  systemctl reboot
  sleep 300
  fallo "la caja no se reinició"
}

imagen() { # $1=backend $2=digest: la trae por digest y le pone el tag que `ere` pide
  timeout 1800 docker pull -q "$REGISTRO/ere-server-$1@$2"
  docker tag "$REGISTRO/ere-server-$1@$2" "$REGISTRO/ere-server-$1:$3"
}
imagenes() {
  imagen sp1 "$SP1_CPU" "$TAG"
  if [[ "$CAJA" == gpu ]]; then
    imagen sp1 "$(sed -n 's/^SP1_CUDA_DIGEST="\(.*\)"$/\1/p' "$ARBOL/scripts/prove-block.sh")" "$TAG-cuda"
    timeout 1800 bash "$ARBOL/scripts/zisk-image.sh" derivar gpu
  else
    imagen openvm "$OPENVM_CPU" "$TAG"
    imagen pico "$PICO_CPU" "$TAG"
  fi
  # La de CPU también en la caja de GPU: con ella se vuelve a verificar cada prueba.
  timeout 1800 bash "$ARBOL/scripts/zisk-image.sh" derivar cpu
}
SP1_CPU=sha256:714eb8e44fbdb251b1c9404a982b182dfbd0975097f60f283309496a454e301b
OPENVM_CPU=sha256:0aad4c9cdecadd42e2f13d8f481c5b007f73da16f5f2e1eec726ec8b9a27dfa5
PICO_CPU=sha256:05342e310f7824cad379cd6fe2898f41d9ea76417c78ccc684e7d46079dda00c

arbol() {
  rm -rf "${BASE:?}/repo"
  git clone -q "$PAQUETE/repo.bundle" "$ARBOL"
  git -C "$ARBOL" checkout -q --detach "$(cat "$PAQUETE/COMMIT")"
  mkdir -p "$ARBOL/target"
  cp "$PAQUETE"/elf/guest-*.elf "$ARBOL/target/"
  cp -R "$PAQUETE/blk" "$ARBOL/blk"
  # `box-run.sh` borra cosas del árbol: solo corre en el que esta marca nombra.
  (cd "$ARBOL" && pwd) > "$BASE/caja-descartable"
}
rust() {
  if [[ $ENSAYO -eq 0 ]] && ! command -v cargo >/dev/null 2>&1; then
    curl --proto '=https' --tlsv1.2 -fsSL --retry 5 https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
  fi
}
compilar() { (cd "$ARBOL" && cargo build --release -p zkvm && bash scripts/guest-sources-digest.sh --check); }

entorno() {
  {
    date -u +%FT%TZ; uname -a; grep -m1 'model name' /proc/cpuinfo; nproc; free -b; df -B1 /
    docker version --format '{{.Server.Version}}'
    [[ "$CAJA" == gpu ]] && nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv
    echo; docker image ls --digests --no-trunc
    echo; (cd "$ARBOL" && git rev-parse HEAD && sha256sum target/guest-*.elf)
    (cd "$PAQUETE" && cat SHA256SUMS)
  } > "$RES/entorno.txt"
}

export HOME="${HOME:-/root}"
export PATH="$HOME/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin:$PATH"
rm -f "$RES/PROVISION-FALLO"

paso paquete paquete
if [[ $ENSAYO -eq 0 ]]; then
  [[ "$(uname -s)-$(uname -m)" == Linux-x86_64 && $EUID -eq 0 ]] || fallo "hace falta root en Linux x86_64"
  paso apt base_apt
fi
paso arbol arbol
if [[ $ENSAYO -eq 1 ]]; then
  paso compilar compilar
  echo "== ensayo de provision completo"
  exit 0
fi

# Las bajadas y la compilación no dependen entre sí: van a la vez que el driver.
( trap - ERR; paso rust rust; export PATH="$HOME/.cargo/bin:$PATH"; paso compilar compilar ) > "$MARCAS/compilar.log" 2>&1 &
P_COMPILAR=$!
if [[ "$CAJA" == gpu ]]; then
  paso driver driver
  paso toolkit toolkit
fi
paso imagenes imagenes
wait "$P_COMPILAR" || fallo "no compiló (compilar.log)"
if [[ "$CAJA" == gpu ]]; then
  reiniciar_si_hace_falta
  # Docker tiene que ver la GPU, no solo el host.
  paso gpu_en_docker timeout 600 docker run --rm --gpus all --entrypoint nvidia-smi "$REGISTRO/ere-server-sp1:$TAG-cuda" -L
fi
rm -f "$CRON"
paso entorno entorno
echo "== $(date -u +%FT%TZ) caja lista"
[[ $SEGUIR -eq 0 ]] || exec bash "$ARBOL/scripts/box-run.sh" "$CAJA"
