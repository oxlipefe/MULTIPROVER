#!/usr/bin/env bash
# Las corridas de proving de una caja, de la más barata a la más cara, sin nadie
# mirando. La deja lista `scripts/box-provision.sh`.
#
#   bash scripts/box-run.sh <gpu|cpu> [--ensayo]
#
# Cada paso cierra `resultados/<caja>/<paso>/` antes de que empiece el siguiente:
# si la caja muere, lo terminado ya está completo. Es reanudable: un paso verde
# no se repite y uno a medias empieza de cero.
#
# El plazo de la caja manda: un paso cuyo tiempo esperado no entra en lo que
# queda no arranca, y `resumen.tsv` lo dice. Ningún paso pasa de su tope.
#
# `LISTO` dice que terminó, no que salió bien: el script sale con 1 si algún paso
# no quedó verde.
#
#   --ensayo   nadie prueba (`--sin-prueba`), en CPU y con los backends de
#              `BACKENDS_ENSAYO`; recorre los mismos pasos y los mismos chequeos.
set -euo pipefail

CAJA="${1:-}"
[[ "$CAJA" == gpu || "$CAJA" == cpu ]] || { echo "uso: box-run.sh <gpu|cpu> [--ensayo]" >&2; exit 2; }
ENSAYO=0
case "${2:-}" in
  "") ;;
  --ensayo) ENSAYO=1 ;;
  *) echo "error: argumento desconocido: $2" >&2; exit 2 ;;
esac

ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
export HOME="${HOME:-/root}"
export PATH="$HOME/.cargo/bin:$PATH"
BASE="${MULTIPROVER_BASE:-/opt/multiprover}"
RES="$BASE/resultados"
# De acá en más se borran resultados a medias, contenedores `ere-server-*` y
# cambios sin commitear de `evidence/proof`. Solo en una caja descartable: la marca
# la escribe `scripts/box-provision.sh`, y nombra el árbol que armó.
MARCA="$BASE/caja-descartable"
if [[ "$(cat "$MARCA" 2>/dev/null || true)" != "$ROOT" ]]; then
  echo "error: $ROOT no es el árbol de una caja descartable ($MARCA); lo prepara scripts/box-provision.sh." >&2
  exit 1
fi
SAL="$RES/$CAJA"
mkdir -p "$SAL"
exec >> "$SAL/log" 2>&1

# El plazo de cada caja desde que arrancó (7 h y 10 h), y lo que se deja libre al
# final para copiar los resultados.
if [[ "$CAJA" == gpu ]]; then PLAZO_S="${PLAZO_S:-25200}"; else PLAZO_S="${PLAZO_S:-36000}"; fi
MARGEN_S=900
# Tope de cada `verify` suelto, que levanta su contenedor.
TOPE_VERIFY_S=900
MUESTREO_S=10
# Un cuelgue se reintenta una vez, y solo en los pasos cortos.
MAX_INTENTOS=2
TOPE_REINTENTABLE_S=3600
TOPE_VENCIDO=124
CHEQUEO_ROJO=90
BACKENDS_ENSAYO="${BACKENDS_ENSAYO:-sp1,pico}"
INICIO=$(cat "$RES/inicio" 2>/dev/null || date +%s)

export ERE_IMAGE_REGISTRY="${ERE_IMAGE_REGISTRY:-ghcr.io/eth-act/ere}"
export ERE_ZISK_PROVING_KEY_VOLUME="${ERE_ZISK_PROVING_KEY_VOLUME:-multiprover-zisk-pk}"

ahora() { date +%s; }
restante() { echo $((INICIO + PLAZO_S - MARGEN_S - $(ahora))); }
sha_() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
# $1=segundos $2...=comando; 124 si venció. Va siempre en un subshell: con `exec`,
# el pid del subshell es el del grupo entero, y con él se lo puede matar.
con_tope() {
  if command -v timeout >/dev/null 2>&1; then
    exec timeout --kill-after=60 "$@"
  else
    # shellcheck disable=SC2016
    exec perl -e 'setpgrp; my $t = shift; my $p = fork; if (!$p) { exec @ARGV; exit 127 }
      $SIG{ALRM} = sub { $SIG{TERM} = "IGNORE"; kill "TERM", -$$; sleep 5; kill "KILL", $p; exit 124 };
      alarm $t; waitpid $p, 0; exit($? & 127 ? 128 + ($? & 127) : $? >> 8)' "$@"
  fi
}
# Una corrida anterior que murió sola deja su receta viva, y las dos escribirían
# los mismos archivos. Se mata su grupo, si el pid todavía es de la receta.
matar_receta_vieja() {
  local g args
  g=$(cat "$SAL/grupo" 2>/dev/null) || return 0
  args=$(ps -o args= -p "$g" 2>/dev/null || true)
  if [[ "$args" == *prove-block.sh* ]]; then
    echo "-- mato la receta que quedó de una corrida anterior (grupo $g)"
    kill -TERM -- "-$g" 2>/dev/null || true
    sleep 3
    kill -KILL -- "-$g" 2>/dev/null || true
  fi
  rm -f "$SAL/grupo"
}
sin_contenedores() { # los `ere-server-*` los levanta solo esta corrida
  local n
  for n in $(docker ps -aq --filter 'name=^/ere-server-'); do docker rm -f "$n" >/dev/null 2>&1 || true; done
}
anotar() { printf '%s\t%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$1" "$2" "$3" >> "$SAL/resumen.tsv"; }

# Muestreo de la caja entera: cotas inferiores, para ver qué pasaba si algo
# muere. Los picos que se citan salen de `memory.peak`, en cada evidencia.
muestrear() {
  local m d g
  [[ -f "$SAL/muestras.tsv" ]] || printf 'hora\tpaso\tram_usada_B\tram_disponible_B\tdisco_libre_B\tvram_MiB,util_%%\n' > "$SAL/muestras.tsv"
  while :; do
    m=$(free -b 2>/dev/null | awk '/^Mem:/ { print $3 "\t" $7 }' || true)
    d=$(df -Pk / | awk 'NR == 2 { printf "%.0f", $4 * 1024 }')
    g=$(nvidia-smi --query-gpu=memory.used,utilization.gpu --format=csv,noheader,nounits 2>/dev/null | paste -sd';' - || true)
    [[ -n "$m" ]] || m=$(printf '?\t?')
    printf '%s\t%s\t%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$(cat "$SAL/paso-actual" 2>/dev/null || true)" \
      "$m" "$d" "${g:--}" >> "$SAL/muestras.tsv"
    sleep "$MUESTREO_S"
  done
}

# --- lo que se le exige a un paso además de su propio exit code ----------------

# El journal nativo que viaja en el paquete, contra el de cada backend. Es otra
# fuente que la del driver, que lo recomputa en la caja.
journals_iguales() { # $1=evidencia $2=journal esperado $3=cuántos
  awk -v j="$2" -v n="$3" '$1 == "journal" && length($2) == 342 { k++; if ($2 != j) malo = 1 }
    END { exit !(k == n && !malo) }' "$1"
}

# $1=dir $2=journal $3=alcance (comas) $4=los que prueban (espacios) $5...=el bloque
chequear() {
  local dir="$1" j="$2" lista="$3" prueban="$4" b m n otro mal=0
  shift 4
  n=$(tr ',' '\n' <<< "$lista" | grep -c .)
  if journals_iguales "$dir/evidencia.txt" "$j" "$n"; then
    echo "ok   $n journals = el nativo"
  else
    echo "FAIL algún journal no es el nativo"; mal=1
  fi
  if bash scripts/prove-block.sh --verificar-log "$dir/evidencia.txt" --backends "$lista" "$@" > "$dir/verificar-log.txt" 2>&1; then
    echo "ok   la evidencia pasa el chequeo"
  else
    echo "FAIL la evidencia no pasa el chequeo"; mal=1
  fi
  # El último nibble del journal, cambiado: si pasa, el chequeo no mira nada.
  otro=0; [[ "${j:341:1}" == 0 ]] && otro=1
  sed "s/$j/${j:0:341}$otro/" "$dir/evidencia.txt" > "$dir/mutada.tmp"
  if cmp -s "$dir/evidencia.txt" "$dir/mutada.tmp"; then
    echo "FAIL la mutación no cambió la evidencia"; mal=1
  elif bash scripts/prove-block.sh --verificar-log "$dir/mutada.tmp" --backends "$lista" "$@" > "$dir/mutada.txt" 2>&1; then
    echo "FAIL la evidencia mutada pasó"; mal=1
  elif grep -q 'FAIL output_digest' "$dir/mutada.txt"; then
    echo "ok   la evidencia mutada se rechaza por su journal"
  else
    echo "FAIL la evidencia mutada cayó por otra cosa"; mal=1
  fi
  rm -f "$dir/mutada.tmp"
  for b in $prueban; do
    if [[ ! -s "$dir/proof-$b.bin" ]]; then echo "FAIL $b: no quedó la prueba"; mal=1; continue; fi
    for m in "" --mutar-journal; do
      if (con_tope "$TOPE_VERIFY_S" ./target/release/zkvm verify --backend "$b" --elf "target/guest-$b.elf" \
           --proof "$dir/proof-$b.bin" ${m:+"$m"}) > "$dir/verify-$b${m:+-mutada}.txt" 2>&1; then
        echo "ok   $b verify ${m:-limpia}"
      else
        echo "FAIL $b verify ${m:-limpia}"; mal=1
      fi
      sin_contenedores
    done
    # Que verifique no dice QUÉ verificó: los bytes públicos de la prueba guardada.
    if grep -qxF "  ok   journal $j" "$dir/verify-$b.txt"; then
      echo "ok   $b la prueba publica el journal nativo"
    else
      echo "FAIL $b la prueba publica otro journal"; mal=1
    fi
  done
  return "$mal"
}

oom() { dmesg 2>/dev/null | grep -ciE 'out of memory: killed process' || true; }

# --- un paso -------------------------------------------------------------------

# $1=nombre $2=esperado_s $3=tope_s
# $4=bloque: `congelado`, `caso:<dir>` o el nombre de un importado en blk/
# $5=cpu|gpu $6=alcance (comas) $7=quién NO prueba (comas, `-` = nadie, `todos`)
corrida() {
  local n="${1:?}" espera="$2" tope="$3" bloque="$4" recurso="$5" lista="$6" exentos="$7"
  local dir="${SAL:?}/${1:?}" queda intento=0 rc t0 o0 b c h j ev prueban="" args=() ident=()
  if verde "$n"; then echo "-- $n: ya verde"; return 0; fi
  if [[ $ENSAYO -eq 1 ]]; then recurso=cpu; lista="$BACKENDS_ENSAYO"; exentos=todos; fi

  case "$bloque" in
    congelado)
      j=$(cat blk/journal-congelado.hex); ev=evidence/proof/multiproof.txt ;;
    caso:*)
      c="${bloque#caso:}"
      h=$(awk '$1 == "block_hash" { print $2; exit }' "$c/block-journal.txt")
      ident=(--caso "$c"); args=(--caso "$c")
      j=$(cat "blk/journal-$(basename "$c").hex"); ev="evidence/proof/multiproof-${h:0:18}.txt" ;;
    *)
      h=$(cat "blk/$bloque/hash")
      ident=(--expect-block-hash "$h"); args=(--input "blk/$bloque/input.bin" --expect-block-hash "$h")
      j=$(cat "blk/journal-$bloque.hex"); ev="evidence/proof/multiproof-${h:0:18}.txt" ;;
  esac
  args+=(--multiproof --mode 0 --recurso "$recurso" --backends "$lista")
  [[ "$lista" == "$TODOS" ]] || args+=(--motivo-excluidos "alcance declarado de esta corrida: solo $lista")
  case "$exentos" in
    todos) args+=(--sin-prueba) ;;
    -) ;;
    *) args+=(--sin-prueba-de "$exentos") ;;
  esac
  if [[ "$exentos" != todos ]]; then
    for b in ${lista//,/ }; do [[ ",$exentos," == *",$b,"* ]] || prueban="$prueban $b"; done
  fi

  while [[ $intento -lt $MAX_INTENTOS ]]; do
    intento=$((intento + 1))
    queda=$(restante)
    if [[ $queda -lt $espera ]]; then
      [[ $intento -gt 1 ]] || { mkdir -p "$dir"; echo no-entra > "$dir/estado"; }
      anotar "$n" no-entra "esperado ${espera}s, quedan ${queda}s"
      return 0
    fi
    [[ $tope -le $queda ]] || tope=$queda
    rm -rf "${SAL:?}/${n:?}"
    mkdir -p "$dir"
    echo en-curso > "$dir/estado"
    echo "$n" > "$SAL/paso-actual"
    sin_contenedores
    rm -f "$ev" target/proof-*-mode0.bin
    printf '%q ' bash scripts/prove-block.sh "${args[@]}" > "$dir/comando"
    echo "== $(date -u +%FT%TZ) $n (intento $intento, tope ${tope}s, quedan ${queda}s)"
    o0=$(oom); t0=$(ahora); rc=0
    (con_tope "$tope" bash scripts/prove-block.sh "${args[@]}") > "$dir/receta.log" 2>&1 &
    echo $! > "$SAL/grupo"
    wait $! || rc=$?
    rm -f "$SAL/grupo"
    echo $(($(ahora) - t0)) > "$dir/segundos"
    echo $(($(oom) - o0)) > "$dir/oom"
    sin_contenedores
    # Verde o roja, la evidencia y las pruebas salen del árbol acá: el paso
    # siguiente escribe en los mismos nombres.
    if [[ -f "$ev" ]]; then mv "$ev" "$dir/evidencia.txt"; fi
    git checkout -q -- evidence/proof
    for b in sp1 openvm zisk pico; do
      if [[ -f "target/proof-$b-mode0.bin" ]]; then mv "target/proof-$b-mode0.bin" "$dir/proof-$b.bin"; fi
    done
    docker image ls --digests --no-trunc > "$dir/imagenes.txt" 2>&1 || true
    sha_ target/guest-*.elf > "$dir/elf.sha256"
    if [[ $rc -eq 0 ]]; then
      chequear "$dir" "$j" "$lista" "$prueban" ${ident[@]+"${ident[@]}"} > "$dir/chequeos.txt" 2>&1 || rc=$CHEQUEO_ROJO
    fi
    echo "$rc" > "$dir/rc"
    (cd "$dir" && for f in *; do
      case "$f" in estado | SHA256SUMS) ;; *) sha_ "$f" ;; esac
    done > SHA256SUMS)
    if [[ $rc -eq 0 ]]; then
      echo verde > "$dir/estado"
      anotar "$n" verde "$(cat "$dir/segundos")s"
      return 0
    fi
    echo "rojo rc=$rc" > "$dir/estado"
    anotar "$n" "rojo rc=$rc" "$(cat "$dir/segundos")s, oom=$(cat "$dir/oom")"
    # Solo un cuelgue corto se repite: otro rojo daría lo mismo.
    [[ $rc -eq $TOPE_VENCIDO && $tope -le $TOPE_REINTENTABLE_S ]] || return 0
    [[ $intento -ge $MAX_INTENTOS ]] || cp -R "$dir" "$dir-colgado-$(ahora)"
  done
}
verde() { [[ "$(cat "$SAL/$1/estado" 2>/dev/null || true)" == verde ]]; }
# Un error del propio script en un paso no se lleva a los demás.
NO_VERDES=""
paso() {
  corrida "$@" || anotar "$1" "error del script" "ver log"
  verde "$1" || NO_VERDES="$NO_VERDES $1"
}

otra=$(cat "$SAL/pid" 2>/dev/null || true)
if [[ -n "$otra" && "$(ps -o args= -p "$otra" 2>/dev/null || true)" == *box-run.sh* ]]; then
  echo "error: ya hay una corrida viva (pid $otra)"
  exit 1
fi
echo $$ > "$SAL/pid"
matar_receta_vieja
rm -f "$SAL/LISTO"
[[ $ENSAYO -eq 1 || -f "$RES/entorno.txt" ]] || { echo "error: la caja no está lista (falta entorno.txt)"; exit 1; }
muestrear &
MUESTREO=$!
trap 'kill "$MUESTREO" 2>/dev/null || true; matar_receta_vieja; sin_contenedores; rm -f "$SAL/pid"' EXIT
echo "== $(date -u +%FT%TZ) corrida $CAJA (ensayo=$ENSAYO), quedan $(restante)s"

AMS_5TX=caso:cmd/conformance/fixtures/guest-amsterdam
AMS_1TX=caso:blk/ams-1tx
AMS_MEDIO=caso:blk/ams-medio
AMS_CARGADO=caso:blk/ams-cargado
TODOS=sp1,openvm,zisk,pico

# --- el plan -------------------------------------------------------------------
# nombre | esperado_s | tope_s | bloque | recurso | alcance | quién no prueba

if [[ "$CAJA" == gpu ]]; then
  # El humo escribe la proving key de ZisK, que es lo que más memoria pide.
  paso humo         600  3600 congelado     gpu sp1,zisk -
  paso ams-5tx      500  3600 "$AMS_5TX"     gpu sp1,zisk -
  paso 26235156     900  5400 26235156      gpu sp1,zisk -
  paso 26235168    2200  7200 26235168      gpu sp1,zisk -
  paso ams-medio    500  3600 "$AMS_MEDIO"   gpu sp1,zisk -
  paso ams-cargado 4000 10800 "$AMS_CARGADO" gpu sp1,zisk -
else
  paso ejec-ams-1tx      900  3600 "$AMS_1TX" cpu "$TODOS" todos
  paso ejec-26235156    1500  3600 26235156   cpu "$TODOS" todos
  paso ejec-ams-medio      900  3600 "$AMS_MEDIO" cpu "$TODOS" todos
  # De a pares primero: si un backend no entra en la caja, el otro par ya quedó.
  paso ams-1tx-sp1-zisk 1900  7200 "$AMS_1TX" cpu sp1,zisk -
  paso ams-1tx-sp1-pico  800  5400 "$AMS_1TX" cpu sp1,pico -
  # Los cuatro. El que no probó recién va solo ejecutado, y la evidencia lo dice.
  EXENTOS=""
  verde ams-1tx-sp1-zisk || EXENTOS="zisk"
  verde ams-1tx-sp1-pico || EXENTOS="${EXENTOS:+$EXENTOS,}pico"
  paso ams-1tx-cuatro  8700 18000 "$AMS_1TX" cpu "$TODOS" "${EXENTOS:--}"
  # Sin Pico: la memoria de su estimador crece con la ejecución (41 GiB con el
  # bloque de 5,4 M de gas, 152 con el de 29 M).
  paso ejec-ams-cargado-sin-pico 1500 5400 "$AMS_CARGADO" cpu sp1,openvm,zisk todos
  paso ejec-26235168-sin-pico    1500 5400 26235168     cpu sp1,openvm,zisk todos
  paso ams-5tx-sin-openvm 3500 7200 "$AMS_5TX" cpu sp1,zisk,pico -
  # Lo más largo y lo menos nuevo va último: si no entra, no se pierde nada.
  paso congelado-cuatro 8500 14400 congelado  cpu "$TODOS" -
  paso ejec-26235168    2500  7200 26235168   cpu "$TODOS" todos
fi

rm -f "$SAL/paso-actual"
date -u +%FT%TZ > "$SAL/LISTO"
echo "== $(cat "$SAL/LISTO") terminado"
if [[ -n "$NO_VERDES" ]]; then
  echo "pasos sin verde:$NO_VERDES"
  exit 1
fi
