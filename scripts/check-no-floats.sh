#!/usr/bin/env bash
# Verifica que el motor no contenga aritmética de punto flotante.
#
# POR QUÉ NO ALCANZA CON QUE COMPILE
#
# Un target sin las extensiones F/D (`riscv64imac-unknown-none-elf`, ABI
# `lp64`) NO rechaza un `f64`: rustc lo baja a llamadas a las rutinas de
# software de `compiler_builtins` (`__muldf3`, `__adddf3`, `__fixdfdi`, …).
# Medido: un `f64` metido en el cálculo de gas compila en LOS DOS targets, con
# `fmul.d` nativo en `riscv64gc` y `call __muldf3` en `riscv64imac`.
#
# O sea que "compila para el target del guest" no prueba ausencia de floats en
# NINGUNO de los dos. Lo que sí la prueba es que el binario no referencie esas
# rutinas — y el target sin F/D es el que lo vuelve detectable, porque ahí todo
# float tiene que pasar por un símbolo con nombre conocido en vez de esconderse
# en una instrucción.
#
# RLIBS NO ALCANZAN: HAY QUE MIRAR EL ELF
#
# Sobre `rlib`s, "esto no llega al guest" es una INFERENCIA sobre lo que el
# linker va a descartar. Sobre un ELF linkeado es un HECHO: el símbolo está o no
# está. Por eso este chequeo tiene dos mitades, y la segunda es la que manda.
#
# Y el predicado NO es el mismo en las dos. En un rlib un float de otro crate
# aparece como símbolo INDEFINIDO (una llamada a resolver); en un binario
# estático `compiler_builtins` ya se linkeó adentro y el mismo símbolo queda
# DEFINIDO. Medido: con un `f64` alcanzable en un ELF,
#   llvm-nm --undefined-only <elf> | grep soft-float  ->  (vacío)
#   llvm-nm              <elf> | grep soft-float  ->  __muldf3
# O sea que apuntar el predicado de los rlibs al ELF daría VERDE con el float
# adentro del binario. Sobre el ELF se miran TODOS los símbolos.
#
# EL ELF TIENE QUE CONTENER AL MOTOR
#
# "Sin floats" en un binario vacío no significa nada, así que las dos cosas se
# chequean juntas y no por separado: si el ELF no contiene los símbolos del
# motor, el chequeo de floats no está midiendo nada y esto falla.
#
# QUÉ ES UNA FALLA Y QUÉ NO
#
# Rust monomorfiza los genéricos en el crate que los USA, así que cualquier
# float que una dependencia produjera para nuestras instanciaciones aterriza en
# NUESTROS rlibs. Por eso el chequeo duro son los tres crates del motor.
#
# El código no-genérico de una dependencia se queda en su propio rlib y el
# linker lo descarta si nadie lo llama. Eso se reporta aparte, con el test de
# si alguien referencia sus símbolos: código muerto en un rlib no llega al
# guest, y tratarlo como falla sería un falso positivo.
#
# Requiere el componente `llvm-tools` (`rustup component add llvm-tools`).
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
# La receta del ELF vive en un solo lugar y la comparten los dos chequeos que
# lo necesitan. Ver la cabecera de ese archivo para por qué el ELF se construye
# con un nightly pineado y `-Z build-std`.
# shellcheck source=scripts/guest-build.sh
source "$ROOT/scripts/guest-build.sh"

TARGET="$GUEST_TARGET"
CRATES=(repo_b_common repo_b_evm repo_b_interpreter repo_b_witness repo_b_block repo_b_guest_stateless)
# Rutinas soft-float de compiler-rt: `__<op><modo><n>`, con el modo en
# sf (f32) / df (f64) / tf (f128) / hf (f16).
SOFTFLOAT_RE='__[a-z]+(sf|df|tf|hf)[0-9]+\b'
# Los crates que TIENEN que aparecer adentro del ELF para que el chequeo mida
# algo. El nombre del binario y la ruta del ELF salen de `guest-build.sh`.
EN_EL_ELF=(repo_b_interpreter repo_b_evm repo_b_witness repo_b_block)

NM=$(guest_llvm_tool llvm-nm)

# `grep` sin match devuelve 1; con `set -e` eso mataría el chequeo justo en el
# caso bueno. Se normaliza acá y no en cada llamada.
softfloat_refs() {
  "$NM" --undefined-only "$1" 2>/dev/null \
    | { grep -oE "$SOFTFLOAT_RE" || true; } | sort -u | tr '\n' ' '
}

# Los MISMOS crates que se chequean abajo. Si esta lista y `CRATES` se separan,
# el chequeo mira un rlib viejo — o directamente uno que no existe en un clon
# limpio.
# El provider criptográfico se NOMBRA: desde que el seam dejó de tener uno por
# default, un build que no lo elige no compila —a propósito—. Acá va la
# referencia porque es lo que este chequeo audita: el motor tal como se testea.
cargo build --release --target "$TARGET" \
  --features repo-b-evm/crypto-reference \
  -p repo-b-common -p repo-b-evm -p repo-b-interpreter -p repo-b-witness -p repo-b-block \
  -p repo-b-guest-stateless

DEPS="target/$TARGET/release/deps"
fail=0

echo "== motor (falla si hay UNA sola referencia) =="
for c in "${CRATES[@]}"; do
  rlib=$(ls "$DEPS"/lib"$c"-*.rlib 2>/dev/null | head -1)
  if [[ -z "$rlib" ]]; then
    echo "error: no se encontró el rlib de $c para $TARGET" >&2
    exit 1
  fi
  found=$(softfloat_refs "$rlib")
  if [[ -n "$found" ]]; then
    echo "  FAIL $c: $found"
    fail=1
  else
    echo "  ok   $c"
  fi
done

echo "== dependencias que CONTIENEN float (informativo: muerto si nadie lo llama) =="
for rlib in "$DEPS"/*.rlib; do
  base=$(basename "$rlib" .rlib)
  base=${base#lib}
  crate=${base%-*}
  case " ${CRATES[*]} " in *" $crate "*) continue ;; esac
  found=$(softfloat_refs "$rlib")
  [[ -z "$found" ]] && continue
  # ¿Alguien referencia símbolos de este crate? Si no, el linker lo descarta.
  referrers=0
  for other in "$DEPS"/*.rlib; do
    [[ "$other" == "$rlib" ]] && continue
    if "$NM" --undefined-only "$other" 2>/dev/null | grep -q "${#crate}$crate"; then
      referrers=$((referrers + 1))
    fi || true
  done
  if [[ $referrers -eq 0 ]]; then
    echo "  huérfano  $crate (nadie referencia sus símbolos ⇒ no llega al guest)"
  else
    echo "  REVISAR   $crate — $referrers crate(s) lo referencian: $found"
  fi
done

# ---------------------------------------------------------------------------
# El ELF: donde "no llega al guest" deja de ser inferencia.
# ---------------------------------------------------------------------------
echo "== el ELF del guest =="
# Con la receta pineada, NO con un `cargo build` pelado: el ELF que se audita
# tiene que ser el mismo que se le daría a un backend de proving. Ver
# `scripts/guest-build.sh`.
guest_build_elf >/dev/null

# 1. ¿Está el motor adentro? Sin esto, lo de abajo no mide nada.
for c in "${EN_EL_ELF[@]}"; do
  n=$("$NM" "$GUEST_ELF" 2>/dev/null | grep -c "$c" || true)
  if [[ "$n" -eq 0 ]]; then
    echo "  FAIL $c: no aparece un solo símbolo suyo en el ELF." >&2
    echo "        Un ELF sin el motor adentro es un cascarón: el chequeo de" >&2
    echo "        floats sobre él sale verde sin haber mirado nada." >&2
    fail=1
  else
    echo "  ok   $c está en el ELF ($n símbolos)"
  fi
done

# 2. Floats, con el predicado del ELF: TODOS los símbolos, no solo los
#    indefinidos. Ver la cabecera de este archivo.
found=$("$NM" "$GUEST_ELF" 2>/dev/null | { grep -oE "$SOFTFLOAT_RE" || true; } | sort -u | tr '\n' ' ')
if [[ -n "$found" ]]; then
  echo "  FAIL el ELF contiene rutinas de punto flotante: $found" >&2
  fail=1
else
  echo "  ok   el ELF no contiene ninguna rutina de punto flotante"
fi

echo "  ELF: $(wc -c < "$GUEST_ELF" | tr -d ' ') bytes, $("$NM" "$GUEST_ELF" | wc -l | tr -d ' ') símbolos"

if [[ $fail -ne 0 ]]; then
  echo "RESULTADO: el gate del guest FALLA." >&2
  exit 1
fi
echo "RESULTADO: el motor no referencia ninguna rutina de punto flotante, y el ELF del guest tampoco contiene una."
