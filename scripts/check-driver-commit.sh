#!/usr/bin/env bash
# El commit que el driver declara en la evidencia es el del árbol que se compiló.
#
#   bash scripts/check-driver-commit.sh
#
# Corre `cmd/zkvm/build.rs` con un `main` mínimo en un repositorio temporal, en el
# clon y en un worktree (donde `.git` es un archivo y las ramas viven en otro
# directorio), y exige después de cada cambio que el binario recompilado diga la
# verdad. También en una copia sin `.git`, suelta o adentro de OTRO repositorio, que
# no puede tomar el commit ajeno. Y exige que `prove-block.sh` no empiece una corrida
# con un driver sin commit o con cambios, con un `cargo` y un `docker` de mentira.
# No toca este repositorio ni baja nada.
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/driver-commit.XXXXXX")
trap 'rm -rf "${TMP:?}"' EXIT
# Desde un hook, git exporta estas variables y todo apuntaría al repositorio real.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_PREFIX
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export CARGO_TERM_QUIET=true
unset CARGO_TARGET_DIR

g() { git -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false "$@"; }

mkdir -p "$TMP/repo/cmd/zkvm/src" "$TMP/repo/crates/motor"
cd "$TMP/repo"
cp "$ROOT/cmd/zkvm/build.rs" cmd/zkvm/build.rs
printf '[workspace]\nmembers = ["cmd/zkvm"]\nresolver = "2"\n' > Cargo.toml
printf '[package]\nname = "zkvm"\nversion = "0.0.0"\nedition = "2021"\n' > cmd/zkvm/Cargo.toml
printf 'fn main() {\n    println!("{}", env!("ZKVM_COMMIT"));\n}\n' > cmd/zkvm/src/main.rs
echo uno > crates/motor/fuente.rs
echo target > .gitignore
cargo generate-lockfile --offline
g init -q -b main
g add -A
g commit -q -m uno
g worktree add -q -b rama "$TMP/wt"

MAL=0
dice() { # $1 = qué cambió, $2 = sufijo esperado
  local hay quiero
  # Cargo compara fechas con resolución de un segundo en algunos discos.
  sleep 1
  cargo build --offline
  hay=$(./target/debug/zkvm); quiero="$(git rev-parse --short=7 HEAD)$2"
  if [[ "$hay" == "$quiero" ]]; then echo "  ok   $1: $hay"
  else echo "  FAIL $1: dice '$hay' y es '$quiero'"; MAL=1; fi
}

for d in repo wt; do
  echo "== $d =="
  cd "$TMP/$d"
  dice "recién armado" ""
  g commit -q --allow-empty -m "$d-vacio"; dice "commit nuevo" ""
  g pack-refs --all; dice "ramas empaquetadas" ""
  g commit -q --allow-empty -m "$d-tras-empaquetar"; dice "commit con la rama empaquetada" ""
  echo dos >> crates/motor/fuente.rs; dice "fuente cambiada" "-sucio"
  g checkout -q -- crates; dice "fuente restaurada" ""
  echo tres > crates/motor/nueva.rs; echo x >> crates/motor/fuente.rs
  dice "fuente sin versionar" "-sucio"
  g add -A; dice "en el índice y sin commit" "-sucio"
  g commit -q -m "$d-dos"; dice "commiteada" ""
  rm crates/motor/nueva.rs; dice "fuente borrada" "-sucio"
  g checkout -q -- crates; dice "restaurada" ""
  g checkout -q --detach HEAD~2; dice "HEAD suelto" ""
  g checkout -q -b "otra-$d"; g commit -q --allow-empty -m otra; dice "otra rama" ""
  echo nota > fuera.md; dice "un archivo que no se compila" ""
  rm fuera.md
  # Sin cambios no se recompila: si no, cada `cargo test` pagaría un build.
  antes=$(cksum target/debug/zkvm; ls -l target/debug/zkvm); sleep 1; cargo build --offline
  if [[ "$antes" == "$(cksum target/debug/zkvm; ls -l target/debug/zkvm)" ]] && cargo build --offline -v 2>&1 | grep 'Fresh zkvm' > /dev/null; then
    echo "  ok   sin cambios, no recompila"
  else echo "  FAIL recompila sin cambios"; MAL=1; fi
done

SIN_COMMIT="desconocido (compilado sin git)"
exige() { # $1 = qué, $2 = esperado, $3 = lo que dijo
  if [[ "$3" == "$2" ]]; then echo "  ok   $1: $3"; else echo "  FAIL $1: dice '$3' y es '$2'"; MAL=1; fi
}
copia() { mkdir -p "$1"; cp -R "$TMP/repo/Cargo.toml" "$TMP/repo/Cargo.lock" "$TMP/repo/cmd" "$TMP/repo/crates" "$1/"; }

echo "== sin repositorio propio =="
copia "$TMP/suelto"; cd "$TMP/suelto"
GIT_CEILING_DIRECTORIES="$TMP" cargo build --offline
exige "sin git" "$SIN_COMMIT" "$(./target/debug/zkvm)"
# Una copia descomprimida adentro de otro proyecto que sí es un repositorio limpio.
mkdir "$TMP/ajeno"; cd "$TMP/ajeno"; copia "$TMP/ajeno/vendor/copia"; echo target > .gitignore
g init -q -b main; g add -A; g commit -q -m ajeno
cd vendor/copia; cargo build --offline
exige "adentro de otro repositorio" "$SIN_COMMIT" "$(./target/debug/zkvm)"
# Y con el entorno apuntando a otro, como lo deja un hook de git.
copia "$TMP/entorno"; cd "$TMP/entorno"
GIT_CEILING_DIRECTORIES="$TMP" GIT_DIR="$TMP/ajeno/.git" GIT_WORK_TREE="$TMP/entorno" cargo build --offline
exige "GIT_DIR de otro repositorio" "$SIN_COMMIT" "$(./target/debug/zkvm)"
# El propio, entrando por un enlace: sigue siendo el suyo.
ln -s "$TMP/repo" "$TMP/enlace"; cd "$TMP/enlace"
CARGO_TARGET_DIR="$TMP/por-enlace" cargo build --offline
exige "el propio, por un enlace" "$(g rev-parse --short=7 HEAD)" "$("$TMP/por-enlace/debug/zkvm")"

echo "== la receta de las pruebas =="
mkdir -p "$TMP/receta/cmd/conformance/fixtures" "$TMP/mentira"
cp -R "$ROOT/scripts" "$TMP/receta/scripts"
cp -R "$ROOT/cmd/conformance/fixtures/guest" "$TMP/receta/cmd/conformance/fixtures/guest"
# shellcheck disable=SC2016
printf '#!/usr/bin/env bash\necho "driver|commit|$DICE"\nexit 2\n' > "$TMP/mentira/cargo"
printf '#!/usr/bin/env bash\nexit 1\n' > "$TMP/mentira/docker"
# La receta de un solo backend se niega fuera de Linux x86_64 antes de otra cosa.
# shellcheck disable=SC2016
printf '#!/usr/bin/env bash\n[[ "$1" == -m ]] && echo x86_64 || echo Linux\n' > "$TMP/mentira/uname"
chmod +x "$TMP"/mentira/*
receta() { # $1 = commit que dice el driver, $2... = flags; deja la salida en $TMP/salida
  local dice=$1; shift
  (cd "$TMP/receta" && DICE="$dice" PATH="$TMP/mentira:$PATH" bash scripts/prove-block.sh "$@") > "$TMP/salida" 2>&1
}
for flags in "" "--multiproof" "--multiproof --mode 3" "--piso-memoria"; do
  for dice in "abc1234-sucio" "$SIN_COMMIT" "" "abc1234" ; do
    rc=0
    # shellcheck disable=SC2086
    receta "$dice" $flags || rc=$?
    como="prove-block.sh ${flags:-(un backend)}, driver '$dice'"
    if [[ "$dice" == abc1234 ]]; then
      if grep -q "commit del driver: abc1234$" "$TMP/salida"; then echo "  ok   $como: sigue"; else echo "  FAIL $como: no lo acepta"; MAL=1; fi
    elif [[ $rc -ne 0 ]] && grep -q "error: el driver no declara un commit limpio" "$TMP/salida"; then
      echo "  ok   $como: se niega"
    else
      echo "  FAIL $como: no lo rechaza (rc=$rc)"; MAL=1
    fi
  done
done
receta "abc1234-sucio" --mode 3 || true
if grep -q "driver no declara" "$TMP/salida"; then echo "  FAIL --mode 3 no escribe evidencia y se negó"; MAL=1; else echo "  ok   --mode 3, que no escribe evidencia, corre con cambios"; fi
if [[ -e "$TMP/receta/evidence" ]]; then echo "  FAIL escribió evidencia"; MAL=1; else echo "  ok   ninguna escribió evidencia"; fi

if [[ $MAL -eq 0 ]]; then echo "RESULTADO: el driver declara el árbol que se compiló, y la receta exige que esté limpio."; else echo "RESULTADO: ROJO."; exit 1; fi
