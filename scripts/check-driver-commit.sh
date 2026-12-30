#!/usr/bin/env bash
# El commit que el driver declara en la evidencia es el del árbol que se compiló.
#
#   bash scripts/check-driver-commit.sh
#
# Corre `cmd/zkvm/build.rs` con un `main` mínimo en un repositorio temporal, en el
# clon y en un worktree (donde `.git` es un archivo y las ramas viven en otro
# directorio), y exige después de cada cambio que el binario recompilado diga la
# verdad. No toca este repositorio ni baja nada.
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

echo "== sin git =="
mkdir "$TMP/suelto"; cp -R "$TMP/repo/Cargo.toml" "$TMP/repo/Cargo.lock" "$TMP/repo/cmd" "$TMP/suelto/"; cd "$TMP/suelto"
cargo build --offline
hay=$(GIT_CEILING_DIRECTORIES="$TMP" ./target/debug/zkvm)
if [[ "$hay" == "desconocido (compilado sin git)" ]]; then echo "  ok   $hay"; else echo "  FAIL dice '$hay'"; MAL=1; fi

if [[ $MAL -eq 0 ]]; then echo "RESULTADO: el driver declara el árbol que se compiló."; else echo "RESULTADO: ROJO."; exit 1; fi
