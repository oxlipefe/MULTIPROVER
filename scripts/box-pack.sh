#!/usr/bin/env bash
# Arma en un solo tarball todo lo que se sube a una caja de proving: el árbol
# (bundle de git), los ELF pineados, los bloques con su journal nativo y
# `provision.sh`. Es el mismo para la caja de GPU y la de CPU.
#
#   bash scripts/box-pack.sh <dir de ELF> <dir de bloques> <salida.tar.gz>
#
# El directorio de bloques trae:
#   <importado>/{input.bin,hash}      un bloque de mainnet y el hash que lo nombra
#   <caso>/block-{input.bin,journal.txt}  lo que congela `conformance --witness-blocks`
#   journal-<nombre>.hex              los 171 bytes que da la corrida nativa
#
# Se niega si un ELF no es el pineado, si el árbol tiene cambios sin commitear o
# si algo de lo que viaja trae una ruta personal o un correo.
set -euo pipefail

[[ $# -eq 3 ]] || { echo "uso: box-pack.sh <dir de ELF> <dir de bloques> <salida.tar.gz>" >&2; exit 2; }
ELFS=$(cd -- "$1" && pwd)
BLK=$(cd -- "$2" && pwd)
SALIDA="$(cd -- "$(dirname -- "$3")" && pwd)/$(basename -- "$3")"
ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

sha_() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
no() { echo "error: $*" >&2; exit 1; }

[[ -z "$(git status --porcelain --untracked-files=no)" ]] || no "hay cambios sin commitear: el bundle no los llevaría."

TMP=$(mktemp -d "${TMPDIR:-/tmp}/box-pack.XXXXXX")
trap 'rm -rf "${TMP:?}"' EXIT
P="$TMP/multiprover-caja"
mkdir -p "$P/elf"

pin() { sed -n "s/^$1=\([0-9a-f]\{64\}\)$/\1/p" scripts/prove-block.sh; }
for par in sp1:ELF_SHA256_ESPERADO openvm:ELF_OPENVM_SHA256_ESPERADO zisk:ELF_ZISK_SHA256_ESPERADO pico:ELF_PICO_SHA256_ESPERADO; do
  b=${par%%:*}; esperado=$(pin "${par#*:}")
  [[ -n "$esperado" ]] || no "no encuentro el pin de $b en la receta."
  [[ "$(sha_ "$ELFS/guest-$b.elf" | awk '{print $1}')" == "$esperado" ]] || no "$ELFS/guest-$b.elf no es el pineado ($esperado)."
  cp "$ELFS/guest-$b.elf" "$P/elf/"
done

cp -R "$BLK" "$P/blk"
for d in "$P"/blk/*/; do
  n=$(basename "$d")
  [[ -f "$d/input.bin" && -f "$d/hash" ]] || [[ -f "$d/block-input.bin" && -f "$d/block-journal.txt" ]] \
    || no "blk/$n no es ni un importado ni un caso."
  [[ -f "$P/blk/journal-$n.hex" ]] || no "falta blk/journal-$n.hex."
done
for f in "$P"/blk/journal-*.hex; do
  j=$(cat "$f")
  [[ ${#j} -eq 342 && "$j" =~ ^[0-9a-f]+$ ]] || no "$(basename "$f") no son 171 bytes en hexa."
done

correos=$(git log --format='%ae%n%ce' HEAD | sort -u)
[[ -n "$correos" ]] || no "no pude leer los correos de la historia."
ajenos=$(grep -vE '@users\.noreply\.github\.com$|^noreply@github\.com$' <<< "$correos" || true)
[[ -z "$ajenos" ]] || no "la historia trae un correo que no es noreply."
git bundle create -q "$P/repo.bundle" HEAD
git rev-parse HEAD > "$P/COMMIT"
cp scripts/box-provision.sh "$P/provision.sh"

# `grep` da 1 si no encuentra; 0 es un hallazgo y otra cosa, que no pudo mirar.
rc=0
grep -rIlE '/Users/|/home/[a-z]|[A-Za-z0-9._-]+@[A-Za-z0-9-]+\.[a-z]{2,}' "$P" --exclude=repo.bundle || rc=$?
[[ $rc -ne 0 ]] || no "los archivos de arriba traen una ruta personal o un correo."
[[ $rc -eq 1 ]] || no "no pude revisar el paquete (grep rc=$rc)."

(cd "$P" && find . -type f ! -name SHA256SUMS | LC_ALL=C sort | while IFS= read -r f; do sha_ "$f"; done > SHA256SUMS)
if [[ "$(tar --version 2>/dev/null)" == *bsdtar* ]]; then
  COPYFILE_DISABLE=1 tar --no-xattrs --uid 0 --gid 0 --uname root --gname root -C "$TMP" -cf - multiprover-caja | gzip -n > "$SALIDA"
else
  tar --owner=0 --group=0 --numeric-owner -C "$TMP" -cf - multiprover-caja | gzip -n > "$SALIDA"
fi
cat "$P/SHA256SUMS"
echo "$(sha_ "$SALIDA" | awk '{print $1}')  $SALIDA ($(wc -c < "$SALIDA" | tr -d ' ') B, commit $(cat "$P/COMMIT"))"
