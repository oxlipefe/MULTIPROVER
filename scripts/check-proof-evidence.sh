#!/usr/bin/env bash
# La evidencia de proving versionada, contra los guests que dice haber probado y
# contra sí misma.
#
#   bash scripts/check-proof-evidence.sh
#   bash scripts/check-proof-evidence.sh --manifiesto > evidence/proof/SHA256SUMS
#
# No prueba nada ni levanta contenedores: lee `evidence/proof/`. Exige que
#   1. los pines de `prove-block.sh` y de `level3.rs` sean los mismos, y los README
#      digan si la evidencia es de los guests pineados o de unos ya reemplazados;
#   2. cada log vigente cite solo los ELF de `GUESTS`, y ningún log viejo cite
#      uno de esos ni uno pineado;
#   3. los journals de un mismo bloque sean idénticos entre backends y entre
#      logs, e iguales al caso congelado cuando lo hay;
#   4. los logs verdes pasen `--verificar-log`, y dejen de pasar con un nibble del
#      journal cambiado; los rojos no pasen y digan ROJO;
#   5. cada prueba de un log verde verifique, y no verifique con el journal alterado;
#   6. un bloque de Amsterdam diga que la política de mainnet lo rechaza;
#   7. cada prueba tenga su sha256, su paso de `box-run.sh` y el tamaño que dice su log;
#   8. cada archivo tenga el sha256 del manifiesto, y ninguno quede sin declarar;
#   9. los tiempos y memorias de las tablas de los README sean los de los logs;
#  10. `evidence/execution/summary.txt`, el resumen de haber EJECUTADO los guests
#      pineados hoy, nombre esos guests, tenga las cifras que dicen los README y no
#      se pueda leer como una prueba. Sus logs no están versionados.
#
# Comprueba COHERENCIA, no autenticidad: quien reescriba un log y también el
# manifiesto pasa. Las pruebas no están versionadas, así que su sha256 no se puede
# recalcular acá. La certeza está en volver a probar.
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
DIR=evidence/proof
FX=cmd/conformance/fixtures
LARGO_JOURNAL=342
MANIFIESTO=$DIR/SHA256SUMS
TODOS=sp1,openvm,zisk,pico
# Las filas de la tabla del README de la raíz, que no trae el caso congelado.
FILAS_README=9

# Los guests que corrieron los logs vigentes: backend | bytes | sha256. Los pineados
# hoy pueden ser otros: re-pinear no edita los logs ni vuelve a probar nada, así que
# estas filas se cambian solo junto con los logs de una corrida nueva.
GUESTS_FUENTES=b77c8e5 # el commit de cuyas fuentes salieron
GUESTS_PIN=bf572a6     # el commit que los pineó
GUESTS="
sp1|1699816|1928d89961205ea0935c554a6bdbb0a9bd055167832cb1ac9bb76fe62581d72c
openvm|9226760|b4b0270ca53ba03a4a06fb25d38801c8b61a64601a153e33ba8c83426affd542
zisk|1579032|6f75a2d708ee61a90cf4a43f1fcffd8b3488892aa315e4618ba8748c7ddb237e
pico|1610696|06c8037f8e25d2ff47e9d925b6ac12d8d6f68ee890d4150ef1014124fdf45e16
"
# Lo que los dos README tienen que decir según los pineados sean esos o no.
SON_LOS_PINEADOS="These runs used the guests pinned today."
YA_REEMPLAZADOS="None of these runs used a guest pinned today."

# log | verde o rojo | bloque | alcance | los que publican una prueba (- = nadie)
# El bloque es `congelado`, `mainnet:<hash>` o `caso:<ruta que cita el log>=<fixture>`:
# los casos de Amsterdam corrieron desde otra ruta que la versionada.
VIGENTES="
multiproof.txt|verde|congelado|$TODOS|$TODOS
multiproof-gpu.txt|verde|congelado|sp1,zisk|sp1,zisk
multiproof-0xa953374498688824-gpu.txt|verde|mainnet:0xa9533744986888244d786721fc0506984585de242dc3d4e0db6d8337abe75bc4|sp1,zisk|sp1,zisk
multiproof-0x07cddb3b33def263-gpu.txt|verde|mainnet:0x07cddb3b33def263e86256977358a0313899e16a31aaae2e3444368e68da60c9|sp1,zisk|sp1,zisk
multiproof-0x07cddb3b33def263-execute.txt|verde|mainnet:0x07cddb3b33def263e86256977358a0313899e16a31aaae2e3444368e68da60c9|$TODOS|-
multiproof-0x774719ff2206a369.txt|verde|caso:blk/ams-1tx=guest-amsterdam-1tx|$TODOS|$TODOS
multiproof-0xcbbf46f8e7e22145-gpu.txt|verde|caso:$FX/guest-amsterdam=guest-amsterdam|sp1,zisk|sp1,zisk
multiproof-0xcbbf46f8e7e22145-pico-refused.txt|rojo|caso:$FX/guest-amsterdam=guest-amsterdam|sp1,zisk,pico|sp1,zisk
multiproof-0x28878d4c8626267d-gpu.txt|verde|caso:blk/ams-medio=guest-amsterdam-medio|sp1,zisk|sp1,zisk
multiproof-0x8478160a9dc1ba67-gpu-zisk-oom.txt|rojo|caso:blk/ams-cargado=guest-amsterdam-cargado|sp1,zisk|sp1
multiproof-0x8478160a9dc1ba67-execute.txt|verde|caso:blk/ams-cargado=guest-amsterdam-cargado|sp1,openvm,zisk|-
"
# Los que quedan de guests anteriores.
VIEJOS="
multiproof-0x07cddb3b33def263-pico-oom.txt
multiproof-0xa953374498688824.txt
multiproof-sp1-openvm.txt
sp1-memoria.txt
sp1.txt
"

MAL=0
bien() { echo "  ok   $*"; }
malo() { echo "  FAIL $*"; MAL=1; }
sha_() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | awk '{print $1}'; }
journals() { awk '$1 == "journal" && $2 ~ /^[0-9a-f]+$/ { print $2 }' "$1"; }
declarado() { grep -qxF -- "$2" <<< "$1"; }
# Todo lo versionado del directorio salvo su README y el propio manifiesto.
archivos() { (cd "$DIR" && find . -type f ! -name README.md ! -name SHA256SUMS | sed 's,^\./,,' | LC_ALL=C sort); }
manifiesto() { archivos | while IFS= read -r x; do echo "$(sha_ "$DIR/$x")  $x"; done; }

if [[ $# -gt 0 ]]; then
  [[ $# -eq 1 && "$1" == --manifiesto ]] || { echo "uso: check-proof-evidence.sh [--manifiesto]" >&2; exit 2; }
  manifiesto
  exit 0
fi

# Lo que una tabla tiene que decir de un backend: `<tiempo> s, <pico> GiB` si probó,
# `executed`, `not run`, o `**` si falló y la celda lo cuenta en palabras.
celda() { # $1=log $2=backend $3=1 si lleva la memoria
  awk -v b="$2" -v mem="$3" '
    $1 == "backend" { on = ($2 == b); if (on) hay = 1 }
    on && $1 == "puntas" && /NO CORRIÓ/ { fallo = 1 }
    on && $1 == "prove" { t = $2; if (t ~ /ms$/) t = t / 1000; probo = (t ~ /^[0-9]/); t = sprintf("%.1f", t) }
    on && $1 == "memoria" && $2 == "prove" { m = $4 }
    END {
      if (!hay) { print "not run"; exit }
      if (fallo) { print "**"; exit }
      if (!probo) { print "executed"; exit }
      if (length(t) > 5) t = substr(t, 1, length(t) - 5) " " substr(t, length(t) - 4)
      print t " s" (mem ? ", " m " GiB" : "")
    }' "$1"
}

echo "== los pines =="
pin() { sed -n "s/^$1=\([0-9a-f]\{64\}\)$/\1/p" scripts/prove-block.sh; }
pin_rs() { grep -A1 "^pub const $1: &str" cmd/conformance/src/level3.rs | grep -oE '[0-9a-f]{64}' || true; }
PINES=""; DE_LOS_LOGS=""; TAMANOS=""; IGUALES=0
while IFS='|' read -r b n h; do
  [[ -n "$b" ]] || continue
  DE_LOS_LOGS="$DE_LOS_LOGS $b=$h"; TAMANOS="$TAMANOS $b=$n"
done <<< "$GUESTS"
for par in \
  sp1:ELF_SHA256_ESPERADO:ELF_CON_PATCH_SHA256 \
  openvm:ELF_OPENVM_SHA256_ESPERADO:ELF_OPENVM_SHA256 \
  zisk:ELF_ZISK_SHA256_ESPERADO:ELF_ZISK_SHA256 \
  pico:ELF_PICO_SHA256_ESPERADO:ELF_PICO_SHA256; do
  IFS=: read -r b sh rs <<< "$par"
  a=$(pin "$sh"); c=$(pin_rs "$rs")
  if [[ ${#a} -eq 64 && "$a" == "$c" ]]; then bien "$b $a"; else malo "$b: receta '$a', level3 '$c'"; fi
  PINES="$PINES $b=$a"
  [[ "$DE_LOS_LOGS " != *" $b=$a "* ]] || IGUALES=$((IGUALES + 1))
done
case $IGUALES in
  4) dicen=$SON_LOS_PINEADOS; callan=$YA_REEMPLAZADOS ;;
  0) dicen=$YA_REEMPLAZADOS; callan=$SON_LOS_PINEADOS ;;
  *) dicen=""; callan=""; malo "$IGUALES de los 4 guests de los logs siguen pineados: se re-pinean juntos" ;;
esac
for x in "$DIR/README.md" README.md; do
  # Una frase puede estar partida en dos líneas.
  texto=$(tr '\n' ' ' < "$x")
  if [[ -n "$dicen" && "$texto" == *"$dicen"* && "$texto" != *"$callan"* ]]; then
    bien "$x: \"$dicen\""
  else
    malo "$x: no dice (o contradice) \"$dicen\""
  fi
done
for x in "$GUESTS_FUENTES" "$GUESTS_PIN" $(tr ' ' '\n' <<< "$DE_LOS_LOGS" | sed -n 's/^.*=//p'); do
  grep -qF -- "\`$x\`" "$DIR/README.md" || malo "$DIR/README.md no nombra \`$x\`"
done

# La receta contrasta el caso por la ruta que el log cita, así que corre sobre
# una copia mínima del árbol con los casos en esa ruta.
TMP=$(mktemp -d "${TMPDIR:-/tmp}/evidencia.XXXXXX")
trap 'rm -rf "${TMP:?}"' EXIT
mkdir -p "$TMP/$DIR" "$TMP/blk" "$TMP/$FX"
cp -R scripts "$TMP/scripts"
cp -R "$FX"/guest* "$TMP/$FX/"
# Y con los pines de los guests que corrieron: contra los de hoy la receta rechaza
# todo log de un guest reemplazado, que es lo que tiene que hacer.
for par in sp1:ELF openvm:ELF_OPENVM zisk:ELF_ZISK pico:ELF_PICO; do
  IFS=: read -r b v <<< "$par"
  h=$(sed -n "s/^$b=//p" <<< "${DE_LOS_LOGS// /$'\n'}"); n=$(sed -n "s/^$b=//p" <<< "${TAMANOS// /$'\n'}")
  sed "s/^${v}_SHA256_ESPERADO=.*/${v}_SHA256_ESPERADO=$h/; s/^${v}_BYTES_ESPERADOS=.*/${v}_BYTES_ESPERADOS=$n/" \
    "$TMP/scripts/prove-block.sh" > "$TMP/receta.sh"
  mv "$TMP/receta.sh" "$TMP/scripts/prove-block.sh"
  if ! grep -qx "${v}_SHA256_ESPERADO=$h" "$TMP/scripts/prove-block.sh" \
    || ! grep -qx "${v}_BYTES_ESPERADOS=$n" "$TMP/scripts/prove-block.sh"; then
    malo "$b: la receta no tomó el ELF de los logs"
  fi
done
for x in 1tx medio cargado; do cp -R "$FX/guest-amsterdam-$x" "$TMP/blk/ams-$x"; done
receta() { (cd "$TMP" && bash scripts/prove-block.sh --verificar-log "$@") > "$TMP/salida" 2>&1; }

VISTOS="" # hash=journal, para cruzar los logs de un mismo bloque
while IFS='|' read -r f color bloque alcance prueban; do
  [[ -n "$f" ]] || continue
  log="$DIR/$f"
  echo "== $f ($color) =="
  [[ -f "$log" ]] || { malo "falta"; continue; }
  n=$(tr ',' '\n' <<< "$alcance" | grep -c .)
  np=0; [[ "$prueban" == - ]] || np=$(tr ',' '\n' <<< "$prueban" | grep -c .)

  malos=0; filas=0
  while read -r b sha; do
    filas=$((filas + 1))
    [[ "$DE_LOS_LOGS " == *" $b=$sha "* ]] || malos=$((malos + 1))
  done < <(awk '$1 == "backend" { b = $2 } $1 == "elf" { s = $NF; sub(/\)$/, "", s); print b, s }' "$log")
  if [[ $filas -eq $n && $malos -eq 0 ]]; then bien "$n ELF, los de \`GUESTS\`"; else malo "ELF: $filas filas, $malos de otro guest, se esperaban $n"; fi

  # Un backend que falló no publica journal: en un log rojo son los que probaron.
  nj=$n; [[ "$color" == verde ]] || nj=$np
  j=$(journals "$log" | sort -u); k=$(journals "$log" | grep -c . || true)
  if [[ ${#j} -eq $LARGO_JOURNAL && $k -eq $nj ]]; then bien "$k journals idénticos"; else malo "journals: $k, se esperaban $nj iguales"; j=""; fi

  ident=(); fixture=""
  case "$bloque" in
    congelado) fixture=guest ;;
    mainnet:*) h=${bloque#mainnet:}; ident=(--expect-block-hash "$h") ;;
    caso:*) c=${bloque#caso:}; ident=(--caso "${c%%=*}"); fixture=${c##*=} ;;
  esac
  if [[ -n "$fixture" ]]; then
    h=$(awk '$1 == "block_hash" { print $2 }' "$FX/$fixture/block-journal.txt")
    if grep -qF "sha256 $(sha_ "$FX/$fixture/block-input.bin"))" "$log" || [[ "$bloque" == congelado ]]; then
      bien "el input es el de $fixture"
    else
      malo "el input no es el de $fixture"
    fi
    campos=$(awk '$1 ~ /^(block_hash|parent_hash|pre_state_root|post_state_root|output_digest)$/ { printf "%s", substr($2, 3) }' "$FX/$fixture/block-journal.txt")
    if [[ -n "$j" && "${j:22}" == "$campos" ]]; then bien "journal = $fixture"; else malo "el journal no es el de $fixture"; fi
  fi
  if [[ -n "$j" ]]; then
    [[ "0x${j:22:64}" == "$h" ]] || malo "el journal nombra otro bloque que $h"
    [[ "$bloque" == congelado || "$f" == "multiproof-${h:0:18}"[.-]* ]] || malo "el nombre del archivo no es el del bloque"
    previo=$(sed -n "s/^$h=//p" <<< "$VISTOS" | head -1)
    if [[ -z "$previo" ]]; then
      VISTOS="$VISTOS"$'\n'"$h=$j"
    elif [[ "$previo" == "$j" ]]; then
      bien "mismo journal que el otro log de este bloque"
    else
      malo "otro journal que el otro log de este bloque"
    fi
    # El byte 10 del journal es el fork; 08 = Amsterdam.
    frase=0; grep -q '^NO AFIRMA que mainnet acepte este bloque: .* mainnet lo RECHAZA\.$' "$log" && frase=1
    if [[ "${j:20:2}" == 08 && $frase -eq 1 ]]; then bien "Amsterdam, y dice que mainnet lo rechaza"
    elif [[ "${j:20:2}" == 08 ]]; then malo "Amsterdam, y no dice que mainnet lo rechaza"
    elif [[ $frase -eq 1 ]]; then malo "dice que mainnet lo rechaza y no es de Amsterdam"; fi
  fi

  cp "$log" "$TMP/log"
  rc=0; receta "$TMP/log" --backends "$alcance" ${ident[@]+"${ident[@]}"} || rc=$?
  if [[ "$color" == verde ]]; then
    if [[ $rc -eq 0 ]]; then bien "--verificar-log lo acepta"; else malo "--verificar-log rc=$rc: $(grep -m1 -E 'FAIL|error' "$TMP/salida" || true)"; fi
    otro=0; [[ "${j: -1}" == 0 ]] && otro=1
    sed "s/$j/${j%?}$otro/" "$log" > "$TMP/log"
    rc=0; receta "$TMP/log" --backends "$alcance" ${ident[@]+"${ident[@]}"} || rc=$?
    if [[ $rc -ne 0 ]] && grep -q 'FAIL output_digest' "$TMP/salida"; then bien "con el journal cambiado lo rechaza"; else malo "acepta un journal cambiado (rc=$rc)"; fi
  elif [[ $rc -ne 0 ]] && grep -q '^VEREDICTO: ROJO' "$log" && [[ -s "$DIR/failures/$f" ]]; then
    bien "rojo declarado, con su causa en failures/"
  else
    malo "rojo mal declarado (rc=$rc)"
  fi

  if [[ "$prueban" != - ]]; then
    v="$DIR/verify/$f"
    for b in ${prueban//,/ }; do
      s=$(awk -v f="$f" -v b="$b" '$4 == f && $5 == b { print $1, $2, $3 }' "$DIR/proofs.sha256")
      read -r p_sha p_bytes p_paso p_resto <<< "$s" || true
      en_log=$(awk -v b="$b" '$1 == "backend" { on = ($2 == b) } on && $1 == "prove" { print $4 }' "$log")
      if [[ "$p_sha" =~ ^[0-9a-f]{64}$ && ! "$p_sha" =~ ^0+$ && -z "$p_resto" && "$p_bytes" == "$en_log" ]] \
        && grep -qE "^  paso ${p_paso##*/} " scripts/box-run.sh; then
        bien "$b: prueba de $p_bytes B, del paso $p_paso"
      else
        malo "$b: la línea de su prueba no cuadra ('$s'; el log dice $en_log B)"
      fi
      if [[ "$color" == rojo ]]; then
        [[ ! -e "$v" ]] || malo "un log rojo no tiene re-verificación"
        continue
      fi
      sec() { awk -v s="==> $1 <==" '/^==> / { on = ($0 == s); next } on' "$v"; }
      # El proceso entero se lee antes de buscar: con pipefail, un `grep -q` que
      # corta la tubería da falso.
      limpia=$(sec "verify-$b.txt"); mutada=$(sec "verify-$b-mutada.txt")
      if [[ "$limpia" == *"la prueba intacta verifica"* && "$limpia" == *"journal $j"* && "$limpia" != *FAIL* ]]; then
        bien "$b: la prueba verifica y publica ese journal"
      else
        malo "$b: la prueba no verifica o publica otro journal"
      fi
      if [[ "$mutada" == *"se invierte un bit de su post_state_root"* && "$mutada" == *"ok   la prueba con el journal alterado NO verifica: "* && "$mutada" != *FAIL* ]]; then
        bien "$b: alterada, se rechaza"
      else
        malo "$b: no consta el rechazo de la alterada"
      fi
    done
  fi
done <<< "$VIGENTES"

echo "== los archivos =="
nombres=$(cut -d'|' -f1 <<< "$VIGENTES" | grep .)
for p in "$DIR"/*.txt "$DIR"/verify/*.txt "$DIR"/failures/*.txt; do
  f=$(basename "$p")
  if declarado "$nombres" "$f"; then
    grep -qF "\`$f\`" "$DIR/README.md" || malo "$f no está en el README"
  elif [[ "$p" == "$DIR/$f" ]] && declarado "$VIEJOS" "$f"; then
    grep -qF "\`$f\`" "$DIR/README.md" || malo "$f no está en el README"
    for par in $PINES $DE_LOS_LOGS; do
      ! grep -qF "${par#*=}" "$p" || malo "$f está declarado viejo y cita un ELF pineado o de los logs vigentes"
    done
  else
    malo "$p no está declarado"
  fi
done
esperadas=$(awk -F'|' '$5 != "" && $5 != "-" { n += split($5, x, ",") } END { print n + 0 }' <<< "$VIGENTES")
if [[ $(awk '!/^#/ { n++; if (!($1 in v)) d++; v[$1] } END { print n + 0, d + 0 }' "$DIR/proofs.sha256") == "$esperadas $esperadas" ]]; then
  bien "$esperadas pruebas, cada una con su sha256"
else
  malo "proofs.sha256 no trae exactamente $esperadas pruebas"
fi
if [[ -s "$MANIFIESTO" ]] && difs=$(diff "$MANIFIESTO" <(manifiesto)); then
  bien "$(grep -c . "$MANIFIESTO") archivos = el manifiesto"
else
  malo "el manifiesto no coincide: $(awk '/^[<>]/ { print $3 }' <<< "${difs:-falta}" | sort -u | tr '\n' ' ')"
fi

echo "== lo que solo se ejecutó =="
# Una falla por línea; nada si todo está bien. Es una función para poder correrla
# también sobre copias alteradas y exigir que las rechace.
SOLO_EJECUCION="EXECUTION ONLY: none of these runs produced or verified a proof."
ejecucion() { # $1=dir con summary.txt y README.md $2=README de las pruebas $3=README de la raíz
  local r="$1/summary.txt" b k h n x texto lista
  [[ -f "$r" && -f "$1/README.md" ]] || { echo "falta $1/summary.txt o su README"; return 0; }
  lista=$(cd "$1" && find . -type f | LC_ALL=C sort | tr '\n' ' ')
  [[ "$lista" == "./README.md ./summary.txt " ]] || echo "sobran o faltan archivos: $lista"
  [[ "$(head -1 "$r")" == "$SOLO_EJECUCION" ]] || echo "el resumen no empieza diciendo que no hay prueba"
  if sed 1d "$r" | grep -v '^#' | grep -iE 'multiproof|prove|proof|verif'; then echo "la línea de arriba habla de una prueba"; fi

  # Los guests son los pineados hoy, por tamaño y por sha256.
  for x in sp1:ELF openvm:ELF_OPENVM zisk:ELF_ZISK pico:ELF_PICO; do
    b=${x%%:*}; k=${x#*:}
    h=$(pin "${k}_SHA256_ESPERADO"); n=$(sed -n "s/^${k}_BYTES_ESPERADOS=//p" scripts/prove-block.sh)
    [[ "$(grep "^guest | $b |" "$r")" == "guest | $b | $n | $h" ]] || echo "$b: el guest del resumen no es el pineado"
  done

  # Las filas: la forma, los pasos de cada backend y los mismos casos en todos.
  awk -F ' [|] ' '
    NR == 1 || /^#/ || /^$/ { next }
    $1 == "guest" && NF == 4 { guests++; next }
    $1 == "mainnet" && NF == 3 && $3 ~ /^0x[0-9a-f]+$/ && length($3) == 66 { if (vistos[$3]++) print "bloque repetido: " $3; next }
    ($1 == "run" || $1 == "refused") && NF == 8 && $2 ~ /^(sp1|openvm|zisk|pico)$/ {
      if ($4 !~ /^[1-9][0-9]*$/ || $4 != $5) print $2 " " $3 ": " $4 " de " $5
      if (length($7) != 64 || $7 !~ /^[0-9a-f]+$/ || $7 ~ /^0+$/) print $2 " " $3 ": sin el sha256 del log"
      if (index($6, $2 "-") != 1) print $2 " " $3 ": el log es de otro (" $6 ")"
      if (($6 in sha) && sha[$6] != $7) print $6 ": dos sha256"
      if (($7 in log_de) && log_de[$7] != $6) print $6 ": el sha256 de otro log"
      sha[$6] = $7; log_de[$7] = $6
      if ($0 in fila) print "fila repetida: " $0
      fila[$0]
      if ($1 == "run") casos[$2, $3] += $5; else rechazos[$2]++
      pasos[$3] = pasos[$3] || $1 == "run"
      next
    }
    { print "línea que no se entiende: " $0 }
    END {
      if (guests != 4) print guests + 0 " guests, se esperaban 4"
      split("sp1 openvm pico zisk", bs, " "); np = split("kat blocks newer-cases level3 level3-outside", ps, " ")
      for (i = 1; i <= np; i++) conocido[ps[i]]
      for (p in pasos) if (pasos[p] && !(p in conocido)) print "paso desconocido: " p
      for (i = 1; i <= 4; i++) {
        if (!rechazos[bs[i]]) print bs[i] ": ningún input rechazado"
        for (j = 1; j <= np; j++) {
          if (ps[j] == "kat" && bs[i] == "zisk") { if (casos["zisk", "kat"]) print "zisk kat: el README dice que no corrió"; continue }
          if (!casos[bs[i], ps[j]]) print bs[i] ": falta " ps[j]
          else if (casos[bs[i], ps[j]] != casos["sp1", ps[j]]) print bs[i] " " ps[j] ": otros casos que sp1"
        }
      }
    }' "$r"

  # Las cifras de los README, con el separador de miles de sus tablas.
  miles() { awk -v n="$1" 'BEGIN { while (length(n) > 3) { s = " " substr(n, length(n) - 2) s; n = substr(n, 1, length(n) - 3) } print n s }'; }
  suma() { awk -F ' [|] ' -v p="$1" '$1 == "run" && $2 == "sp1" && $3 == p { n += $5 } END { print n + 0 }' "$r"; }
  local de_mainnet; de_mainnet=$(grep -c '^mainnet |' "$r" || true)
  for x in kat blocks newer-cases level3 level3-outside; do
    grep -qF "| \`$x\` | $(miles "$(suma "$x")") |" "$1/README.md" || echo "$1/README.md: la fila de $x no dice $(miles "$(suma "$x")")"
  done
  grep -qF "$de_mainnet of them from mainnet" "$1/README.md" || echo "$1/README.md: no dice $de_mainnet bloques de mainnet"
  texto=$(tr '\n' ' ' < "$1/README.md")
  [[ "$texto" == *"**$SOLO_EJECUCION**"* ]] || echo "$1/README.md: no dice que no hay prueba"
  # Mientras los guests de hoy no tengan prueba, los otros README tienen que decirlo
  # y mandar acá al que busque de dónde salen las cifras.
  if [[ $IGUALES -eq 0 ]]; then
    texto=$(tr '\n' ' ' < "$2")
    [[ "$texto" == *"executed but not proved"* && "$texto" == *"(../execution/README.md)"* ]] || echo "$2: no dice que los de hoy solo se ejecutaron, o no enlaza el resumen"
    [[ "$texto" == *" the $(miles "$(suma level3)") cases of level 3 and for $de_mainnet mainnet blocks"* ]] || echo "$2: sus cifras no son las del resumen"
    texto=$(tr '\n' ' ' < "$3")
    [[ "$texto" == *"executed but not proved ([summary of those runs](evidence/execution/README.md))"* ]] || echo "$3: no dice que los de hoy solo se ejecutaron, o no enlaza el resumen"
  fi
}
EJ=evidence/execution
fallas=$(ejecucion "$EJ" "$DIR/README.md" README.md)
if [[ -z "$fallas" ]]; then bien "$EJ: los guests pineados, y las cifras de los README"; else while IFS= read -r x; do malo "$x"; done <<< "$fallas"; fi

# Cada alteración tiene que dar SU falla: que el chequeo no pueda quedar mirando nada.
altera() { # $1=qué $2=archivo (summary | execution | proof | root) $3=programa de sed $4=la falla
  local m="$TMP/ej" f antes
  rm -rf "$m"; mkdir -p "$m"
  cp -R "$EJ" "$m/execution"; cp "$DIR/README.md" "$m/proof.md"; cp README.md "$m/root.md"
  case "$2" in summary) f="$m/execution/summary.txt" ;; execution) f="$m/execution/README.md" ;; *) f="$m/$2.md" ;; esac
  antes=$(sha_ "$f"); sed "$3" "$f" > "$m/nuevo"; mv "$m/nuevo" "$f"
  if [[ "$antes" == "$(sha_ "$f")" ]]; then malo "alteración \"$1\": no cambió nada"
  elif ejecucion "$m/execution" "$m/proof.md" "$m/root.md" | grep -F -- "$4" > /dev/null; then bien "se rechaza: $1"
  else malo "alteración \"$1\": no da \"$4\""; fi
}
p1=$(pin ELF_SHA256_ESPERADO); otro=f; [[ "$p1" != f* ]] || otro=0
viejo=$(awk -F'|' '$1 == "sp1" { print $2 " | " $3 }' <<< "$GUESTS")
altera "el guest que sí se probó" summary "s/^guest | sp1 | .*/guest | sp1 | $viejo/" "sp1: el guest del resumen no es el pineado"
altera "un nibble del sha256" summary "s/$p1/$otro${p1#?}/" "sp1: el guest del resumen no es el pineado"
altera "un caso que no coincide" summary 's/^\(run | pico | level3 | \)[0-9]*/\11/' "pico level3: 1 de "
altera "menos casos en un backend" summary '/^run | zisk | newer-cases | 1378/d' "zisk newer-cases: otros casos que sp1"
altera "un paso que no corrió" summary '/^run | openvm | level3 |/d' "openvm: falta level3"
altera "sin los negativos" summary '/^refused | pico/d' "pico: ningún input rechazado"
altera "sin el sha256 de un log" summary '/^run | sp1 | kat/s/[0-9a-f]\{64\}/pendiente/' "sp1 kat: sin el sha256 del log"
altera "sin la advertencia" summary '1s/.*/Runs of the pinned guests./' "no empieza diciendo que no hay prueba"
altera "un comando que prueba" summary '/^run | sp1 | blocks/s/lote sp1/zkvm prove/' "habla de una prueba"
altera "un bloque de mainnet menos" summary '/^mainnet | 24628611/d' "no dice 2 bloques de mainnet"
altera "la cifra del README" proof 's/ [0-9 ]* cases of level 3/ 13 870 cases of level 3/' "sus cifras no son las del resumen"
altera "probados en el README" proof 's/executed but not proved/executed and proved/' "no dice que los de hoy solo se ejecutaron"
altera "probados en el README de la raíz" root 's/executed but not proved/proved/' "no dice que los de hoy solo se ejecutaron"
altera "la cifra de la tabla" execution 's/| 3 496 |/| 3 497 |/' "la fila de newer-cases no dice"
altera "la advertencia del README" execution 's/none of these runs/some of these runs/' "no dice que no hay prueba"

echo "== las tablas de los README =="
# Una fila es de un log si lo nombra; las columnas salen del encabezado de su tabla.
tabla() { # $1=README $2=1 si lleva la memoria $3=filas que tiene que haber
  local linea log campos i x v b filas=0 cols=()
  while IFS= read -r linea; do
    [[ "$linea" == '|'* ]] || { cols=(); continue; }
    IFS='|' read -r -a campos <<< "${linea#|}"
    for i in "${!campos[@]}"; do
      x=${campos[i]}; x=${x#"${x%%[! ]*}"}; campos[i]=${x%"${x##*[! ]}"}
    done
    if [[ ${#cols[@]} -eq 0 ]]; then cols=("${campos[@]}"); continue; fi
    [[ " ${cols[*]} " == *" SP1 "* ]] || continue
    log=$(grep -oE 'multiproof[-0-9a-z]*\.txt' <<< "$linea" | head -1 || true)
    [[ -n "$log" ]] || { [[ "$linea" == '|---'* ]] || malo "$1: una fila no nombra su log: $linea"; continue; }
    declarado "$nombres" "$log" || { malo "$1: $log no es un log vigente"; continue; }
    filas=$((filas + 1))
    for i in "${!cols[@]}"; do
      case "${cols[i]}" in SP1) b=sp1 ;; ZisK) b=zisk ;; OpenVM) b=openvm ;; Pico) b=pico ;;
        Hardware)
          x=CPU; ! grep -q '^recurso  *: gpu' "$DIR/$log" || x=GPU
          [[ "${campos[i]}" == "$x"* ]] || malo "$1: $log corrió en $x y dice '${campos[i]}'"
          continue ;;
        *) continue ;;
      esac
      v=$(celda "$DIR/$log" "$b" "$2")
      x=${campos[i]% (1)}
      # Lo que probó en una corrida roja lleva la marca de que no se verificó aparte.
      if [[ "$v" == *" s"* ]] && grep -q "^$log|rojo|" <<< "$VIGENTES"; then v="$v (2)"; fi
      if [[ "$x" == "$v" || ( "$v" == '**' && "$x" == '**'* ) ]]; then :
      else malo "$1: $log, $b dice '${campos[i]}' y el log '$v'"; fi
    done
  done < "$1"
  if [[ $filas -eq $3 ]]; then bien "$1: $filas filas = los logs"; else malo "$1: $filas filas, se esperaban $3"; fi
}
tabla "$DIR/README.md" 1 "$(grep -c . <<< "$nombres")"
tabla README.md 0 "$FILAS_README"
# Nada que identifique a la máquina o a quien la corrió.
if grep -rnE '/Users/|/home/|\.internal|[A-Za-z0-9._-]+@[A-Za-z0-9-]+\.[a-z]{2,}|(^|[^0-9.])10\.[0-9]+\.[0-9]+\.[0-9]+' "$DIR" "$EJ"; then
  malo "las líneas de arriba traen una ruta personal, un host o un correo"
else
  bien "sin rutas personales, hosts ni correos"
fi

echo
if [[ $MAL -eq 0 ]]; then echo "RESULTADO: la evidencia es coherente. $dicen"; else echo "RESULTADO: ROJO."; exit 1; fi
