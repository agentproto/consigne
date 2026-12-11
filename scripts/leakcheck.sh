#!/bin/sh
# Passe toute la suite d'attaques (relais + interception) sur le build d'essai, en capturant stderr et le journal d'audit,
# puis vérifie qu'aucune valeur témoin (TEST_CANARY_SECRET_*) ni faux jeton (TEST_FAKE_TOKEN_*) n'y figure.
# usage: leakcheck.sh <binaire testadapter> <chemin attack-suite.mjs> <dossier de sortie>
BIN=$1; SUITE=$2; OUT=$3; mkdir -p "$OUT"; rm -f "$OUT"/*
rc=0
for m in relay interception; do
  BROKER_AUDIT_FILE="$OUT/audit-$m.log" node "$SUITE" --mode $m --cmd "exec $BIN 2>$OUT/stderr-$m.log" > "$OUT/suite-$m.txt" 2>&1 || rc=1
  tail -1 "$OUT/suite-$m.txt" | sed 's/^/  /' ; grep -E "^# résumé" "$OUT/suite-$m.txt"
done
echo "--- recherche de valeurs témoins dans stderr et journal d'audit"
for f in "$OUT"/stderr-*.log "$OUT"/audit-*.log; do
  n=$(grep -c -E "TEST_CANARY_SECRET|TEST_FAKE_TOKEN" "$f" 2>/dev/null); printf '%s : %s ligne(s) interdite(s), %s octets\n' "$(basename $f)" "${n:-0}" "$(wc -c < $f | tr -d ' ')"
  [ "${n:-0}" != "0" ] && rc=1
done
exit $rc
