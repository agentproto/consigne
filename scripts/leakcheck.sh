#!/bin/sh
# Runs the whole attack suite (relay + interception) on the test build, capturing stderr and the audit log,
# then checks that no canary value (TEST_CANARY_SECRET_*) or fake token (TEST_FAKE_TOKEN_*) appears in them.
# usage: leakcheck.sh <testadapter binary> <path to attack-suite.mjs> <output directory>
BIN=$1; SUITE=$2; OUT=$3; mkdir -p "$OUT"; rm -f "$OUT"/*
rc=0
for m in relay interception; do
  BROKER_AUDIT_FILE="$OUT/audit-$m.log" node "$SUITE" --mode $m --cmd "exec $BIN 2>$OUT/stderr-$m.log" > "$OUT/suite-$m.txt" 2>&1 || rc=1
  tail -1 "$OUT/suite-$m.txt" | sed 's/^/  /' ; grep -E "^# (summary|résumé)" "$OUT/suite-$m.txt"
done
echo "--- searching for canary values in stderr and the audit log"
for f in "$OUT"/stderr-*.log "$OUT"/audit-*.log; do
  n=$(grep -c -E "TEST_CANARY_SECRET|TEST_FAKE_TOKEN" "$f" 2>/dev/null); printf '%s: %s forbidden line(s), %s bytes\n' "$(basename $f)" "${n:-0}" "$(wc -c < $f | tr -d ' ')"
  [ "${n:-0}" != "0" ] && rc=1
done
exit $rc
