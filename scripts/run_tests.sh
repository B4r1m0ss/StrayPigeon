#!/usr/bin/env bash
# Run the restored main-old unit-test baseline module by module.
# A single-process unittest discover crashes in Qt/QThread teardown on some
# hosts, so we isolate each module (see <internal-notes> §1.1).
set -u
cd "$(dirname "$0")/.."
PY="${PYTHON:-.venv/bin/python}"
[ -x "$PY" ] || PY="${PYTHON:-python3}"
export QT_QPA_PLATFORM="${QT_QPA_PLATFORM:-offscreen}"
pass=0; fail=0; total=0; failed=""
for f in tests/test_*.py; do
  m="tests.$(basename "$f" .py)"
  out=$(timeout "${TEST_TIMEOUT:-180}" "$PY" -m unittest "$m" 2>&1); rc=$?
  n=$(printf '%s\n' "$out" | grep -oE 'Ran [0-9]+ test' | grep -oE '[0-9]+' | head -1); n=${n:-0}
  total=$((total+n))
  if [ "$rc" -eq 0 ]; then
    pass=$((pass+1)); echo "PASS $m ($n)"
  else
    fail=$((fail+1)); failed="$failed $m"; echo "FAIL($rc) $m ($n)"; printf '%s\n' "$out" | tail -15
  fi
done
echo "SUMMARY modules pass=$pass fail=$fail tests_total=$total failed:$failed"
[ "$fail" -eq 0 ]
