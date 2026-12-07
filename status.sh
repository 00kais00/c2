#!/bin/bash
# حالة مختصرة + آخر سطور السجلات
cd "$(dirname "$0")" || exit 1
for f in c2 scan1 scan2 exp; do
  if [ -f "$f.pid" ] && kill -0 "$(cat "$f.pid")" 2>/dev/null; then
    echo "  [يعمل] $f (${f}.pid)"
  else
    echo "  [متوقف] $f"
  fi
done
echo
for f in c2 exp scan1; do
  [ -f "$f.log" ] || continue
  echo "── $f.log (آخر 8) ──"
  tail -8 "$f.log"
  echo
done
