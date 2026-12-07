#!/bin/bash
cd "$(dirname "$0")"
for f in c2 scan1 scan2 exp; do
  [ -f "$f.pid" ] && kill -9 "$(cat "$f.pid")" 2>/dev/null
  rm -f "$f.pid"
done
pkill -9 masscan 2>/dev/null
echo "متوقف"
