#!/bin/bash
# إيقاف كل شيء بهدوء
cd "$(dirname "$0")" || exit 1
for f in c2 scan1 scan2 exp; do
  [ -f "$f.pid" ] && { kill -9 "$(cat "$f.pid")" 2>/dev/null; rm -f "$f.pid"; }
done
pkill -9 -f 'python3 -m scan\.' 2>/dev/null
pkill -9 -f 'node server\.js'   2>/dev/null
pkill -9 masscan                2>/dev/null
sleep 0.3
echo "متوقف — راجع: bash status.sh"
