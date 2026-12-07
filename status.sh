#!/bin/bash
# حالة مختصرة + آخر سطور السجلات
cd "$(dirname "$0")" || exit 1

echo "── الخدمات ──"
for f in c2 scan1 scan2 exp; do
  if [ -f "$f.pid" ] && kill -0 "$(cat "$f.pid")" 2>/dev/null; then
    echo "  [يعمل]   $f (pid $(cat $f.pid))"
  else
    echo "  [متوقف] $f"
  fi
done

echo
echo "── المنافذ ──"
for p in 5000 5001 52777; do
  if ss -lntu 2>/dev/null | grep -q ":$p\b"; then
    echo "  :$p  يستمع"
  else
    echo "  :$p  مغلق"
  fi
done

echo
echo "── قاعدة البيانات ──"
if command -v sqlite3 >/dev/null 2>&1 && [ -f c2/v4.db ]; then
  sqlite3 c2/v4.db "SELECT 'tried=' || COUNT(*) FROM tried;" 2>/dev/null
  sqlite3 c2/v4.db "SELECT 'bots=' || COUNT(*) FROM tried WHERE verdict='bot';" 2>/dev/null
  sqlite3 c2/v4.db "SELECT verdict || '=' || COUNT(*) FROM tried GROUP BY verdict ORDER BY 2 DESC LIMIT 8;" 2>/dev/null
else
  echo "  (sqlite3 غير متوفر أو لا قاعدة بعد)"
fi

echo
for f in c2 exp scan1; do
  [ -f "$f.log" ] || continue
  echo "── $f.log (آخر 10) ──"
  tail -10 "$f.log"
  echo
done
