#!/usr/bin/env python3
"""يحقن PSK في bot/bot.c (مُعمّى بـ XOR 0x5A) وفي c2/psk.js.

الاستعمال:  python3 tools/inject_psk.py ['نص-الـPSK']
بلا وسيط: يولّد PSK عشوائيًا آمنًا ويطبعه.
"""
import os
import re
import secrets
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BOT = os.path.join(ROOT, "bot", "bot.c")
JS = os.path.join(ROOT, "c2", "psk.js")
XOR = 0x5A

psk = (sys.argv[1] if len(sys.argv) > 1 else secrets.token_hex(16)).encode("latin1")
psk = psk[:32].ljust(32, b"\0")
assert len(psk) == 32

body = []
for i in range(0, 32, 8):
    body.append("  " + ", ".join("0x%02x" % (b ^ XOR) for b in psk[i:i + 8]) + ",")
arr = "static const uint8_t OBF_PSK[32]={\n" + "\n".join(body) + "\n};"

src = open(BOT, encoding="utf-8").read()
new, n = re.subn(r"static const uint8_t OBF_PSK\[32\]=\{[^}]*\};", arr, src, count=1)
if not n:
    sys.exit("لم أجد OBF_PSK في bot/bot.c")
open(BOT, "w", encoding="utf-8").write(new)

raw = psk.decode("latin1")
js = open(JS, encoding="utf-8").read()
js, n = re.subn(r"const RAW = '[^']*';", "const RAW = '%s';" % raw, js, count=1)
if not n:
    sys.exit("لم أجد RAW في c2/psk.js")
open(JS, "w", encoding="utf-8").write(js)

print("PSK:", raw)
