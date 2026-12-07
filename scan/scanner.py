#!/usr/bin/env python3
import asyncio, re, subprocess, sys, os, time, signal, random
from . import common, fp

RATE  = int(os.getenv("RATE", "1200"))
CONC  = int(os.getenv("CONC", "900"))
SHARD = os.getenv("SHARD", "")
PORTS = "23,22,2323,80,81,8080,8888,8443,7547,37215,8291,52869,49152,8090,9000,5555"

PROBE = {
 23: b"\r\n", 2323: b"\r\n",
 5555: b"CNXN\x00\x00\x00\x01\x00\x10\x00\x00\x07\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\n",
 80: b"GET / HTTP/1.0\r\n\r\n", 81: b"GET / HTTP/1.0\r\n\r\n",
 8080: b"GET / HTTP/1.0\r\n\r\n", 8888: b"GET / HTTP/1.0\r\n\r\n",
 8090: b"GET / HTTP/1.0\r\n\r\n", 9000: b"GET / HTTP/1.0\r\n\r\n",
 7547: b"GET / HTTP/1.0\r\n\r\n", 37215: b"GET / HTTP/1.0\r\n\r\n",
 8291: b"\x00\x00\x00\x00",
}
FP = [
 (re.compile(rb"luci|cgi-bin/luci|archer", re.I), "tplink"),
 (re.compile(rb"device\.rsp|___S_O_S_T_R_E_A", re.I), "tbk"),
 (re.compile(rb"supervisor/|avtech", re.I), "avtech"),
 (re.compile(rb"nas_sharing|dlink|dns-3", re.I), "dlink"),
 (re.compile(rb"realtek|goform/formSysCmd", re.I), "realtek"),
 (re.compile(rb"hkvision|dvrdvs|/SDK/webLanguage|appwebsdk", re.I), "hikvision"),
 (re.compile(rb"hg532|huawei", re.I), "huawei"),
 (re.compile(rb"gpon|gponform", re.I), "gpon"),
 (re.compile(rb"routeros|mikrotik|routerboard", re.I), "mikrotik"),
 (re.compile(rb"^CNXN|daemon:.*adb", re.I), "adb"),
 (re.compile(rb"login:|Username:|[$#]\s*$|router", re.I), "telnet"),
]

def ports():
    p = PORTS.split(","); random.shuffle(p); return ",".join(p)

def masscan():
    out = f"/tmp/m4_{os.getpid()}.txt"
    cmd = ["masscan", "--rate", str(RATE), "-p" + ports(),
           "--output-format", "list", "--output-filename", out, "--randomize-hosts"]
    cmd += ["--shard", SHARD] if SHARD else ["0.0.0.0/0"]
    subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return out

def tail(p):
    while not os.path.exists(p):
        time.sleep(1)
    f = open(p)
    while True:
        l = f.readline()
        if not l:
            time.sleep(0.25); continue
        m = re.match(r"open tcp (\d+) (\S+)", l)
        if m:
            yield m.group(2), int(m.group(1))

async def sig(ip, port):
    """بصمة سلبية: أوامر تركيبية على منافذ shell فقط"""
    if port not in (23, 2323):
        return {}
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), 6)
    except Exception:
        return {}
    d = b""
    try:
        await asyncio.wait_for(r.read(2048), 2)
        n = "%08x" % random.getrandbits(32)
        cmd = (f"echo V4{n}\n"
               f"(printf 'V4{n}' | (sha256sum 2>/dev/null||md5sum 2>/dev/null||cksum)|cut -c1-12)\n"
               f"cat /proc/sys/kernel/hostname 2>/dev/null\n"
               f"cat /sys/class/net/eth0/address 2>/dev/null\n"
               f"ls -1 /sys/class/net|wc -l\n"
               f"ls -1 / 2>/dev/null|wc -l\n"
               f"sed -n 's/^ *machine *: //p;/machine/p' /proc/cpuinfo 2>/dev/null|head -1\n"
               f"readlink /proc/self/exe 2>/dev/null\n")
        w.write(cmd.encode()); await w.drain()
        d = await asyncio.wait_for(r.read(4096), 4)
    except Exception:
        pass
    finally:
        try: w.close()
        except Exception: pass
    return parse(d)

def parse(d):
    t = d.decode("latin1", "ignore")
    out = {}
    lines = [x.strip() for x in t.splitlines() if x.strip()]
    if lines: out["host"] = lines[0]
    if len(lines) > 1: out["mac"] = lines[1]
    if len(lines) > 2 and lines[2].isdigit(): out["nifs"] = lines[2]
    if len(lines) > 3 and lines[3].isdigit(): out["root"] = lines[3]
    if len(lines) > 4: out["cpu"] = lines[4]
    if len(lines) > 5: out["rd"] = lines[5]
    return out

async def grab(ip, port, sem, q):
    async with sem:
        await asyncio.sleep(random.uniform(0, 0.6))
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), 6)
        except Exception:
            return
        d = b""
        try:
            if port in PROBE:
                w.write(PROBE[port]); await w.drain()
            d = await asyncio.wait_for(r.read(4096), 5)
        except Exception:
            pass
        finally:
            try: w.close()
            except Exception: pass
        kind = next((k for rx, k in FP if rx.search(d or b"")), None)
        if not kind:
            return
        f = await sig(ip, port) if kind == "telnet" else {}
        f.setdefault("banner", (d or b"")[:200].decode("latin1", "ignore"))
        trust = fp.trust_from(f, "none")
        if trust < 25:
            return
        await q.put((ip, port, kind, trust, fp.banner_hash(d), f))

async def main():
    sem = asyncio.Semaphore(CONC)
    q = asyncio.Queue()
    stop = {"v": False}
    signal.signal(signal.SIGINT, lambda *_: stop.update(v=True))
    out = masscan()
    loop = asyncio.get_event_loop()
    tasks = []

    def feed():
        for ip, port in tail(out):
            if stop["v"]:
                break
            tasks.append(loop.create_task(grab(ip, port, sem, q)))

    loop.run_in_executor(None, feed)
    n = 0
    while True:
        try:
            ip, port, kind, trust, bh, f = await asyncio.wait_for(q.get(), 2)
        except asyncio.TimeoutError:
            if stop["v"] and not tasks:
                break
            continue
        if trust < 30:
            continue
        await common.ingest(ip, port, kind, trust, bh, f)
        n += 1
        if n % 25 == 0:
            print(f"[scan] {n}", flush=True)

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
