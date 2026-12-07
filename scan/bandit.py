import math, time
from . import common

def load():
    with common.conn() as c:
        return {r["mod"]: dict(r) for r in c.execute("SELECT mod,n,w,off FROM arms")}

def pick(avail):
    a = load(); now = time.time()
    for m in avail:
        if m not in a:
            with common.conn() as c:
                c.execute("INSERT OR IGNORE INTO arms(mod,n,w,off) VALUES(?,0,0,0)", (m,))
            a[m] = {"mod": m, "n": 0, "w": 0.0, "off": 0}

    live = [m for m in avail if a[m]["off"] < now] or avail
    for m in live:
        if a[m]["n"] == 0:
            return m
    N = max(sum(a[m]["n"] for m in a), 1)
    best, bv = live[0], -1
    for m in live:
        v = a[m]
        u = v["w"] / v["n"] + math.sqrt(2 * math.log(N + 1) / v["n"])
        if u > bv:
            best, bv = m, u
    return best

def reward(mod, r):
    h = int(time.time() // 3600)
    with common.conn() as c:
        c.execute("UPDATE arms SET n=n+1, w=w+? WHERE mod=?", (r, mod))
        row = c.execute("SELECT n,w FROM arms WHERE mod=?", (mod,)).fetchone()
        if row and row["n"] >= 25 and row["w"] / row["n"] < 0.02:
            c.execute("UPDATE arms SET off=? WHERE mod=?", (int(time.time()) + 1800, mod))
        c.execute("INSERT OR IGNORE INTO metrics(mod,hour,att,cb) VALUES(?,?,0,0)", (mod, h))
        c.execute("UPDATE metrics SET att=att+1, cb=cb+? WHERE mod=? AND hour=?", (r, mod, h))
