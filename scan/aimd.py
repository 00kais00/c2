import time
from . import common

class Aimd:
    def __init__(s, lo=25, hi=512, c=64):
        s.lo, s.hi, s.c = lo, hi, c
        with common.conn() as x:
            r = x.execute("SELECT v FROM ctl WHERE k='conc'").fetchone()
            if r:
                s.c = max(lo, min(hi, int(r["v"])))

    def cycle(s, ok, rto, refused):
        if ok > 0.85 and rto < 0.06 and refused < 0.05:
            s.c = min(s.hi, s.c * 1.5)
        elif ok < 0.55 or rto > 0.25 or refused > 0.30:
            s.c = max(s.lo, s.c * 0.65)
        v = int(s.c)
        with common.conn() as x:
            x.execute("INSERT INTO ctl(k,v) VALUES('conc',?) "
                      "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(v),))
        return v
