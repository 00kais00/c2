"""AIMD للتزامن — بعتبات تسمح للنمو فعلًا.

سابقًا كان الشرط ok>0.85 مع refused<0.05، وهو نادِر التحقق على شريحة
masscan حقيقية، فينزلق النظام دائمًا إلى الانكماش. عتبات متوازنة الآن،
مع تصعيد تدريجي عند جودة مقبولة بدل النمو من القاع.
"""
import time
from . import common

MIN_OK, MAX_OK = 0.35, 0.80
MAX_RTO, MAX_REF = 0.30, 0.35


class Aimd:
    def __init__(s, lo=25, hi=512, c=64):
        s.lo, s.hi, s.c = lo, hi, c
        with common.conn() as x:
            r = x.execute("SELECT v FROM ctl WHERE k='conc'").fetchone()
            if r:
                s.c = max(lo, min(hi, int(r["v"])))

    def cycle(s, ok, rto, refused):
        if ok >= MAX_OK and rto < MAX_RTO and refused < MAX_REF:
            s.c = min(s.hi, s.c * 1.45)
        elif ok <= MIN_OK or rto > 0.55 or refused > 0.60:
            s.c = max(s.lo, s.c * 0.65)
        v = int(s.c)
        with common.conn() as x:
            x.execute("INSERT INTO ctl(k,v) VALUES('conc',?) "
                      "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(v),))
        return v
