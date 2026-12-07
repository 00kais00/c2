import time
from . import common

def reap():
    now = int(time.time() * 1000)
    with common.conn() as c:
        r = c.execute(
            "UPDATE tried SET verdict='reach', lease_until=0, next_try=? "
            "WHERE lease_until>0 AND lease_until<?", (now + 60000, now)).rowcount
    return r
