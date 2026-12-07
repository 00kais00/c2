import time
from . import common

LEASE_MS = 120000

def take(n=100):
    now = int(time.time() * 1000)
    c = common.conn()
    try:
        rows = c.execute(
            "SELECT rowid FROM tried WHERE verdict IN ('new','fp','reach') "
            "AND next_try<=? AND lease_until<? ORDER BY pri DESC, next_try ASC LIMIT ?",
            (now, now, n)).fetchall()
        ids = [r["rowid"] for r in rows]
        if not ids:
            return []
        q = ",".join("?" * len(ids))
        cur = c.execute(
            f"UPDATE tried SET lease_owner=?, lease_until=?, att=att+1 "
            f"WHERE rowid IN ({q}) RETURNING rowid,ip,port,kind,token,verdict,pri,trust,att",
            (common.OWNER, now + LEASE_MS, *ids))
        out = [dict(r) for r in cur.fetchall()]
        c.commit()
        return out
    finally:
        c.close()

def renew(rowid):
    with common.conn() as c:
        c.execute("UPDATE tried SET lease_until=? WHERE rowid=?",
                  (int(time.time() * 1000) + LEASE_MS, rowid))
