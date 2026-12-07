"""إيجارات عمل: تسحب الأهداف ولا تفسد إحصاء المحاولات.

إصلاحان مهمّان:
 - att لا يزيد عند السحب، بل عبر mark_fail() عند الفشل فعلًا.
   سابقًا كان هدفٌ استُغلّ بنجاح يبقى att مرتفعًا حتى يُستبعد.
 - الحالات vuln/rce/deploy تُسحب مجددًا؛ سابقًا بقيت معلّقة إلى الأبد
   إذا مات المستغِل بين المرحلتين.
"""
import time
from . import common

LEASE_MS = 180000
ACTIVE = ("new", "fp", "reach", "vuln", "rce", "deploy")


def take(n=100):
    now = int(time.time() * 1000)
    c = common.conn()
    try:
        rows = c.execute(
            "SELECT rowid FROM tried WHERE verdict IN (%s) "
            "AND next_try<=? AND lease_until<? "
            "ORDER BY pri DESC, trust DESC, next_try ASC LIMIT ?"
            % ",".join("?" * len(ACTIVE)),
            (*ACTIVE, now, now, n)).fetchall()
        ids = [r["rowid"] for r in rows]
        if not ids:
            return []
        q = ",".join("?" * len(ids))
        cur = c.execute(
            f"UPDATE tried SET lease_owner=?, lease_until=? "
            f"WHERE rowid IN ({q}) "
            f"RETURNING rowid,ip,port,kind,token,verdict,pri,trust,att",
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


def release(rowid, verdict, next_ms):
    """يعيد الهدف للتدوير بحالته الجديدة دون إيجار."""
    with common.conn() as c:
        c.execute(
            "UPDATE tried SET verdict=?, lease_owner=NULL, lease_until=0, next_try=? "
            "WHERE rowid=?",
            (verdict, int(time.time() * 1000) + max(0, next_ms), rowid))


def mark_fail(rowid, kind):
    from . import verdict as V
    att, scope, delay = 1, V.scope_of(kind), V.delay_for(kind, 1)
    with common.conn() as c:
        r = c.execute("SELECT att FROM tried WHERE rowid=?", (rowid,)).fetchone()
        att = (r["att"] if r else 0) + 1
        delay = V.delay_for(kind, att)
        c.execute(
            "UPDATE tried SET att=?, next_try=?, last_fail=? WHERE rowid=?",
            (att, int(time.time() * 1000) + delay, scope, rowid))


def mark_success(rowid, verdict):
    """النجاح يصفّر العداد حتى لا يُعاقَب جهاز صالح."""
    with common.conn() as c:
        c.execute(
            "UPDATE tried SET verdict=?, att=0, pri=pri+5, lease_owner=NULL, "
            "lease_until=0 WHERE rowid=?", (verdict, rowid))
