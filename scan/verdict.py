"""تصنيف الفشل — نطاق الضبط صار دقيقًا حتى لا نضحي بجهاز بسبب منفذ واحد.

القاعدة: كل فشل يُنسب إلى النطاق الذي كان يفشل فعلًا:
  module   -> وحدة الاستغلال فقط (تُعطَّل وتُستبدل بأخرى)
  endpoint -> هذا المسار على هذا المنفذ (باقي الوحدات تُجرَّب)
  host     -> المضيف كله (تأخير فقط، بلا استبعاد)
  arch     -> المعماري المختار (يُبدَّل)

لا يوجد "skip" للمضيف بعد الآن: جهاز يعيد 404 قد يستغلونه بموديول آخر.
"""
import random

FAIL = {
 # kind         verdict      base_s    scope
 "dns":         ("skip",      600,    "host"),
 "refused":     ("reach",     300,    "endpoint"),
 "timeout":     ("reach",      90,    "host"),
 "http_404":    ("vuln",       30,    "endpoint"),
 "http_500":    ("vuln",       30,    "endpoint"),
 "auth_fail":   ("reach",      45,    "endpoint"),
 "no_canary":   ("vuln",       60,    "module"),
 "deploy_404":  ("deploy",     45,    "arch"),
 "arch_bad":    ("deploy",     45,    "arch"),
 "bot_silent":  ("vuln",      180,    "module"),
 "tls":         ("reach",     120,    "endpoint"),
}

SCOPE_PRIORITY = {"module": 0, "endpoint": 1, "arch": 2, "host": 3}


def classify(exc):
    s = str(exc).lower()
    if "refused" in s:
        return "refused"
    if "404" in s or "not found" in s:
        return "http_404"
    if "500" in s or "internal" in s:
        return "http_500"
    if "tls" in s or "ssl" in s or "handshake" in s:
        return "tls"
    if "dns" in s or "name" in s or "resolve" in s:
        return "dns"
    if "timeout" in s or "timed out" in s:
        return "timeout"
    return "timeout"


def scope_of(kind):
    return FAIL.get(kind, ("vuln", 120, "host"))[2]


def delay_for(kind, att):
    """تأخير أسي مُخمَّد: العدوانية في المحاولة الأولى، لا في التكرار."""
    base = FAIL.get(kind, ("vuln", 120, "host"))[1]
    jitter = random.randint(0, max(5, base // 4))
    return jitter + min(int(base * (1.7 ** min(att, 4))), 21600)


def worst(scope_a, scope_b):
    return scope_a if SCOPE_PRIORITY.get(scope_a, 9) <= SCOPE_PRIORITY.get(scope_b, 9) else scope_b
