import random

FAIL = {
 "dns":          ("skip",       600,  "module"),
 "refused":      ("reach",      900,  "host"),
 "timeout":      ("reach",      120,  "host"),
 "http_404":     ("skip",      3600,  "endpoint"),
 "no_canary":    ("fp",         240,  "host"),
 "deploy_404":   ("deploy",      60,  "arch"),
 "arch_bad":     ("deploy",      60,  "arch"),
 "bot_silent":   ("rce",        300,  "host"),
 "tls":          ("skip",       900,  "endpoint"),
}

def classify(exc):
    s = str(exc).lower()
    if "refused" in s: return "refused"
    if "timeout" in s or "timed out" in s: return "timeout"
    if "dns" in s or "name" in s: return "dns"
    return "timeout"

def delay_for(kind, att):
    base = FAIL.get(kind, ("skip", 300, "host"))[1]
    return random.randint(0, min(base * (2 ** min(att, 5)), 86400))
