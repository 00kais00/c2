import re, hashlib

SIG = {
 "host": [(r"(?i)cowrie", -45), (r"(?i)dionaea|glastopf|kippo", -50)],
 "cpu":  [(r"(?i)qemu|kvm|virtual|bochs", -18),
          (r"(?i)mips|armv|atheros|broadcom|mt\d{4}", 20)],
 "mac":  [(r"^52:54:00", -22), (r"^00:0c:29|^00:50:56", -20),
          (r"^08:00:27", -22), (r"^00:15:5d", -20)],
 "rd":   [(r"^/usr/(local/)?bin/(python|bash|sh)$", -12),
          (r"^/(usr|bin)/.*\.(sh|py)$", 6)],
 "nifs": [(r"^1$", 4), (r"^[4-9]|^[1-9]\d", -6)],
 "root": [(r"^([89]|[1-3]\d)$", 10), (r"^([5-7]\d)$", 4),
          (r"^([1-6])$", -8), (r"^[7-9]\d|1\d\d", -12)],
 "dt":   [(r"(?i)qemu|bochs|virtualbox|hyper-v", -14)],
}

def score(f):
    s = 60
    for k, rules in SIG.items():
        v = str(f.get(k, ""))
        for rx, w in rules:
            if re.search(rx, v):
                s += w
    return max(0, min(100, s))

def trust_from(parsed, comp_ok):
    s = score(parsed if isinstance(parsed, dict) else {})
    if comp_ok == "full":
        s += 12
    elif comp_ok == "sha":
        s += 5
    elif comp_ok == "none":
        s -= 25
    return max(0, min(100, s))

def banner_hash(b):
    return hashlib.sha1(b or b"").hexdigest()[:20]
