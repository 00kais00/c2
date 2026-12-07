import ipaddress
from . import common

async def expand(ip, list_csv="", banner_sha1=""):
    """يبني /24 حول IP البوت ويُدخلها بمصدر lan بأولوية عالية"""
    try:
        net = ipaddress.ip_network(ip + "/24", strict=False)
    except Exception:
        return 0
    n = 0
    for a in net.hosts():
        s = str(a)
        if s == ip:
            continue
        await common.ingest(s, 23, "telnet", 45, banner_sha1, {}, "lan")
        n += 1
    return n
