# Test harness: logs (and by default blocks) network and subprocess activity of the process under test.
import os, socket, sys, json, time, subprocess
_LOG = os.environ.get("NETGUARD_LOG")
_BLOCK = os.environ.get("NETGUARD_BLOCK", "1") == "1"
_LOCAL = {"localhost", "127.0.0.1", "::1", None}
def _log(kind, detail):
    if not _LOG: return
    with open(_LOG, "a") as f:
        f.write(json.dumps({"kind": kind, "detail": str(detail)[:300], "argv": " ".join(sys.argv[:4])[:200]}) + "\n")
def _local(addr):
    return isinstance(addr, (str, bytes)) or (isinstance(addr, tuple) and addr and addr[0] in _LOCAL)
_gai = socket.getaddrinfo
def getaddrinfo(host, *a, **k):
    _log("dns", host)
    if _BLOCK and host not in _LOCAL: raise socket.gaierror(socket.EAI_NONAME, "netguard: blocked")
    return _gai(host, *a, **k)
socket.getaddrinfo = getaddrinfo
for _name in ("connect", "connect_ex"):
    _orig = getattr(socket.socket, _name)
    def _wrap(self, address, _orig=_orig, _name=_name):
        _log(_name, address)
        if _BLOCK and not _local(address): raise OSError("netguard: blocked")
        return _orig(self, address)
    setattr(socket.socket, _name, _wrap)
_popen_init = subprocess.Popen.__init__
def _popen(self, args, *a, **k):
    _log("subprocess", args)
    return _popen_init(self, args, *a, **k)
subprocess.Popen.__init__ = _popen
