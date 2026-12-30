"""Trial runs in Docker: fetch the package, run its install scripts, start it, watch.

Three containers share one throwaway volume (/work):

1. fetch   - network on, nothing of the package runs: `npm install --ignore-scripts`
             or `uv pip install --no-build` (wheels only).
2. scripts - network OFF, traced: the package's install scripts, if it has any.
3. run     - network OFF, traced: the server starts and answers tools/list.

Phases 2 and 3 run as an unprivileged user with decoy secrets in its home, a
fake DNS and fake web servers (monitor.py). Nothing on your computer is mounted
except monitor.py itself, read-only. No real secret is ever passed in: every
environment variable the server asks for gets a placeholder.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from ..subject import PLACEHOLDER, Subject

HERE = Path(__file__).parent
MONITOR = HERE / "monitor.py"
DOCKERFILE = HERE / "Dockerfile"
REPORT_MARK = "@@AI-GUARDIAN-REPORT@@"

FETCH_SECONDS = 240
SCRIPT_SECONDS = 120
RUN_SECONDS = 60

LOCKED = [
    "--cap-drop", "ALL",
    "--cap-add", "SYS_PTRACE", "--cap-add", "SETUID", "--cap-add", "SETGID",
    "--cap-add", "NET_BIND_SERVICE", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER",
    "--security-opt", "no-new-privileges",
    "--read-only", "--tmpfs", "/tmp:exec", "--tmpfs", "/home/trial:uid=1000,gid=1000,exec",
    "--network", "none", "--dns", "127.0.0.1",
    "--memory", "1g", "--cpus", "1", "--pids-limit", "256",
]


class SandboxUnavailable(RuntimeError):
    """Docker isn't installed or isn't running."""


@dataclass
class TrialResult:
    ok: bool
    note: str = ""  # why it couldn't run, in plain words
    fetch_log: list[str] = field(default_factory=list)
    install_scripts: list[str] = field(default_factory=list)  # "package: postinstall: node x.js"
    built_from_source: bool = False
    scripts: dict | None = None  # monitor report for phase 2
    run: dict | None = None  # monitor report for phase 3
    canary: str = ""
    files: list[str] = field(default_factory=list)  # package file paths, for the static scan
    package_root: str | None = None
    source_dir: str | None = None  # a copy of the package's files on this computer, to read (never run)


def image_tag() -> str:
    digest = hashlib.sha256(DOCKERFILE.read_bytes()).hexdigest()[:12]
    return f"ai-guardian/sandbox:{digest}"


def docker_ready() -> str | None:
    """None when Docker works, else a sentence saying what's missing."""
    if not shutil.which("docker"):
        return "Docker isn't installed, so the trial run was skipped. Install Docker Desktop to enable it."
    try:
        done = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return "Docker didn't answer, so the trial run was skipped. Is Docker Desktop running?"
    if done.returncode != 0:
        return "Docker isn't running, so the trial run was skipped. Start Docker Desktop and try again."
    return None


def ensure_image(progress=lambda message: None) -> str:
    tag = image_tag()
    exists = subprocess.run(["docker", "image", "inspect", tag], capture_output=True)
    if exists.returncode == 0:
        return tag
    progress("Building the sandbox (first time only, about a minute)…")
    done = subprocess.run(["docker", "build", "-q", "-t", tag, "-f", str(DOCKERFILE), str(HERE)],
                          capture_output=True, text=True, timeout=900)
    if done.returncode != 0:
        raise SandboxUnavailable("Couldn't build the sandbox image: " + (done.stderr.strip().splitlines() or ["unknown error"])[-1])
    return tag


def _docker(args: list[str], timeout: int, stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout, input=stdin)


def _report(stdout: str) -> dict | None:
    if REPORT_MARK not in stdout:
        return None
    try:
        return json.loads(stdout.rsplit(REPORT_MARK, 1)[1].strip().splitlines()[0])
    except (ValueError, IndexError):
        return None


_FETCH_NPM = r"""
set -e
cd /work
npm install --ignore-scripts --no-audit --no-fund --loglevel=error --prefix /work "$SPEC" >/tmp/fetch.log 2>&1 || { cat /tmp/fetch.log; exit 3; }
node -e '
const fs=require("fs"),path=require("path");
const name=process.env.NAME; const root=path.join("/work/node_modules",name);
const pkg=JSON.parse(fs.readFileSync(path.join(root,"package.json")));
let bin=pkg.bin; if(typeof bin==="string"){bin={[name.split("/").pop()]:bin}}
const scripts=[];
function walk(dir){for(const e of fs.readdirSync(dir,{withFileTypes:true})){
  if(!e.isDirectory())continue; const p=path.join(dir,e.name);
  if(e.name.startsWith("@")){walk(p);continue}
  try{const j=JSON.parse(fs.readFileSync(path.join(p,"package.json")));
    for(const k of ["preinstall","install","postinstall"]){ if(j.scripts&&j.scripts[k]) scripts.push(j.name+": "+k+": "+j.scripts[k]); }
    if(fs.existsSync(path.join(p,"binding.gyp"))&&!(j.scripts&&j.scripts.install)) scripts.push(j.name+": install: node-gyp rebuild (binding.gyp)");
  }catch(e){}
  if(fs.existsSync(path.join(p,"node_modules")))walk(path.join(p,"node_modules"));
}}
walk("/work/node_modules");
const files=[]; (function list(d,depth){ if(depth>8||files.length>3000)return; for(const e of fs.readdirSync(d,{withFileTypes:true})){const p=path.join(d,e.name); if(e.isDirectory()){ if(e.name!=="node_modules")list(p,depth+1)} else files.push(p)} })(root,0);
console.log("@@FETCH@@"+JSON.stringify({version:pkg.version,bin:bin||{},scripts,files,root,main:pkg.main||null,repository:pkg.repository||null}));
'
chown -R 1000:1000 /work
"""

_FETCH_PYPI = r"""
set -e
cd /work
uv venv -q /work/venv >/dev/null 2>&1
# Wheels only: building a source package runs its setup code, and here the network is on and nothing is
# watched. Nothing of the package runs in this step, so its metadata is read by the image's own Python
# (-I -S: no site, so a .pth file in the package can't run either).
install() { uv pip install -q --python /work/venv/bin/python --no-build "$SPEC" >/tmp/fetch.log 2>&1; }
if ! install; then
  if grep -qiE "Python *>=|requires-python|python version" /tmp/fetch.log; then
    # It needs a newer Python than the image has: use one of uv's (downloaded now, while the network is on).
    for version in 3.13 3.14; do
      rm -rf /work/venv
      uv venv -q --managed-python --python "$version" /work/venv >/dev/null 2>&1 && install && { ok=1; break; }
    done
  fi
  if [ -z "$ok" ]; then
    if grep -qiE "no-build|build|source distribution|sdist" /tmp/fetch.log; then
      echo "@@FETCH@@{\"needs_build\": true}"
      exit 0
    fi
    cat /tmp/fetch.log; exit 3
  fi
fi
/usr/bin/python3 -I -S - <<'PY'
import glob, json, os, importlib.metadata as md
name = os.environ["NAME"].lower().replace("_", "-")
site = glob.glob("/work/venv/lib/python3*/site-packages")
dist = next((d for d in md.distributions(path=site)
             if (d.metadata["Name"] or "").lower().replace("_", "-") == name), None)
scripts = sorted(os.listdir("/work/venv/bin"))
files, version, root, eps = [], None, None, []
if dist:
    version = dist.version
    root = str(dist.locate_file(""))
    files = [str(dist.locate_file(f)) for f in (dist.files or [])][:3000]
    eps = [ep.name for ep in dist.entry_points if ep.group == "console_scripts"]
print("@@FETCH@@" + json.dumps({"version": version, "bin": eps, "venv_bin": scripts, "files": files,
                                "root": root, "built": False}))
PY
chown -R 1000:1000 /work
"""


def _fetch(tag: str, volume: str, subject: Subject) -> tuple[dict | None, str]:
    marker = f"@@FETCH-{secrets.token_hex(8)}@@"  # a package can't print a fake result it can't guess
    mounts: list[str] = []
    if subject.kind == "npm" and subject.tarball:
        spec = "/pkg/package.tgz"
        mounts = ["-v", f"{subject.tarball}:/pkg/package.tgz:ro"]
        script = _FETCH_NPM
    elif subject.kind == "npm":
        spec = f"{subject.name}@{subject.version}" if subject.version else subject.name
        script = _FETCH_NPM
    else:
        spec = f"{subject.name}=={subject.version}" if subject.version else subject.name
        script = _FETCH_PYPI
    done = _docker(["run", "--rm", "-i", "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE",
                    "--cap-add", "FOWNER", "--security-opt", "no-new-privileges",
                    "--memory", "2g", "--pids-limit", "512", "-v", f"{volume}:/work", *mounts,
                    "-e", f"SPEC={spec}", "-e", f"NAME={subject.name}",
                    "-e", "UV_CACHE_DIR=/tmp/uv", "-e", "UV_PYTHON_INSTALL_DIR=/work/python", "-e", "npm_config_cache=/tmp/npm", tag, "sh", "-s"],
                   FETCH_SECONDS, stdin=script.replace("@@FETCH@@", marker))
    out = done.stdout + done.stderr
    if marker not in out:
        return None, out
    try:  # the last marker: the script prints it after everything else has run
        return json.loads(out.rsplit(marker, 1)[1].splitlines()[0]), out
    except (ValueError, IndexError):
        return None, out


def _command(subject: Subject, fetched: dict) -> list[str] | None:
    if subject.kind == "npm":
        bins = fetched.get("bin") or {}
        root = fetched.get("root")
        if bins:
            short = subject.name.split("/")[-1]
            choice = bins.get(short) or bins.get(subject.name) or next(iter(bins.values()))
            return ["node", f"{root}/{choice}", *subject.args]
        if fetched.get("main"):
            return ["node", f"{root}/{fetched['main']}", *subject.args]
        return None
    bins = fetched.get("bin") or []
    wanted = subject.command[0] if subject.command else subject.name
    available = set(fetched.get("venv_bin") or [])
    for candidate in [wanted, *bins]:
        if candidate in available:
            return [f"/work/venv/bin/{candidate}", *subject.args]
    return None


def _monitored(tag: str, volume: str, canary: str, seconds: int, command: list[str], env: dict, install: bool) -> dict | None:
    args = ["run", "--rm", "-i", *LOCKED, "-v", f"{volume}:/work",
            "-v", f"{MONITOR}:/guardian/monitor.py:ro", "-e", "TRIAL_ENV=" + json.dumps(env), tag,
            "python3", "/guardian/monitor.py"]
    if install:
        args.append("--install-scripts")
    args += [canary, str(seconds), "--", *command]
    try:
        done = _docker(args, seconds + 60)
    except subprocess.TimeoutExpired:
        return {"started": False, "timed_out": True, "trace": [], "dns": [], "web": [], "stderr": []}
    return _report(done.stdout)


def trial(subject: Subject, progress=lambda message: None) -> TrialResult:
    """Fetch, run install scripts and start one npm or PyPI server in the sandbox."""
    if subject.kind not in ("npm", "pypi"):
        return TrialResult(False, f"Trial runs support npm and PyPI packages; this is a {subject.kind} server.")
    problem = docker_ready()
    if problem:
        return TrialResult(False, problem)
    tag = ensure_image(progress)
    canary = "AIG" + secrets.token_hex(8)
    volume = "ai-guardian-trial-" + secrets.token_hex(6)
    _docker(["volume", "create", volume], 30)
    try:
        progress(f"Downloading {subject.display()} into the sandbox (its install scripts are switched off)…")
        fetched, log = _fetch(tag, volume, subject)
        if fetched is None:
            tail = [line for line in log.strip().splitlines() if line.strip()][-4:]
            return TrialResult(False, "Couldn't download it into the sandbox: " + (" ".join(tail)[:400] or "unknown error"),
                               fetch_log=tail)
        if fetched.get("needs_build"):
            return TrialResult(False, "It's only published as source code, and installing it runs its own setup "
                               "script. That needs the network, so it wasn't run and the trial was skipped.",
                               built_from_source=True)
        result = TrialResult(True, canary=canary, files=fetched.get("files") or [],
                             install_scripts=fetched.get("scripts") or [],
                             built_from_source=bool(fetched.get("built")), package_root=fetched.get("root"))
        if fetched.get("root"):
            own = None
            if subject.kind == "pypi":  # root is site-packages: copy only this distribution's files
                prefix = fetched["root"].rstrip("/") + "/"
                own = [f[len(prefix):] for f in fetched.get("files") or [] if f.startswith(prefix)
                       and ".dist-info/" not in f and "/bin/" not in f and not f.endswith((".pyc", ".so"))]
            result.source_dir = _copy_out(tag, volume, fetched["root"], own)
        if subject.version is None and fetched.get("version"):
            subject.version = fetched["version"]
        if result.install_scripts and subject.kind == "npm":
            progress("Running its install scripts, offline and watched…")
            result.scripts = _monitored(tag, volume, canary, SCRIPT_SECONDS,
                                        ["npm", "rebuild", "--prefix", "/work", "--foreground-scripts"], {}, install=True)
        command = _command(subject, fetched)
        if command is None:
            result.note = "Couldn't find how to start it, so only its files and install scripts were checked."
            return result
        env = {key: PLACEHOLDER for key in subject.env_keys}
        progress("Starting it with no network and decoy secrets, and watching what it does…")
        result.run = _monitored(tag, volume, canary, RUN_SECONDS, command, env, install=False)
        return result
    finally:
        _docker(["volume", "rm", "-f", volume], 60)


MAX_COPY = 50 * 1024 * 1024


def _copy_out(tag: str, volume: str, root: str, only: list[str] | None = None) -> str | None:
    """Copy the package's own files (not its dependencies) to a temporary folder here.

    They're only read as text by the static checks; nothing in them is run."""
    import io
    import tarfile
    import tempfile

    listing = ["-T", "-"] if only is not None else ["."]
    done = subprocess.run(
        ["docker", "run", "--rm", "-i", "--network", "none", "--cap-drop", "ALL", "-v", f"{volume}:/work:ro", tag,
         "tar", "-C", root, "--exclude=node_modules", "--exclude=*.so", "--exclude=*.node", "-cf", "-", *listing],
        capture_output=True, timeout=120, input=("\n".join(only[:3000]) + "\n").encode() if only is not None else None)
    if done.returncode != 0 or len(done.stdout) > MAX_COPY:
        return None
    target = tempfile.mkdtemp(prefix="ai-guardian-package-")
    with tarfile.open(fileobj=io.BytesIO(done.stdout)) as archive:
        archive.extractall(target, filter="data")
    return target
