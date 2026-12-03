#!/usr/bin/env python3
# PRR: new file (Project Resurrection, 2026-11-30, issue #1223), not in the
# upstream port. Fetches the third-party dependencies pinned in
# third_party.lock.json into third_party/ and checks every hash.
# Part of Project Resurrection's work on Real Racing 3. Not affiliated with,
# endorsed or supported by Electronic Arts.
"""Fetch the PC port's pinned third-party dependencies and verify them.

    python fetch_deps.py              fetch what is missing, verify, skip what is current
    python fetch_deps.py verify       re-hash everything already in third_party/
    python fetch_deps.py list         show the pins
    python fetch_deps.py digest DIR   print the tree digest of a folder (for new pins)

Needs Python 3.8+ and git (only for the "git" entries). Any hash mismatch
stops the script with exit code 1 and leaves the folder it was making
unfinished (`<dest>.partial`), never in place.

Entry kinds in the lock file:
  archive  download `url`, check `sha256` of the file, unpack (`strip` = the
           archive's top folder to drop), then check `files` (path -> sha256).
  git      fetch `commit` from `url` (+ submodules when `submodules` is true),
           then check `tree_sha256`, the tree digest of the checkout.
  files    download each of `files` (name -> {url, sha256}) into the folder.

Tree digest: every file under the folder except `.git`, sorted by its path
with "/" separators; for each, "<path>\\0<sha256 of its bytes>\\n"; the digest
is the SHA-256 of all those lines. A symlink counts as a file holding its
target text, so a Windows checkout without symlink support gives the same
digest. Git entries are checked out with core.autocrlf=false and core.eol=lf
so line endings are the same on every system.
"""
import argparse
import datetime
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
import zipfile

VERSION = 1  # fetch_deps v1
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_LOCK = os.path.join(HERE, "third_party.lock.json")
DEFAULT_DIR = os.path.join(HERE, "third_party")
STAMP_DIR = ".prr-pins"
CACHE_DIR = ".downloads"
GIT_CFG = ["-c", "core.autocrlf=false", "-c", "core.eol=lf",
           "-c", "advice.detachedHead=false"]


class PinError(Exception):
    pass


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def tree_digest(root):
    """SHA-256 over (path, sha256) of every file under root, .git excluded."""
    entries = []

    def walk(d, rel):
        with os.scandir(d) as it:
            for e in it:
                if e.name == ".git":
                    continue
                r = rel + "/" + e.name if rel else e.name
                if e.is_symlink():
                    target = os.readlink(e.path).replace("\\", "/")
                    entries.append((r, hashlib.sha256(target.encode("utf-8")).hexdigest()))
                elif e.is_dir():
                    walk(e.path, r)
                elif e.is_file():
                    entries.append((r, sha256_file(e.path)))

    walk(root, "")
    entries.sort()
    h = hashlib.sha256()
    for r, fh in entries:
        h.update(r.encode("utf-8") + b"\0" + fh.encode("ascii") + b"\n")
    return h.hexdigest(), len(entries)


def download(url, dest, tries=4):
    tmp = dest + ".part"
    print("  download %s" % url)
    req = urllib.request.Request(url, headers={"User-Agent": "fetch_deps/%d" % VERSION})
    for n in range(1, tries + 1):
        try:
            with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
                shutil.copyfileobj(r, f, 1 << 20)
            os.replace(tmp, dest)
            return
        except (OSError, urllib.error.URLError) as e:  # HTTPError is a URLError
            if n == tries:
                raise PinError("download failed: %s\n    %s" % (url, e))
            wait = 5 * 2 ** (n - 1)
            print("  %s; retrying in %ds" % (e, wait))
            time.sleep(wait)


def fetch_checked(url, sha256, cache):
    """Download url into the cache (once) and check its SHA-256."""
    os.makedirs(cache, exist_ok=True)
    path = os.path.join(cache, sha256 + "-" + os.path.basename(url.split("?")[0]))
    if not os.path.exists(path):
        download(url, path)
    got = sha256_file(path)
    if got != sha256:
        bad = path + ".bad"
        os.replace(path, bad)
        raise PinError("SHA-256 mismatch for %s\n    expected %s\n    got      %s\n    (kept as %s)"
                       % (url, sha256, got, bad))
    return path


def _safe_rel(name):
    n = name.replace("\\", "/")
    parts = [p for p in n.split("/") if p not in ("", ".")]
    if n.startswith("/") or (len(n) > 1 and n[1] == ":") or ".." in parts:
        raise PinError("unsafe path in archive: %r" % name)
    return "/".join(parts)


def _strip(rel, strip):
    if not strip:
        return rel
    if rel == strip:
        return ""
    if not rel.startswith(strip + "/"):
        raise PinError("archive entry %r is outside its top folder %r" % (rel, strip))
    return rel[len(strip) + 1:]


def unpack(archive, out, strip):
    """Unpack zip or tar.* into out, refusing links and paths outside it."""
    os.makedirs(out)
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                rel = _strip(_safe_rel(info.filename), strip)
                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000:
                    raise PinError("symlink in archive: %r" % info.filename)
                if not rel:
                    continue
                target = os.path.join(out, *rel.split("/"))
                if info.is_dir():
                    os.makedirs(target, exist_ok=True)
                    continue
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with z.open(info) as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst)
    else:
        with tarfile.open(archive) as t:
            for m in t.getmembers():
                rel = _strip(_safe_rel(m.name), strip)
                if not (m.isfile() or m.isdir()):
                    raise PinError("link or special file in archive: %r" % m.name)
                if not rel:
                    continue
                target = os.path.join(out, *rel.split("/"))
                if m.isdir():
                    os.makedirs(target, exist_ok=True)
                    continue
                os.makedirs(os.path.dirname(target), exist_ok=True)
                src = t.extractfile(m)
                with src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst)


def check_files(folder, files):
    for rel, want in sorted(files.items()):
        p = os.path.join(folder, *rel.split("/"))
        if not os.path.isfile(p):
            raise PinError("missing file %s" % p)
        got = sha256_file(p)
        if got != want:
            raise PinError("SHA-256 mismatch for %s\n    expected %s\n    got      %s" % (p, want, got))


def git(args, cwd):
    cmd = ["git"] + GIT_CFG + args
    try:
        r = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True)
    except OSError as e:
        raise PinError("cannot run git (%s); install Git for Windows or put git on PATH" % e)
    if r.returncode != 0:
        raise PinError("git %s failed:\n%s" % (" ".join(args), r.stdout.strip()))
    return r.stdout.strip()


def make_git(dep, out):
    os.makedirs(out)
    git(["init", "-q"], out)
    git(["remote", "add", "origin", dep["url"]], out)
    print("  git fetch %s %s" % (dep["url"], dep["commit"]))
    git(["fetch", "-q", "--depth", "1", "origin", dep["commit"]], out)
    git(["checkout", "-q", "FETCH_HEAD"], out)
    head = git(["rev-parse", "HEAD"], out)
    if head != dep["commit"]:
        raise PinError("%s: checked out %s, expected %s" % (dep["name"], head, dep["commit"]))
    if dep.get("submodules"):
        print("  git submodules (recursive)")
        git(["submodule", "update", "--init", "--recursive", "--depth", "1"], out)


def verify(dep, folder):
    kind = dep["kind"]
    if kind == "git":
        got, n = tree_digest(folder)
        if got != dep["tree_sha256"]:
            raise PinError("%s: tree digest mismatch (%d files)\n    expected %s\n    got      %s"
                           % (dep["name"], n, dep["tree_sha256"], got))
    elif kind == "archive":
        check_files(folder, dep.get("files", {}))
        if "tree_sha256" in dep:
            got, n = tree_digest(folder)
            if got != dep["tree_sha256"]:
                raise PinError("%s: tree digest mismatch (%d files)\n    expected %s\n    got      %s"
                               % (dep["name"], n, dep["tree_sha256"], got))
    elif kind == "files":
        check_files(folder, {k: v["sha256"] for k, v in dep["files"].items()})
    else:
        raise PinError("%s: unknown kind %r" % (dep["name"], kind))


def rmtree(path):
    """shutil.rmtree that also removes read-only files (git objects on Windows)."""
    def onerror(func, p, _exc):
        os.chmod(p, stat.S_IWRITE)
        func(p)
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=onerror)
    else:
        shutil.rmtree(path, onerror=onerror)


def pin_id(dep):
    return hashlib.sha256(json.dumps(dep, sort_keys=True).encode("utf-8")).hexdigest()


def stamp_path(base, dep):
    return os.path.join(base, STAMP_DIR, dep["name"] + ".json")


def read_stamp(base, dep):
    try:
        with open(stamp_path(base, dep)) as f:
            return json.load(f).get("pin")
    except (OSError, ValueError):
        return None


def fetch_one(dep, base, replace):
    dest = os.path.join(base, *dep["dest"].split("/"))
    if os.path.exists(dest):
        if read_stamp(base, dep) == pin_id(dep):
            print("%-13s current (%s)" % (dep["name"], dep["version"]))
            return
        if not replace:
            raise PinError("%s exists but is not this pin (made by hand or an older pin).\n"
                           "    Run again with --replace to move it aside and fetch the pin." % dest)
        old = dest + ".old-" + datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        print("  moving %s aside to %s" % (dest, old))
        os.replace(dest, old)
    print("%-13s fetching %s" % (dep["name"], dep["version"]))
    part = dest + ".partial"
    if os.path.exists(part):
        rmtree(part)
    cache = os.path.join(base, CACHE_DIR)
    kind = dep["kind"]
    if kind == "archive":
        path = fetch_checked(dep["url"], dep["sha256"], cache)
        unpack(path, part, dep.get("strip", ""))
    elif kind == "git":
        make_git(dep, part)
    elif kind == "files":
        os.makedirs(part)
        for name, f in sorted(dep["files"].items()):
            path = fetch_checked(f["url"], f["sha256"], cache)
            shutil.copyfile(path, os.path.join(part, *name.split("/")))
    else:
        raise PinError("%s: unknown kind %r" % (dep["name"], kind))
    verify(dep, part)
    os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
    os.replace(part, dest)
    os.makedirs(os.path.join(base, STAMP_DIR), exist_ok=True)
    with open(stamp_path(base, dep), "w") as f:
        json.dump({"name": dep["name"], "version": dep["version"], "pin": pin_id(dep),
                   "fetch_deps": VERSION}, f, indent=1)
    print("%-13s ok" % dep["name"])


def load_lock(path):
    with open(path) as f:
        lock = json.load(f)
    if lock.get("schema") != 1:
        raise PinError("%s: unknown schema %r" % (path, lock.get("schema")))
    return lock["dependencies"]


def select(deps, only):
    if not only:
        return deps
    names = {d["name"] for d in deps}
    unknown = [n for n in only if n not in names]
    if unknown:
        raise PinError("unknown dependency: %s (have %s)" % (", ".join(unknown), ", ".join(sorted(names))))
    return [d for d in deps if d["name"] in only]


def main(argv=None):
    ap = argparse.ArgumentParser(description="Fetch and verify the PC port's pinned dependencies (v%d)." % VERSION)
    ap.add_argument("command", nargs="?", default="fetch", choices=["fetch", "verify", "list", "digest"])
    ap.add_argument("path", nargs="?", help="folder for 'digest'")
    ap.add_argument("--lock", default=DEFAULT_LOCK, help="lock file (default: %(default)s)")
    ap.add_argument("--dir", default=DEFAULT_DIR, help="third_party folder (default: %(default)s)")
    ap.add_argument("--only", nargs="+", metavar="NAME", help="only these dependencies")
    ap.add_argument("--replace", action="store_true",
                    help="move a folder that is not this pin aside (<dest>.old-<time>) and fetch the pin")
    a = ap.parse_args(argv)
    try:
        if a.command == "digest":
            if not a.path:
                ap.error("digest needs a folder")
            d, n = tree_digest(a.path)
            print("%s  %d files" % (d, n))
            return 0
        deps = select(load_lock(a.lock), a.only)
        if a.command == "list":
            for d in deps:
                print("%-13s %-28s %-7s -> third_party/%s  [%s]"
                      % (d["name"], d["version"], d["kind"], d["dest"], d["license"]))
            return 0
        if a.command == "verify":
            for d in deps:
                dest = os.path.join(a.dir, *d["dest"].split("/"))
                if not os.path.isdir(dest):
                    raise PinError("%s missing: %s (run fetch)" % (d["name"], dest))
                verify(d, dest)
                print("%-13s ok (%s)" % (d["name"], d["version"]))
            return 0
        os.makedirs(a.dir, exist_ok=True)
        for d in deps:
            fetch_one(d, a.dir, a.replace)
        print("All dependencies match the pins.")
        return 0
    except PinError as e:
        print("ERROR: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
