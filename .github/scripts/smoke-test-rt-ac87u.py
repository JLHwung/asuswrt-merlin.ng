#!/usr/bin/env python3
"""Smoke-test an RT-AC87U firmware image against the previous release.

Checks, failing the job when one goes wrong:
- the TRX header: magic, length and CRC;
- the root file system: files that disappeared since the previous image
  (a versioned shared library replaced by another version of the same
  soname is fine; other removals must be listed in the allowlist);
- dynamic linking: every executable and shared library must find each
  NEEDED library, and every undefined symbol must be defined by one of
  them. Symbols that were already unresolved in the previous image (for
  example plugin symbols that the loading program provides) are ignored;
- program versions: each program in PROGRAMS must run under qemu-arm and
  print its version;
- web UI language names: www/Lang_Hdr.txt must be UTF-8 and no name may
  contain "?", which is what a build outside a UTF-8 locale writes for
  each non-ASCII character. This one does not compare with the previous
  image, which may have the same fault.

Writes a Markdown report to $GITHUB_STEP_SUMMARY (or stdout).

Needs python3, qemu-arm-static, unsquashfs and readelf.
"""

import argparse
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

# (name, command relative to the rootfs, regex with the version as group 1)
PROGRAMS = [
    ("BusyBox", ["bin/busybox", "--help"], r"BusyBox v(\S+)"),
    ("OpenSSL 1.0", ["usr/sbin/openssl", "version"], r"OpenSSL (\S+)"),
    ("OpenSSL 1.1", ["usr/sbin/openssl11", "version"], r"OpenSSL (\S+)"),
    ("curl", ["usr/sbin/curl", "--version"], r"^curl (\S+)"),
    ("OpenVPN", ["usr/sbin/openvpn", "--version"], r"OpenVPN (\S+)"),
    ("dnsmasq", ["usr/sbin/dnsmasq", "--version"], r"Dnsmasq version (\S+)"),
    ("Dropbear", ["usr/sbin/dropbear", "-V"], r"Dropbear v(\S+)"),
    ("Tor", ["usr/sbin/Tor", "--version"], r"Tor version (\d[\w.-]*\d)"),
    ("miniupnpd", ["usr/sbin/miniupnpd", "--version"], r"miniupnpd (\S+)"),
    ("avahi", ["usr/sbin/avahi-daemon", "--version"], r"avahi-daemon (\S+)"),
    ("Samba", ["usr/sbin/smbd", "-V"], r"Version (\S+)"),
    ("netatalk", ["usr/sbin/afpd", "-V"], r"afpd (\d\S*)"),
    ("MiniDLNA", ["usr/sbin/minidlna", "-V"], r"Version (\S+)"),
    ("SQLite", ["usr/sbin/sqlite3", "-version"], r"^(3\.\S+)"),
    ("Net-SNMP", ["usr/sbin/snmpd", "-v"], r"NET-SNMP version:\s+(\S+)"),
    ("iptables", ["usr/sbin/iptables", "--version"], r"iptables v(\S+)"),
    ("e2fsprogs", ["usr/sbin/e2fsck", "-V"], r"e2fsck (\S+)"),
    ("wget", ["usr/sbin/wget", "--version"], r"GNU Wget (\S+)"),
]

LIB_DIRS = ["lib", "usr/lib"]
LIB_RE = re.compile(r"^(.*\.so\.\d+)(\.[\d.]+)?$")


class Image:
    def __init__(self, trx, workdir, label):
        self.trx = trx
        self.label = label
        self.root = os.path.join(workdir, label)
        self.problems = []
        self.extract()

    def extract(self):
        with open(self.trx, "rb") as f:
            data = f.read()
        magic, length, crc = struct.unpack("<4sII", data[:12])
        offsets = struct.unpack("<3I", data[16:28])
        if magic != b"HDR0":
            sys.exit(f"{self.trx}: not a TRX image")
        if length != len(data):
            self.problems.append(f"TRX length {length} != file size {len(data)}")
        if zlib.crc32(data[12:length]) ^ 0xFFFFFFFF != crc:
            self.problems.append("TRX CRC mismatch")
        self.size = len(data)
        fs = self.root + ".sqsh"
        with open(fs, "wb") as f:
            f.write(data[offsets[1]:length])
        listing = subprocess.run(["unsquashfs", "-l", fs],
                                 capture_output=True, text=True, check=True)
        self.files = {l[len("squashfs-root"):] for l in listing.stdout.splitlines()
                      if l.startswith("squashfs-root/")}
        # Device nodes can't be made without root; they don't matter here.
        subprocess.run(["unsquashfs", "-no-xattrs", "-d", self.root, fs],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.unlink(fs)
        if not os.path.exists(os.path.join(self.root, "lib/ld-uClibc.so.0")):
            sys.exit(f"{self.trx}: root file system did not extract")

    def path(self, rel):
        """Resolve rel inside the rootfs, following symlinks within it."""
        parts = rel.strip("/").split("/")
        cur = ""
        for _ in range(40):
            if not parts:
                return os.path.join(self.root, cur)
            nxt = os.path.join(cur, parts.pop(0))
            full = os.path.join(self.root, nxt)
            if os.path.islink(full):
                target = os.readlink(full)
                base = "" if target.startswith("/") else cur
                parts = os.path.normpath(os.path.join(base, target.lstrip("/"))).split("/") + parts
                cur = ""
            else:
                cur = nxt
        return None

    # ---- dynamic linking -------------------------------------------------

    def elf_info(self, full):
        out = subprocess.run(["readelf", "-W", "-h", "-d", "--dyn-syms", full],
                             capture_output=True, text=True).stdout
        if "Type:" not in out:
            return None
        typ = out.split("Type:")[1].split("\n")[0]
        if "DYN" not in typ and "EXEC" not in typ:
            return None
        needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", out)
        rpath = re.findall(r"\((?:RPATH|RUNPATH)\)\s+Library r(?:un)?path: \[([^\]]+)\]", out)
        defined, undefined = set(), set()
        for line in out.split("Symbol table '.dynsym'")[-1].splitlines():
            f = line.split()
            if len(f) < 8 or not f[0].endswith(":"):
                continue
            bind, ndx, name = f[4], f[6], f[7]
            name = name.split("@")[0]
            if ndx == "UND":
                if bind == "GLOBAL" and name:
                    undefined.add(name)
            elif bind in ("GLOBAL", "WEAK", "UNIQUE"):
                defined.add(name)
        return needed, rpath, defined, undefined

    def check_linking(self):
        cache = {}

        def info(full):
            real = os.path.realpath(full)
            if real not in cache:
                cache[real] = self.elf_info(real)
            return cache[real]

        def find_lib(name, rpaths):
            for d in rpaths + LIB_DIRS:
                for p in d.split(":"):
                    full = self.path(os.path.join(p, name))
                    if full and os.path.isfile(full):
                        return full
            return None

        # Every process has the dynamic loader and libc loaded, so libraries
        # and plugins that don't list libc as NEEDED still get it.
        base = set()
        for lib in ("lib/ld-uClibc.so.0", "lib/libc.so.0"):
            li = info(self.path(lib))
            if li:
                base |= li[2]
        unresolved = set()
        for dirpath, dirnames, filenames in os.walk(self.root):
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                if os.path.islink(full) or not os.path.isfile(full):
                    continue
                with open(full, "rb") as f:
                    if f.read(4) != b"\x7fELF":
                        continue
                me = info(full)
                if me is None:
                    continue
                rel = os.path.relpath(full, self.root)
                needed, rpath, _, undefined = me
                available = set(base)
                seen, queue = set(), list(needed)
                while queue:
                    lib = queue.pop()
                    if lib in seen:
                        continue
                    seen.add(lib)
                    lf = find_lib(lib, rpath)
                    if lf is None:
                        unresolved.add((rel, "library " + lib))
                        continue
                    li = info(lf)
                    if li:
                        available |= li[2]
                        queue.extend(li[0])
                for sym in undefined - available:
                    unresolved.add((rel, sym))
        return unresolved

    # ---- versions --------------------------------------------------------

    def versions(self):
        result = {}
        env = dict(os.environ, QEMU_LD_PREFIX=self.root, LANG="C")
        for name, cmd, rx in PROGRAMS:
            exe = os.path.join(self.root, cmd[0])
            if not os.path.lexists(exe):
                result[name] = None
                continue
            try:
                p = subprocess.run(["qemu-arm-static", exe] + cmd[1:],
                                   stdin=subprocess.DEVNULL, capture_output=True,
                                   text=True, errors="replace", env=env, timeout=30,
                                   cwd=self.root)
                out = p.stdout + p.stderr
            except subprocess.TimeoutExpired:
                out = ""
            m = re.search(rx, out, re.M)
            result[name] = m.group(1) if m else "FAILED"
        return result


def check_language_names(image):
    """Return the problems in the language menu names of www/Lang_Hdr.txt."""
    rel = "www/Lang_Hdr.txt"
    full = image.path(rel)
    if not full or not os.path.isfile(full):
        return [f"{rel}: missing"], 0
    with open(full, "rb") as f:
        data = f.read()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        return [f"{rel}: not UTF-8 ({e})"], 0
    problems, count = [], 0
    for line in text.splitlines():
        key, sep, name = line.partition("=")
        if not (sep and key.startswith("LANG_")):
            continue
        count += 1
        if not name.strip() or "?" in name:
            problems.append(f"{rel}: {key} is {name!r}")
    if not count:
        problems.append(f"{rel}: no LANG_ entries")
    return problems, count


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--new", required=True, help="image to test")
    ap.add_argument("--old", help="previous release image")
    ap.add_argument("--allowed-removals", help="file of paths allowed to disappear")
    args = ap.parse_args()

    failures, report = [], []
    work = tempfile.mkdtemp(prefix="smoke-")
    try:
        new = Image(args.new, work, "new")
        old = Image(args.old, work, "old") if args.old else None
        failures += new.problems

        report.append(f"## Smoke test of {os.path.basename(args.new)}\n")
        if old:
            report.append(f"Compared with {os.path.basename(args.old)}.\n")
            report.append(f"Image size: {new.size} bytes ({new.size - old.size:+d}).\n")
        else:
            report.append(f"Image size: {new.size} bytes. No previous image to compare with.\n")

        # Programs
        nv = new.versions()
        ov = old.versions() if old else {}
        report.append("### Program versions\n")
        report.append("| Program | Previous | This image |\n|---|---|---|")
        for name, _, _ in PROGRAMS:
            n, o = nv.get(name), ov.get(name)
            if n in (None, "FAILED") and not (old and o in (None, "FAILED")):
                failures.append(f"{name}: {'missing' if n is None else 'did not run or print its version'}")
            mark = "" if n == o or not old else " (changed)"
            report.append(f"| {name} | {o or '–'} | {n or 'missing'}{mark} |")
        report.append("")

        # Files
        if old:
            allowed = set()
            if args.allowed_removals and os.path.exists(args.allowed_removals):
                with open(args.allowed_removals) as f:
                    allowed = {l.split("#")[0].strip() for l in f} - {""}
            added = sorted(new.files - old.files)
            removed = sorted(old.files - new.files)
            bad = []
            for r in removed:
                m = LIB_RE.match(r)
                renamed = m and any(f.startswith(m.group(1)) for f in new.files)
                in_allowed_dir = any(d.endswith("/") and (r + "/").startswith(d) for d in allowed)
                if r not in allowed and not in_allowed_dir and not renamed:
                    bad.append(r)
            failures += [f"file removed: {r}" for r in bad]
            report.append(f"### Files\n\n{len(new.files)} entries, {len(added)} added, {len(removed)} removed.\n")
            if added or removed:
                report.append("```diff")
                report += [f"- {r}" for r in removed] + [f"+ {a}" for a in added]
                report.append("```\n")

        # Web UI
        lang_problems, lang_count = check_language_names(new)
        failures += lang_problems
        report.append(f"### Web UI language names\n\n{lang_count} names in www/Lang_Hdr.txt, "
                      f"{len(lang_problems)} problems.\n")

        # Linking
        nu = new.check_linking()
        ou = old.check_linking() if old else set()
        newly = sorted(nu - ou)
        failures += [f"unresolved in {f}: {s}" for f, s in newly]
        report.append(f"### Dynamic linking\n\n{len(nu)} unresolved references "
                      f"({len(nu & ou)} also in the previous image, {len(newly)} new).\n")

        report.append("### Result\n")
        if failures:
            report.append("FAILED:\n")
            report += [f"- {f}" for f in failures]
        else:
            report.append("Passed.")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    text = "\n".join(report) + "\n"
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(text)
    print(text)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
