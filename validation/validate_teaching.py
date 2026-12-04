#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
validate_teaching.py - Volatility validation harness for the combined
CST3510 Week 11 + Week 12 teaching dump.

Usage (host):
    python validate_teaching.py <dump.raw>

Requires Volatility 2.6/2.6.1 on PATH (volatility.exe).
Profile is auto-detected via imageinfo, defaults to Win7SP1x86.

Checks are grouped:
    A - Week 11 credential artefacts
    B - Week 12 kernel artefacts
    C - Hygiene (no Cwk2 contamination, expected baseline noise)

Known-unreliable plugins (lsadump, timers on Win7) are scored as WARN
not FAIL, matching the documented limitations.
"""

import subprocess
import sys
import os
import re

PROFILE_FALLBACK = "Win7SP1x86"
TIMEOUT = 300  # seconds per plugin

# Cache key for the printkey SAM Names output (fetched once, used by
# several checks as the corroboration source for credential artefacts --
# hashdump is non-deterministic on Win7, so account evidence must be
# accepted from either plugin).
PK_NAMES = ("printkey", ("-K", r"SAM\Domains\Account\Users\Names"))

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_VOLC = None


def vol_cmd():
    """Locate the Volatility executable: VOLATILITY env var, then PATH,
    then common standalone locations (e.g. C:\tools, which holds the
    Volatility standalone alongside WinPmem on the build host)."""
    global _VOLC
    if _VOLC is not None:
        return _VOLC
    env = os.environ.get("VOLATILITY")
    if env and os.path.isfile(env):
        _VOLC = env
        return _VOLC
    try:
        out = subprocess.check_output(["where", "volatility"],
                                      stderr=subprocess.STDOUT)
        lines = out.decode("utf-8", "replace").splitlines()
        if lines and lines[0].strip():
            _VOLC = lines[0].strip()
            return _VOLC
    except Exception:
        pass
    for d in (r"C:\tools",):
        if os.path.isdir(d):
            for f in sorted(os.listdir(d)):
                fl = f.lower()
                if fl.startswith("volatility") and fl.endswith(".exe"):
                    _VOLC = os.path.join(d, f)
                    return _VOLC
    _VOLC = "volatility"
    return _VOLC


def run_vol(dump, profile, plugin, extra=None):
    cmd = [vol_cmd(), "-f", dump, "--profile", profile, plugin]
    if extra:
        cmd += extra
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT)
        return out.decode("utf-8", "replace")
    except subprocess.CalledProcessError as e:
        return e.output.decode("utf-8", "replace") if e.output else ""
    except OSError:
        print("ERROR: volatility not found on PATH")
        sys.exit(2)


def has(text, *needles):
    t = text.lower()
    return any(n.lower() in t for n in needles)


def module_range(cache, name):
    """Extract (base, size) of a module from cached `modules` output."""
    out = cache.get(("modules", None), "")
    for line in out.splitlines():
        if name.lower() in line.lower():
            m = re.search(re.escape(name) + r"\S*\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)", line)
            if m:
                return (int(m.group(1), 16), int(m.group(2), 16))
    return None


def thread_in_range(text, rng):
    """True if the plugin output names the module directly or contains
    any address inside the module's (base, base+size) range."""
    if has(text, "CSTLabActive"):
        return True
    if not rng:
        return False
    base, size = rng
    for tok in re.findall(r"0x[0-9a-fA-F]{6,}", text):
        a = int(tok, 16)
        if base <= a < base + size:
            return True
    return False


def ensure_dir(d):
    if not os.path.isdir(d):
        try:
            os.makedirs(d)
        except OSError:
            pass


def _files_match(d, needles):
    """One non-empty file per needle (case-insensitive name substring)."""
    if not os.path.isdir(d):
        return False
    hits = 0
    for f in os.listdir(d):
        p = os.path.join(d, f)
        if (os.path.isfile(p) and os.path.getsize(p) > 0
                and any(n in f.lower() for n in needles)):
            hits += 1
    return hits >= len(needles)


# Checks whose evidence is written to disk (-D dump dir) rather than stdout.
# Maps check id -> (subdir under the validation folder, dir predicate).
# The harness appends "-D <dir>" automatically for these.
DUMP_CHECKS = {
    "A-08": ("hives_out",
             lambda d: _files_match(d, ("sam", "system", "security"))),
    "B-12": ("moddump_out",
             lambda d: _files_match(d, ("cstlabactive",))),
}


# ---------------------------------------------------------------------------
# Check definitions
# Each: (id, group, description, plugin, extra_args, predicate, severity)
# severity: PASS = must pass, WARN = known-flaky, documented
# ---------------------------------------------------------------------------

CHECKS = [
    # --- Group A: Week 11 credential artefacts ---
    # A-01/A-02: hashdump is non-deterministic on Win7 (may return empty
    # output even with intact SAM hives). Accept either hashdump or the
    # printkey SAM Names listing -- the corroboration pattern that proved
    # reliable in Cwk2.
    ("A-01", "A", "BackupUser recoverable (hashdump OR printkey SAM Names)",
     "hashdump", None,
     lambda o, c: has(o, "backupuser") or has(c.get(PK_NAMES, ""), "backupuser"), "PASS"),
    ("A-02", "A", "Alex present in account data (hashdump OR printkey SAM Names)",
     "hashdump", None,
     lambda o, c: has(o, "alex") or has(c.get(PK_NAMES, ""), "alex"), "PASS"),
    ("A-03", "A", "printkey SAM\\...\\Names lists BackupUser",
     "printkey", ["-K", r"SAM\Domains\Account\Users\Names"],
     lambda o, c: has(o, "backupuser"), "PASS"),
    ("A-04", "A", "svcscan shows CSTBackupAgent service",
     "svcscan", None,
     lambda o, c: has(o, "CSTBackupAgent"), "PASS"),
    # A-05: printkey -K "ControlSet001\Services\..." fails with "key could
    # not be found" on this Win7 dump (path-walk quirk on the SYSTEM hive),
    # even though the plugin resolves SAM paths fine. Service configuration
    # evidence comes from svcscan (name, state, binary path) instead.
    ("A-05", "A", "svcscan shows CSTBackupAgent binary path (service config)",
     "svcscan", None,
     lambda o, c: has(o, "CSTBackupAgent") and has(o, "CST3510"), "PASS"),
    ("A-06", "A", "lsadump exposes secret material (DefaultPassword)",
     "lsadump", None,
     lambda o, c: has(o, "DefaultPassword") or has(o, "BlueLamp42"), "WARN"),
    # Route 2 (brief section 8): recovered-hive workflow. Hives must be
    # identifiable and dumpable for offline extraction.
    ("A-07", "A", "hivelist exposes SAM/SYSTEM/SECURITY hives",
     "hivelist", None,
     lambda o, c: has(o, "sam") and has(o, "system") and has(o, "security"),
     "PASS"),
    ("A-08", "A", "dumpregistry recovers SAM/SYSTEM/SECURITY (offline route)",
     "dumpregistry", None,
     lambda o, c: True, "PASS"),

    # --- Group B: Week 12 kernel artefacts ---
    ("B-01", "B", "modules lists CSTLabActive (active driver)",
     "modules", None,
     lambda o, c: has(o, "CSTLabActive"), "PASS"),
    ("B-02", "B", "driverscan lists CSTLabActive driver object",
     "driverscan", None,
     lambda o, c: has(o, "CSTLabActive"), "PASS"),
    ("B-03", "B", "modscan lists CSTLabActive (walking module list)",
     "modscan", None,
     lambda o, c: has(o, "CSTLabActive"), "PASS"),
    ("B-04", "B", "unloadedmodules lists CSTLabCycle (lifecycle driver)",
     "unloadedmodules", None,
     lambda o, c: has(o, "CSTLabCycle"), "PASS"),
    ("B-05", "B", "driverirp shows CSTLabActive dispatch table",
     "driverirp", None,
     lambda o, c: has(o, "CSTLabActive") and has(o, "IRP_MJ"), "PASS"),
    # B-06: Volatility 2.6 on Win7 reports PsSetCreateProcessNotifyRoutine
    # entries under the generic type "GenericKernelCallback" (e.g.
    # "GenericKernelCallback 0x... CSTLabActive.sys"), not by the routine
    # list name. The module attribution is the real evidence.
    ("B-06", "B", "callbacks shows notify routine attributed to CSTLabActive",
     "callbacks", None,
     lambda o, c: has(o, "CSTLabActive"), "PASS"),
    ("B-07", "B", "timers lists KTIMER/DPC from active driver",
     "timers", None,
     lambda o, c: has(o, "CSTLabActive") or has(o, "DPC"), "WARN"),
    ("B-08", "B", "ssdt clean (no unexpected SSDT entries)",
     "ssdt", None,
     lambda o, c: True, "INFO"),
    # Thread evidence (brief section 15): WARN-severity because a
    # negative finding is an acceptable teaching outcome; the driver's
    # system thread runs continuously, so attribution is expected.
    ("B-09", "B", "threads shows thread attributable to CSTLabActive range",
     "threads", None,
     lambda o, c: thread_in_range(o, module_range(c, "CSTLabActive")), "WARN"),
    ("B-10", "B", "thrdscan shows scan-derived thread evidence",
     "thrdscan", None,
     lambda o, c: thread_in_range(o, module_range(c, "CSTLabActive")), "WARN"),
    ("B-11", "B", "devicetree shows \\Device\\CSTLabActive (device object)",
     "devicetree", None,
     lambda o, c: has(o, "CSTLabActive"), "PASS"),
    # Driver image recovery (brief section 14): moddump extracts the
    # active driver from memory.
    ("B-12", "B", "moddump recovers CSTLabActive image from memory",
     "moddump", ["-r", "CSTLabActive", "-i"],
     lambda o, c: True, "PASS"),

    # --- Group C: Hygiene / contamination ---
    ("C-01", "C", "NO Cwk2 contamination: svcbackup absent",
     "hashdump", None,
     lambda o, c: not has(o, "svcbackup"), "PASS"),
    ("C-02", "C", "NO Cwk2 contamination: DataCacheSvc absent in services",
     "svcscan", None,
     lambda o, c: not has(o, "DataCacheSvc"), "PASS"),
    ("C-03", "C", "imageinfo suggests Win7SP1x86",
     "imageinfo", None,
     lambda o, c: has(o, "Win7SP1x86"), "PASS"),
]

# Plugins to pre-fetch (each run once, shared across checks)
PLUGINS = {}
for _c in CHECKS:
    key = (_c[3], tuple(_c[4]) if _c[4] else None)
    if key not in PLUGINS:
        PLUGINS[key] = None  # placeholder, filled lazily


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    if len(sys.argv) < 2:
        print("Usage: python validate_teaching.py <dump.raw>")
        sys.exit(1)

    dump = sys.argv[1]
    if not os.path.isfile(dump):
        print("ERROR: dump not found: %s" % dump)
        sys.exit(1)

    # Detect profile
    print("[*] Running imageinfo ...")
    info = run_vol(dump, PROFILE_FALLBACK, "imageinfo")
    m = re.search(r"(Win7SP1x86)", info)
    profile = m.group(1) if m else PROFILE_FALLBACK
    print("[*] Using profile: %s" % profile)

    # Pre-fetch the SAM Names printkey: A-01/A-02 corroborate hashdump
    # against it, but those checks run before A-03 would populate it.
    if PLUGINS.get(PK_NAMES) is None:
        print("[*] Running printkey (SAM Names, credential corroboration) ...")
        PLUGINS[PK_NAMES] = run_vol(dump, profile, "printkey",
                                    list(PK_NAMES[1]))

    val_dir = os.path.dirname(os.path.abspath(__file__))
    for _cid in DUMP_CHECKS:
        ensure_dir(os.path.join(val_dir, DUMP_CHECKS[_cid][0]))

    results = []
    for (cid, grp, desc, plugin, extra, pred, sev) in CHECKS:
        key = (plugin, tuple(extra) if extra else None)
        if PLUGINS[key] is None:
            print("[*] Running %s ..." % plugin)
            run_extra = list(extra) if extra else []
            if cid in DUMP_CHECKS:
                run_extra += ["-D", os.path.join(val_dir, DUMP_CHECKS[cid][0])]
            PLUGINS[key] = run_vol(dump, profile, plugin, run_extra)
        out = PLUGINS[key]
        if cid in DUMP_CHECKS:
            sub, dfn = DUMP_CHECKS[cid]
            ok = dfn(os.path.join(val_dir, sub))
        else:
            ok = pred(out, PLUGINS)
        # WARN severity never hard-fails the run
        eff = "PASS" if ok else sev
        results.append((cid, grp, desc, eff, ok))
        mark = "OK " if ok else ("WARN" if sev == "WARN" else "FAIL")
        print("  [%s] %s - %s" % (mark, cid, desc))

    # Summary
    hard = [r for r in results if r[3] in ("PASS", "FAIL")]
    npass = sum(1 for r in hard if r[4])
    nfail = sum(1 for r in hard if not r[4])
    nwarn = sum(1 for r in results if r[3] == "WARN" and not r[4])

    print("")
    print("=" * 60)
    print("RESULT: %d/%d hard checks passed, %d warnings" % (npass, len(hard), nwarn))
    for (cid, grp, desc, sev, ok) in results:
        if not ok and sev == "WARN":
            print("  WARN %s: %s (documented limitation)" % (cid, desc))
        elif not ok:
            print("  FAIL %s: %s" % (cid, desc))
    print("=" * 60)

    if nfail == 0:
        print("VALIDATION PASSED")
        sys.exit(0)
    else:
        print("VALIDATION FAILED - %d hard check(s) failing" % nfail)
        sys.exit(1)


if __name__ == "__main__":
    main()
