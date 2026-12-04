#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
validate_rootkit.py - Volatility validation harness for the CST3510
Week 12 rootkit-positive teaching dump (K2 state).

Usage (host):
    python validate_rootkit.py <dump.raw>

Validates the three-way classification from the design brief:
    CSTLabActive  - present in modules + modscan (guided baseline)
    CSTLabCycle   - absent from modules, explained by unloadedmodules
    CSTLabFilter  - ABSENT from modules, PRESENT in modscan, NO unload
                    record, with surviving operational relationships
                    (thread / driver object / device / IRP / callback)
                    resolving into its scan-derived range.

Acceptance follows brief section 36:
    1. cross-view contradiction      (R-09 / R-10)
    2. no straightforward unload     (R-11)
    3. surviving operational evidence(R-12 / R-13 / R-14 / R-15 / R-16)
    4. address-range correlation     (R-12, via modscan-derived base)

Volatility executable is auto-detected: VOLATILITY env var, PATH, then
C:\\tools (standalone next to WinPmem on the build host).
Python 2.7 compatible.
"""

import subprocess
import sys
import os
import re

PROFILE_FALLBACK = "Win7SP1x86"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_VOLC = None


def vol_cmd():
    """Locate the Volatility executable: VOLATILITY env var, then PATH,
    then common standalone locations (e.g. C:\\tools)."""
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


def module_range(cache, name, source):
    """Extract (base, size) for `name` from cached plugin output
    (`modules` or `modscan`): rows carry name followed by two hex values
    (base, size)."""
    out = cache.get((source, None), "")
    for line in out.splitlines():
        if name.lower() in line.lower():
            m = re.search(re.escape(name) + r"\S*\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)", line)
            if m:
                return (int(m.group(1), 16), int(m.group(2), 16))
    return None


def addr_in_range(text, rng):
    """True if any hex address in text falls inside (base, base+size)."""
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


def _any_nonempty_file(d):
    if not os.path.isdir(d):
        return False
    for f in os.listdir(d):
        p = os.path.join(d, f)
        if os.path.isfile(p) and os.path.getsize(p) > 0:
            return True
    return False


# ---------------------------------------------------------------------------
# Check definitions
# (id, group, description, plugin, extra_args, predicate, severity)
# severity: PASS = hard, WARN/INFO = never fail the run
# ---------------------------------------------------------------------------

CHECKS = [
    # --- Platform ---
    ("R-01", "P", "imageinfo suggests Win7SP1x86",
     "imageinfo", None,
     lambda o, c: has(o, "Win7SP1x86"), "PASS"),
    ("R-02", "P", "kdbgscan executed (output preserved)",
     "kdbgscan", None,
     lambda o, c: True, "INFO"),

    # --- CSTLabActive: guided baseline (consistent active driver) ---
    ("R-03", "A", "modules lists CSTLabActive (linked view)",
     "modules", None,
     lambda o, c: has(o, "CSTLabActive"), "PASS"),
    ("R-04", "A", "modscan lists CSTLabActive (scan view)",
     "modscan", None,
     lambda o, c: has(o, "CSTLabActive"), "PASS"),
    ("R-05", "A", "driverscan recovers CSTLabActive driver object",
     "driverscan", None,
     lambda o, c: has(o, "CSTLabActive"), "PASS"),
    ("R-06", "A", "driverirp shows CSTLabActive dispatch handlers",
     "driverirp", None,
     lambda o, c: has(o, "CSTLabActive"), "PASS"),

    # --- CSTLabCycle: legitimate lifecycle comparator ---
    ("R-07", "C", "modules does NOT list CSTLabCycle (legitimately unloaded)",
     "modules", None,
     lambda o, c: not has(o, "CSTLabCycle"), "PASS"),
    ("R-08", "C", "unloadedmodules records the CSTLabCycle unload",
     "unloadedmodules", None,
     lambda o, c: has(o, "CSTLabCycle"), "PASS"),

    # --- CSTLabFilter: rootkit-style concealment chain ---
    # Brief section 36 acceptance: cross-view contradiction + no unload
    # explanation + surviving operational evidence + range correlation.
    ("R-09", "F", "modules does NOT list CSTLabFilter (CONCEALED from linked view)",
     "modules", None,
     lambda o, c: not has(o, "CSTLabFilter"), "PASS"),
    ("R-10", "F", "modscan recovers CSTLabFilter (scan-derived range)",
     "modscan", None,
     lambda o, c: has(o, "CSTLabFilter"), "PASS"),
    ("R-11", "F", "unloadedmodules has NO CSTLabFilter record (no lifecycle explanation)",
     "unloadedmodules", None,
     lambda o, c: not has(o, "CSTLabFilter"), "PASS"),
    ("R-12", "F", "threads: StartAddress resolves into CSTLabFilter scan range",
     "threads", None,
     lambda o, c: addr_in_range(o, module_range(c, "CSTLabFilter", "modscan")), "PASS"),
    ("R-13", "F", "driverscan recovers CSTLabFilter driver object",
     "driverscan", None,
     lambda o, c: has(o, "CSTLabFilter"), "PASS"),
    ("R-14", "F", "devicetree shows CSTLabFilter device/filter relationship",
     "devicetree", None,
     lambda o, c: has(o, "CSTLabFilter"), "PASS"),
    ("R-15", "F", "driverirp shows CSTLabFilter dispatch handlers",
     "driverirp", None,
     lambda o, c: has(o, "CSTLabFilter"), "PASS"),
    ("R-16", "F", "callbacks shows a routine attributed to CSTLabFilter",
     "callbacks", None,
     lambda o, c: has(o, "CSTLabFilter"), "PASS"),
    ("R-17", "F", "ssdt shows NO CSTLabFilter entries (clean SSDT is a feature, brief s38)",
     "ssdt", None,
     lambda o, c: not has(o, "CSTLabFilter"), "PASS"),
    ("R-18", "F", "timers ran (no CSTLabFilter timer by design, brief s18)",
     "timers", None,
     lambda o, c: True, "INFO"),
    ("R-19", "F", "thrdscan executed (output preserved)",
     "thrdscan", None,
     lambda o, c: True, "INFO"),
    ("R-20", "F", "threads -F OrphanThread (desirable, not required, brief s11)",
     "threads", ["-F", "OrphanThread"],
     lambda o, c: True, "INFO"),

    # --- Driver image extraction (brief s25) ---
    ("R-21", "X", "moddump recovers CSTLabFilter image by scan-derived base",
     "moddump", None,
     lambda o, c: has(o, "OK:"), "PASS"),
    ("R-22", "X", "moddump recovers CSTLabActive image",
     "moddump", None,
     lambda o, c: has(o, "OK:"), "PASS"),

    # --- Hygiene / assessment separation (brief s41) ---
    ("R-23", "H", "no Cwk2 contamination in services (svcbackup/DataCacheSvc absent)",
     "svcscan", None,
     lambda o, c: not has(o, "svcbackup") and not has(o, "DataCacheSvc"), "PASS"),
    ("R-24", "H", "no Cwk2 driver names in module views (dcflt absent)",
     "modules", None,
     lambda o, c: not has(o, "dcflt"), "PASS"),
]

# Moddump checks need the module base resolved at run time from a cached
# plugin, then passed via -m. Maps check id -> (subdir, module name, source
# plugin for base lookup). Evidence = stdout "OK:" + a non-empty file.
MODDUMP_CHECKS = {
    "R-21": ("moddump_filter", "CSTLabFilter", "modscan"),
    "R-22": ("moddump_active", "CSTLabActive", "modules"),
}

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
        print("Usage: python validate_rootkit.py <dump.raw>")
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

    val_dir = os.path.dirname(os.path.abspath(__file__))
    for _cid in MODDUMP_CHECKS:
        ensure_dir(os.path.join(val_dir, MODDUMP_CHECKS[_cid][0]))

    results = []
    for (cid, grp, desc, plugin, extra, pred, sev) in CHECKS:
        key = (plugin, tuple(extra) if extra else None)
        if PLUGINS[key] is None:
            run_extra = list(extra) if extra else []
            if cid in MODDUMP_CHECKS:
                sub, name, source = MODDUMP_CHECKS[cid]
                rng = module_range(PLUGINS, name, source)
                if rng is None:
                    print("[!] Could not resolve %s base from %s - %s FAIL"
                          % (name, source, cid))
                    results.append((cid, grp, desc, "FAIL", False))
                    continue
                run_extra += ["-D", os.path.join(val_dir, sub),
                              "-m", "0x%x" % rng[0]]
                print("[*] Running %s -m 0x%x (%s) ..."
                      % (plugin, rng[0], name))
            else:
                print("[*] Running %s ..." % plugin)
            PLUGINS[key] = run_vol(dump, profile, plugin, run_extra)
        out = PLUGINS[key]
        ok = pred(out, PLUGINS)
        if cid in MODDUMP_CHECKS:
            sub = MODDUMP_CHECKS[cid][0]
            ok = ok and _any_nonempty_file(os.path.join(val_dir, sub))
        eff = "PASS" if ok else sev
        results.append((cid, grp, desc, eff, ok))
        mark = "OK " if ok else ("WARN" if sev == "WARN" else
                                 ("INFO" if sev == "INFO" else "FAIL"))
        print("  [%s] %s - %s" % (mark, cid, desc))

    # Summary
    hard = [r for r in results if r[3] in ("PASS", "FAIL")]
    npass = sum(1 for r in hard if r[4])
    nfail = sum(1 for r in hard if not r[4])
    nwarn = sum(1 for r in results if r[3] == "WARN" and not r[4])
    ninfo = sum(1 for r in results if r[3] == "INFO" and r[4])

    print("")
    print("=" * 60)
    print("RESULT: %d/%d hard checks passed, %d warnings, %d informational"
          % (npass, len(hard), nwarn, ninfo))
    for (cid, grp, desc, sev, ok) in results:
        if not ok and sev == "WARN":
            print("  WARN %s: %s (documented limitation)" % (cid, desc))
        elif not ok:
            print("  FAIL %s: %s" % (cid, desc))
    print("=" * 60)

    # Acceptance summary (brief section 36)
    print("ROOTKIT CHAIN:")
    chain = {
        "Cross-view contradiction (modules absent / modscan present)":
            ["R-09", "R-10"],
        "No unload explanation":
            ["R-11"],
        "Surviving operational evidence":
            ["R-13", "R-14", "R-15", "R-16"],
        "Address-range correlation (thread into scan range)":
            ["R-12"],
    }
    okids = set(r[0] for r in results if r[4])
    for label, ids in chain.items():
        state = "SATISFIED" if all(i in okids for i in ids) else "INCOMPLETE"
        print("  %-55s %s" % (label + ":", state))
    print("=" * 60)

    if nfail == 0:
        print("VALIDATION PASSED")
        sys.exit(0)
    else:
        print("VALIDATION FAILED - %d hard check(s) failing" % nfail)
        sys.exit(1)


if __name__ == "__main__":
    main()
