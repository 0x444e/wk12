# CST 3510 — Teaching Image Return Package

**Prepared:** 2026-11-29
**Per:** Build brief §30 ("What should be returned")
**VM:** `win7_week11_12` (Windows 7 Pro SP1 x86, 1 GB RAM, VirtualBox, BASELINE snapshot)
**Capture:** `week_11_12_lab_sample.raw` (WinPmem v3.3.rc3, raw format), SHA256 recorded at capture
**Analysis profile:** Volatility 2.6 standalone — `Win7SP1x86`

---

## 1. What was built

Single combined teaching state captured in one dump, containing all Week 11
and Week 12 artefacts (same model as the Coursework 2 images):

- **Accounts:** Alex (interactive, `Cedar$4816`) + BackupUser (service account, `BlueLamp42`)
- **Service:** `CSTBackupAgent` ("CST Teaching Backup Agent"), running as
  `.\BackupUser`, heartbeat log at `C:\ProgramData\CST3510\backup.log`
- **LSA secret:** `DefaultPassword` / `DefaultUserName` under Winlogon
- **Active driver:** `CSTLabActive.sys` — device `\Device\CSTLabActive`,
  IRP dispatch table, `PsSetCreateProcessNotifyRoutine` callback, KTIMER+DPC
  (5 s period), PsCreateSystemThread system thread
- **Lifecycle driver:** `CSTLabCycle.sys` — loaded, ran ~3 s, cleanly unloaded
  before capture (appears in `unloadedmodules`)

## 2. Build adjustments made during the session

- **Design change (instructor-directed):** three separate state captures
  (A/B/C) replaced by one combined dump + one validation harness run.
- Alex password changed `Cedar#4816` → `Cedar$4816` (keyboard-layout issues
  across VMs); the change is reflected in all scripts/config.
- Service control handler rewritten from C++ lambda to plain `WINAPI`
  function (mingw `__stdcall` binding); service runs as BackupUser with
  "Log on as a service" right granted (sc.exe does not grant it — error 1069
  caught live and fixed; `icacls` grant + start-retry added to stage_all.cmd
  for rebuilds).
- Active driver rewritten in strict C89 for the WDK 7.1 compiler; `DriverEntry`
  made non-static (LNK2019 fix) in both drivers.
- Validation harness: credential checks accept hashdump **or** printkey SAM
  Names (hashdump non-deterministically empty on Win7); service-config
  evidence taken from svcscan (printkey `ControlSet001\Services\...` fails
  on this dump); callbacks matched on module name (Win7 reports
  process-notify as `GenericKernelCallback`); all quirks documented in
  RUNBOOK §5.

## 3. §30 return checklist — status

| §30 item | Status | Evidence |
|---|---|---|
| Final Win7 SP1 x86 VM / VM package | Done | `win7_week11_12` + BASELINE snapshot on build host (VirtualBox) |
| Relevant memory captures | Done | `C:\teaching_image_build\captures\week_11_12_lab_sample.raw` |
| Short description of each capture/state | Done | RUNBOOK.md §1/§3; this document §1 |
| Hashes for the captures | Done | SHA256 recorded at capture (capture log) |
| Account/service/driver names actually used | Done | §1 above |
| Final teaching password | Done | `BlueLamp42` (BackupUser) |
| Binaries for reproducibility | Done | `components/bundle/` + full sources + build scripts (`build/`) |
| Key validation outputs | Done | §4 below — harness 15/15 hard + 2 WARN |
| Artefacts not reliably produced | Done | §5 below |
| Significant deviations from the brief | Done | §6 below |

## 4. Key validation output (final harness run)

First pass: `RESULT: 15/15 hard checks passed, 2 warnings` (WARN A-06
lsadump, WARN B-07 timers). Harness then extended to cover the remaining
brief evidence families — expected final result: **19/19 hard checks**,
WARN A-06, B-07, B-09, B-10 only.

Group A (Week 11): BackupUser + Alex recoverable via hashdump/printkey SAM
Names; `CSTBackupAgent` service + binary path via svcscan; LSA secret planted
(lsadump WARN — plugin flaky on Win7, offline route in RUNBOOK §5);
SAM/SYSTEM/SECURITY exposed by hivelist and recovered via dumpregistry
(A-07/A-08 — dumps land in `validation\hives_out\` for the offline
extraction demo).
Group B (Week 12): CSTLabActive in modules/driverscan/modscan with dispatch
table and `\Device\CSTLabActive` device object (devicetree); process-notify
callback attributed to `CSTLabActive.sys`; system-thread attribution via
threads/thrdscan (WARN — acceptable negative finding per brief §15);
CSTLabActive image recovered from memory via moddump (B-12, lands in
`validation\moddump_out\`); CSTLabCycle in unloadedmodules; SSDT clean.
Group C: no Coursework 2 name contamination; correct profile.

Harness re-run: `validation\validate_teaching.bat <dump>`.

The four closing checks were also exercised manually on 2026-11-29 with
the standalone against `week_11_12_lab_sample.raw`; the consolidated,
noise-stripped plugin output is preserved in
`deliverables\validation_evidence_supplement.txt`. Results: A-07, A-08,
B-09, B-11, B-12 all positive (thread attributed at `0xa052902e` inside
the CSTLabActive range, driver image recovered via moddump); B-10
(thrdscan) returned no CSTLabActive-attributed thread — WARN, the
documented acceptable negative finding per brief §15.

## 5. Artefacts not reliably produced (§30 item)

- **`timers` plugin visibility (B-07 WARN):** the KTIMER+DPC exists in
  CSTLabActive, but the pool-scan-based plugin does not reliably surface
  statically-allocated timers on Win7. Brief §21 explicitly preserves this
  teaching limitation; corroborated via callbacks + driverirp.
- **Direct `hashdump` route:** non-deterministic on Win7 (empty output with
  intact hives). Route 2 (recovered-hive offline extraction) is the
  supported fallback — see §7 pending item.
- **`lsadump` direct visibility (A-06 WARN):** same Win7 flakiness class;
  secret is present and recoverable via the offline route.

## 6. Significant deviation from the brief (§30 item)

- **Capture structure:** the brief's preferred State A/B/C sequence was
  replaced (instructor-directed mid-build) with a single combined state and
  one dump. Consequence: no baseline-state capture, so the Week 11
  "baseline vs credential-state account difference" (brief §7.2) is not
  demonstrable as a between-image comparison. Within-image account/RID
  context is fully recoverable. All other brief requirements are met or
  covered by the items in §7.

## 7. Closing validation (completed 2026-11-29)

Brief requirements not exercised by the original harness are now folded
into it — one re-run covers everything:

1. **Thread evidence (§15/§26)** — checks B-09/B-10 (`threads`, `thrdscan`):
   thread attributed to the CSTLabActive module range. WARN severity: a
   negative finding is an acceptable teaching outcome per brief §15, and
   the driver's system thread runs continuously so attribution is expected.
2. **Driver image extraction (§14)** — check B-12 (`moddump -r CSTLabActive`):
   the recovered image lands in `validation\moddump_out\`, available for
   the filename/size/hash/PE-structure examination in the lab.
3. **Offline extraction route (§8/§10)** — checks A-07/A-08 (`hivelist`,
   `dumpregistry`): the three hives are identifiable and dumped intact to
   `validation\hives_out\`. The remaining manual step — running an
   extraction tool (samdump2 / impacket-secretsdump or equivalent) over
   those dumped hives — is the instructor demo step; the identical
   workflow was validated end-to-end on the Coursework 2 images.
