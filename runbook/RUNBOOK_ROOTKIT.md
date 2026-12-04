# CST 3510 — Week 12 Rootkit-Positive Image Runbook (K2)

**Version:** 1.0
**Date:** 2026-11-29
**Platform:** Windows 7 Pro SP1 x86, VirtualBox — VM `win7_week11_12`
**Volatility Profile:** `Win7SP1x86` (Volatility 2.6 standalone)
**Output capture:** `week_12_kernel_lab_sample.raw` (new file — do NOT
overwrite `week_11_12_lab_sample.raw`, which remains the Week 11 image
and the K1 provenance record)

---

## 1. What this build adds

The existing image teaches *internally consistent* kernel relationships.
This extension adds a third controlled driver, `CSTLabFilter.sys`, which
produces a genuine **positive rootkit-style evidence chain**:

| Component | modules (linked) | modscan (scan) | unloadedmodules | Role |
|---|---|---|---|---|
| `CSTLabActive.sys` | present | present | — | guided baseline |
| `CSTLabCycle.sys` | absent | (residual if natural) | recent unload record | legitimate lifecycle |
| `CSTLabFilter.sys` | **ABSENT** | **present** | **no record** | concealed but operational |

`CSTLabFilter` is a benign pass-through filter above the `\Device\CSTLabActive`
stack. Once fully initialised it detaches its own loader entry
(`LDR_DATA_TABLE_ENTRY.InLoadOrderLinks`) from `PsLoadedModuleList`. The
image stays resident and operational; only the linked-list representation
is manipulated. Driver object, device attachment, IRP handlers, process
callback and System thread all survive and resolve into its scan-derived
range.

Safety boundary (design brief s27): no credential theft, no data
alteration, no network behaviour, no persistence — concealment of the
module-list entry is the ONLY manipulation.

## 2. Validation states

- **K0 — kernel baseline:** existing BASELINE snapshot (no CST drivers).
- **K1 — benign state:** already captured and validated as
  `week_11_12_lab_sample.raw` (CSTLabActive loaded, CSTLabCycle unloaded).
  No new work needed unless components change.
- **K2 — final manipulated state:** built and captured in the session below.
  This is the student Week 12 image.

## 3. Build the new driver (host, WDK environment)

In the **WDK 7.1.0 Windows 7 x86 Free Build Environment** window:

```cmd
call "C:\WinDDK\7600.16385.1\bin\setenv.bat" C:\WinDDK\7600.16385.1 fre x86 WIN7
cd /d C:\teaching_image_build\build
build_drivers.bat
```

Expected: `[1/3] CSTLabActive`, `[2/3] CSTLabCycle`, `[3/3] CSTLabFilter`,
then three files in `components\bundle\`.

## 4. K2 capture session (VM)

1. Restore and boot BASELINE, log in as Alex:
   ```cmd
   VBoxManage snapshot "win7_week11_12" restore BASELINE
   VBoxManage startvm "win7_week11_12"
   ```
2. Share the project root as `S:` and scripts as needed (same pattern as
   the Week 11/12 capture — see RUNBOOK.md s3.2).
3. Elevated cmd in the staging folder — run **in this order**:
   ```cmd
   copy s:\components\bundle\CSTLabFilter.sys "%TEMP%\" >nul
   copy s:\staging\stage_all.cmd "%TEMP%\" >nul
   copy s:\staging\stage_filter.cmd "%TEMP%\" >nul
   cd /d "%TEMP%"
   stage_all.cmd
   stage_filter.cmd
   ```
   `stage_all.cmd` self-deletes; `stage_filter.cmd` must run **after** it
   (it attaches to `\Device\CSTLabActive`, which must exist first).
4. Confirm the three driver states (stage_filter prints them):
   `CSTLabActive` RUNNING, `CSTLabCycle` STOPPED, `CSTLabFilter` RUNNING.
5. Copy WinPmem into the guest and capture:
   ```cmd
   winpmem_v3.3.rc3.exe -dd -o week_12_kernel_lab_sample.raw --format raw --volume_format raw
   ```
6. Move the capture to the host, hash it, power off, restore BASELINE:
   ```cmd
   copy %USERPROFILE%\Desktop\week_12_kernel_lab_sample.raw x:\
   :: host:
   certutil -hashfile week_12_kernel_lab_sample.raw SHA256
   VBoxManage controlvm "win7_week11_12" poweroff
   VBoxManage snapshot "win7_week11_12" restore BASELINE
   ```

## 5. Validate (host)

```cmd
cd /d C:\teaching_image_build\validation
validate_rootkit.bat C:\teaching_image_build\captures\week_12_kernel_lab_sample.raw
```

24 checks: hard PASS items cover the s36 acceptance chain —
cross-view contradiction (R-09/R-10), no unload explanation (R-11),
operational evidence (R-13–R-16), thread range correlation (R-12) —
plus driver extraction (R-21/R-22) and hygiene (R-23/R-24).
The summary prints a ROOTKIT CHAIN block mapping each acceptance element.

Expected: **all hard checks pass**; INFO lines for kdbgscan, timers,
thrdscan, OrphanThread (timers clean by design per brief s18;
OrphanThread classification is desirable but not required per s11).

## 6. Preserved full plugin set (brief s34)

The harness runs: imageinfo, kdbgscan, modules, modscan,
unloadedmodules, threads (+ `-F OrphanThread`), thrdscan, driverscan,
devicetree, driverirp, ssdt, callbacks, timers, moddump (both teaching
drivers by resolved base). Outputs are printed to the console; redirect
to a file to preserve:

```cmd
validate_rootkit.bat ..\captures\week_12_kernel_lab_sample.raw > k2_validation.txt 2>&1
```

## 7. Rollback / recovery

- **Guaranteed path:** VM BASELINE snapshot (restored after every capture).
- `CSTLabFilter` `DriverUnload` best-effort re-links its loader entry
  before teardown, but the component is never unloaded in the staging
  sequence — do not rely on the unload path.
- Students never load/execute/unload this component; they analyse the
  captured image only (brief s29).

## 8. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `sc start CSTLabFilter` fails, Error 577 | Test signing off in this BASELINE | `bcdedit /set testsigning on` + reboot, re-take BASELINE |
| Filter RUNNING but `modules` still lists it | Staged driver is the old 2-driver bundle | Rebuild with `[3/3]` step; confirm bundle has 3 files |
| `modscan` does not show CSTLabFilter | Concealment ran but pool record not scanned (rare) | Re-run modscan; confirm R-10 on a second pass |
| Filter attach failed (still passes R-13–R-16 except R-14) | CSTLabActive not loaded when filter started | Order: stage_all.cmd THEN stage_filter.cmd |
| Everything in `modules` missing / plugin crash | Corrupted list (should not happen) | Restore BASELINE, re-stage, re-capture |
