# CST 3510 — Teaching Image Build Runbook (Single-Dump Design)
## Week 11 (Credential Forensics) + Week 12 (Kernel Integrity) — Combined

**Version:** 2.1
**Date:** 2026-11-29
**Platform:** Windows 7 Pro SP1 x86, 1 GB RAM, VirtualBox
**Volatility Profile:** `Win7SP1x86`

---

## 1. Overview — One VM, One State, One Dump

All artefacts for **both** weeks are staged into a **single** VM state and
captured in **one** memory dump — the same model as the Coursework 2 images.

| Deliverable | Contents |
|-------------|----------|
| `week_11_12_lab_sample.raw` | Alex + BackupUser + CSTBackupAgent + LSA secret + CSTLabActive (loaded) + CSTLabCycle (unloaded) |

The Week 11 artefacts (account, service, secret) and Week 12 artefacts
(drivers, callback, timer) are independent of each other — they coexist in one
image without interference.

**Separation from Coursework 2 (no shared names):**
- Cwk2: `Paul`, `svcbackup`, `Summer2026!`, `DataCacheSvc`, `%APPDATA%\SystemCache`, `dcflt.sys`
- Teaching: `Alex` (`Cedar$4816`), `BackupUser` (`BlueLamp42`), `CSTBackupAgent`, `%PROGRAMDATA%\CST3510`, `CSTLabActive.sys`, `CSTLabCycle.sys`

---

## 2. Prerequisites — already in place from the build phase

- Components built and in `C:\teaching_image_build\components\bundle\`:
  `CSTBackupAgent.exe`, `CSTLabActive.sys`, `CSTLabCycle.sys`
- VM `win7_week11_12` installed, BASELINE snapshot taken
  (Alex / `Cedar$4816`, GA, UAC=0, host-only .60, clipboard/drag-drop off)
- WinPmem v3.3.rc3 available to copy into the guest
- Volatility 2.6/2.6.1 with `Win7SP1x86` on host PATH
- Host Python (2.7 or 3.x) for the validation harness

**One-time guest change:** test signing must be ON before the drivers will
load. If the BASELINE snapshot does not yet have test signing, do this once:

1. Restore + boot BASELINE
2. Elevated cmd: `bcdedit /set testsigning on`
3. Reboot (watermark "Test Mode" appears — harmless)
4. Clean shutdown, re-take BASELINE snapshot (delete old, take new)

---

## 3. Capture Session (single)

### 3.1 Restore + boot
```cmd
VBoxManage snapshot "win7_week11_12" restore BASELINE
VBoxManage startvm "win7_week11_12"
```
Login: Alex / `Cedar$4816`

### 3.2 Stage components into the guest (host)
One share at the project root covers binaries and scripts:
```cmd
VBoxManage sharedfolder add "win7_week11_12" --name stage --hostpath "C:\teaching_image_build" --transient
```
Guest (elevated cmd):
```cmd
mkdir C:\stage 2>nul
net use s: \\VBOXSVR\stage
copy s:\components\bundle\CSTBackupAgent.exe C:\stage\
copy s:\components\bundle\CSTLabActive.sys  C:\stage\
copy s:\components\bundle\CSTLabCycle.sys   C:\stage\
copy s:\staging\stage_all.cmd              C:\stage\
copy s:\staging\verify_all.cmd             C:\stage\
net use s: /delete
```

### 3.3 Stage the teaching state (guest, elevated)
```cmd
cd /d C:\stage
stage_all.cmd
```
Self-deletes on completion. Creates: BackupUser account, CSTBackupAgent
service (running as BackupUser), DefaultPassword LSA secret, loads
CSTLabActive, loads+unloads CSTLabCycle.

### 3.4 Verify before capture (guest, elevated)
```cmd
verify_all.cmd
```
**All checks must show [OK].** If any FAIL, fix before capturing.

### 3.5 Copy WinPmem into guest
Host:
```cmd
VBoxManage sharedfolder add "win7_week11_12" --name tools --hostpath "<folder containing winpmem>" --transient
```
Guest:
```cmd
net use t: \\VBOXSVR\tools
copy t:\winpmem_v3.3.rc3.exe %USERPROFILE%\Desktop\
net use t: /delete
```

### 3.6 Capture (guest, elevated)
```cmd
cd /d %USERPROFILE%\Desktop
winpmem_v3.3.rc3.exe -dd -o week_11_12_lab_sample.raw --format raw --volume_format raw
```

### 3.7 Extract to host
Host:
```cmd
mkdir C:\teaching_image_build\captures 2>nul
VBoxManage sharedfolder add "win7_week11_12" --name dumpout --hostpath "C:\teaching_image_build\captures" --transient
```
Guest:
```cmd
net use x: \\VBOXSVR\dumpout
copy %USERPROFILE%\Desktop\week_11_12_lab_sample.raw x:\
net use x: /delete
```
Host cleanup:
```cmd
VBoxManage sharedfolder remove "win7_week11_12" --name dumpout --transient
VBoxManage sharedfolder remove "win7_week11_12" --name stage --transient
VBoxManage sharedfolder remove "win7_week11_12" --name tools --transient
```

### 3.8 Hash + power off + restore
```cmd
cd C:\teaching_image_build\captures
certutil -hashfile week_11_12_lab_sample.raw SHA256
VBoxManage controlvm "win7_week11_12" poweroff
```
Wait ~20 s, then:
```cmd
VBoxManage snapshot "win7_week11_12" restore BASELINE
```

---

## 4. Validation Harness (host)

```cmd
cd C:\teaching_image_build\validation
validate_teaching.bat C:\teaching_image_build\captures\week_11_12_lab_sample.raw
```

The harness runs each Volatility plugin once and checks:

| Group | Checks |
|-------|--------|
| A — Week 11 | hashdump OR printkey SAM Names (BackupUser, Alex), svcscan for CSTBackupAgent + binary path, hivelist + dumpregistry (Route-2 offline workflow), lsadump (WARN — known Win7 flakiness) |
| B — Week 12 | modules/driverscan/modscan (CSTLabActive), unloadedmodules (CSTLabCycle), driverirp (dispatch), devicetree (device object), callbacks (notify routine), threads/thrdscan (WARN — attribution may fail; negative finding OK per brief §15), moddump (driver image recovery), timers (WARN — static KTIMER often missed), ssdt |
| C — Hygiene | no `svcbackup` in hashdump, no `DataCacheSvc` in svcscan, imageinfo profile |

**Scoring:** hard checks (PASS severity) must all pass; WARN items
(`lsadump`, `timers`, `threads`, `thrdscan`) are documented plugin
limitations (or acceptable negative findings) and never fail the run.
Exit code 0 = passed.

---

## 5. Known Limitations (teaching notes)

1. **lsadump** on Win7 SP1 x86 is unreliable (may show no secrets). Fallback:
   extract SAM/SYSTEM/SECURITY hives (`hivelist`), dump offline. Harness
   scores this WARN.
2. **timers** is pool-scan based; the KTIMER in CSTLabActive is statically
   allocated in driver .data, so it may not appear. Harness scores WARN.
   Corroborate with `callbacks` and `driverirp`.
3. **hashdump non-determinism on Win7** — it can return *completely empty*
   output (no hashes, no error) on an otherwise intact dump. The harness
   therefore accepts credential evidence from hashdump OR printkey
   `SAM\Domains\Account\Users\Names` (A-01/A-02 corroboration).
4. **printkey `-K "ControlSet001\Services\..."`** can fail with "the
   requested key could not be found" even though the path exists in the
   SYSTEM hive (observed on Win7 SP1 x86 dumps; SAM paths still resolve).
   Service configuration evidence is taken from `svcscan` instead
   (name, state, binary path — check A-05).
5. **callbacks output format on Win7**: PsSetCreateProcessNotifyRoutine
   entries are reported with the generic type `GenericKernelCallback`,
   attributed to the module — e.g. `GenericKernelCallback 0x...  CSTLabActive.sys`.
   Match on the module name, not the routine-list name (check B-06).
6. **Test Mode watermark** on the desktop when test signing is on —
   harmless, expected.

---

## 6. Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| Driver fails to load (Error 577) | Test signing off | `bcdedit /set testsigning on` + reboot BEFORE capture session |
| `hashdump` empty or omits accounts | Plugin non-determinism on Win7 — EXPECTED, not a bad dump | Corroborate with printkey -K "SAM\Domains\Account\Users\Names"; for hash material use Route 2: hivelist -> dumpregistry -> offline extraction (§5 item 3) |
| `unloadedmodules` empty | Cycle driver unloaded too long ago / list wrapped | Unload it ~1 minute before capture (stage script waits 3 s, then stop — capture promptly after staging) |
| `callbacks` empty | Plugin quirk | Re-run plugin; check `driverirp` as corroboration |
