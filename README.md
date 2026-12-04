# CST 3510 Teaching Image Build — Week 11 & 12 (Single-Dump Design)

One VM state holds **all** artefacts for both weeks; one capture produces the
single teaching dump. Same model as the Coursework 2 images.

## Deliverable

| File | Contents |
|------|----------|
| `week_11_12_lab_sample.raw` | Alex + BackupUser + CSTBackupAgent + LSA secret + CSTLabActive (loaded) + CSTLabCycle (unloaded) |
| `week_12_kernel_lab_sample.raw` | K2 rootkit-positive state: the above kernel relationships + CSTLabFilter (concealed from `modules`, operational via modscan/driverscan/devicetree/driverirp/callbacks/threads) |

## Build order

1. Build components: `build\build_service.bat` then `build\build_drivers.bat` (WDK x86 Free env)
2. Create VM `win7_week11_12` (Alex / `Cedar$4816`, host-only .60, GA, UAC=0, clipboard/drag-drop off), enable **test signing**, take BASELINE snapshot
3. Capture session: restore BASELINE → stage (`staging\stage_all.cmd`) → verify (`staging\verify_all.cmd`) → WinPmem capture → extract
4. Validate: `validation\validate_teaching.bat C:\teaching_image_build\captures\week_11_12_lab_sample.raw`
5. Week 12 rootkit extension: rebuild drivers (now [1/3] incl. CSTLabFilter), stage `stage_all.cmd` then `stage_filter.cmd`, capture `week_12_kernel_lab_sample.raw`, validate with `validation\validate_rootkit.bat`

Full procedures: `runbook\RUNBOOK.md` (K1 image), `runbook\RUNBOOK_ROOTKIT.md` (K2 rootkit-positive image)

## Key names (assessment-distinct from Cwk2)

| Aspect | Coursework 2 | Teaching |
|--------|-------------|----------|
| Primary user | Paul | **Alex** (`Cedar$4816`) |
| Teaching account | svcbackup | **BackupUser** (`BlueLamp42`) |
| Service | DataCacheSvc | **CSTBackupAgent** |
| Drivers | dcflt.sys | **CSTLabActive.sys / CSTLabCycle.sys / CSTLabFilter.sys** |
| Install path | %APPDATA%\SystemCache | **%PROGRAMDATA%\CST3510** |

## Harness

`validation\validate_teaching.py` — 17 checks in groups A (credentials),
B (kernel), C (hygiene). Hard checks must pass; `lsadump` and `timers` are
WARN (documented Win7 plugin limitations).
