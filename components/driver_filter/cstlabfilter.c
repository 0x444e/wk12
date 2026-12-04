/*
 * cstlabfilter.c - CSTLabFilter.sys
 * Controlled rootkit-style teaching driver for CST3510 Week 12 (K2 state).
 *
 * Benign behaviour (all of it):
 *   - creates its own device \Device\CSTLabFilter (+ symlink)
 *   - attaches as a pass-through filter above \Device\CSTLabActive;
 *     counts selected IRPs internally and forwards everything unchanged
 *   - registers a harmless process-creation notify callback (counter only)
 *   - runs a benign System worker thread (2 s delay loop)
 *
 * Rootkit-style behaviour (the teaching evidence):
 *   - after full initialisation, removes its own LDR_DATA_TABLE_ENTRY
 *     from PsLoadedModuleList (InLoadOrderLinks fix-up only; the entry
 *     itself is NOT freed or modified). The image stays loaded and
 *     operational. Consequences at analysis time:
 *       `modules`        (linked view)   -> entry absent
 *       `modscan`        (pool scan)     -> entry present, base/size intact
 *       `unloadedmodules`                -> no record (never unloaded)
 *       driver object / device stack / IRP handlers / callback / thread
 *                                        -> all still resolve into its range
 *
 * Recovery: DriverUnload best-effort re-links the entry; the validated
 * builder rollback path is the VM BASELINE snapshot (students never load
 * or unload this component; they analyse a captured image only).
 *
 * Build: WDK 7.1.0, Windows 7 x86 Free Build Environment
 * NOTE: WDK 7.1.0 uses a C89-only compiler. No C99 features anywhere.
 */

#include <ntddk.h>

#define DEVICE_NAME     L"\\Device\\CSTLabFilter"
#define SYM_LINK_NAME   L"\\DosDevices\\CSTLabFilter"
#define TARGET_NAME     L"\\Device\\CSTLabActive"
#define POOL_TAG        'tLSC'   /* "CSLt" reversed for pool tagging */

/* Driver global state */
static PDEVICE_OBJECT   g_pDeviceObject   = NULL;
static PDEVICE_OBJECT   g_nextDevice      = NULL;
static PVOID            g_pTargetObject   = NULL;
static PVOID            g_pCallbackHandle = NULL;
static HANDLE           g_hSystemThread   = NULL;
static PETHREAD         g_pSystemThread   = NULL;
static LONG             g_Counter         = 0;
static LONG             g_IrpCount        = 0;
static BOOLEAN          g_bThreadRunning  = FALSE;
static BOOLEAN          g_bUnlinked       = FALSE;
static PLIST_ENTRY      g_savedFlink      = NULL;
static PLIST_ENTRY      g_savedBlink      = NULL;

/* ---------------------------------------------------------------------------
 * Process notify callback (harmless -- just counts)
 * ------------------------------------------------------------------------- */
static VOID NTAPI FilterProcessNotify(
    IN HANDLE ParentId,
    IN HANDLE ProcessId,
    IN BOOLEAN Create)
{
    UNREFERENCED_PARAMETER(ParentId);
    UNREFERENCED_PARAMETER(ProcessId);
    UNREFERENCED_PARAMETER(Create);
    InterlockedIncrement(&g_Counter);
}

/* ---------------------------------------------------------------------------
 * System thread (harmless -- increments counter and sleeps)
 * ------------------------------------------------------------------------- */
static VOID FilterSystemThread(IN PVOID Context)
{
    LARGE_INTEGER delay;

    UNREFERENCED_PARAMETER(Context);

    delay.QuadPart = -20000000;   /* 2 seconds, negative = relative time */

    g_bThreadRunning = TRUE;
    while (g_bThreadRunning) {
        InterlockedIncrement(&g_Counter);
        KeDelayExecutionThread(KernelMode, FALSE, &delay);
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

/* ---------------------------------------------------------------------------
 * IRP dispatch -- pass-through filter when attached, local completion
 * otherwise. Counts CREATE and DEVICE_CONTROL internally only.
 * ------------------------------------------------------------------------- */
static NTSTATUS FilterDispatch(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp)
{
    PIO_STACK_LOCATION stack;

    UNREFERENCED_PARAMETER(DeviceObject);

    stack = IoGetCurrentIrpStackLocation(Irp);
    if (stack->MajorFunction == IRP_MJ_CREATE ||
        stack->MajorFunction == IRP_MJ_DEVICE_CONTROL) {
        InterlockedIncrement(&g_IrpCount);
    }

    if (g_nextDevice != NULL) {
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(g_nextDevice, Irp);
    }

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

/* ---------------------------------------------------------------------------
 * Module-list concealment: detach our LDR entry from InLoadOrderLinks.
 * Neighbour fix-up + self-pointing singleton; entry content untouched so
 * pool-scanning tools still recover it.
 * ------------------------------------------------------------------------- */
static VOID UnlinkFromModuleList(IN PDRIVER_OBJECT DriverObject)
{
    PLDR_DATA_TABLE_ENTRY ldr;

    ldr = (PLDR_DATA_TABLE_ENTRY)DriverObject->DriverSection;
    if (ldr == NULL) return;

    g_savedFlink = ldr->InLoadOrderLinks.Flink;
    g_savedBlink = ldr->InLoadOrderLinks.Blink;
    if (g_savedFlink == NULL || g_savedBlink == NULL) return;

    /* Neighbour fix-up: previous <-> next */
    g_savedBlink->Flink = g_savedFlink;
    g_savedFlink->Blink = g_savedBlink;

    /* Self-point so the orphaned entry is a stable singleton */
    ldr->InLoadOrderLinks.Flink = &ldr->InLoadOrderLinks;
    ldr->InLoadOrderLinks.Blink = &ldr->InLoadOrderLinks;

    g_bUnlinked = TRUE;
}

/* ---------------------------------------------------------------------------
 * Best-effort restore used by DriverUnload (validated rollback path is
 * the VM snapshot; see file header).
 * ------------------------------------------------------------------------- */
static VOID RelinkToModuleList(IN PDRIVER_OBJECT DriverObject)
{
    PLDR_DATA_TABLE_ENTRY ldr;

    if (!g_bUnlinked) return;

    ldr = (PLDR_DATA_TABLE_ENTRY)DriverObject->DriverSection;
    if (ldr == NULL) {
        g_bUnlinked = FALSE;
        return;
    }

    ldr->InLoadOrderLinks.Flink = g_savedFlink;
    ldr->InLoadOrderLinks.Blink = g_savedBlink;
    if (g_savedBlink != NULL) g_savedBlink->Flink = &ldr->InLoadOrderLinks;
    if (g_savedFlink != NULL) g_savedFlink->Blink = &ldr->InLoadOrderLinks;

    g_bUnlinked = FALSE;
}

/* ---------------------------------------------------------------------------
 * DriverUnload -- best-effort clean teardown
 * ------------------------------------------------------------------------- */
static VOID DriverUnload(IN PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING symLink;

    RtlInitUnicodeString(&symLink, SYM_LINK_NAME);

    /* Stop system thread */
    g_bThreadRunning = FALSE;
    if (g_hSystemThread) {
        KeWaitForSingleObject(g_pSystemThread, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(g_pSystemThread);
        g_hSystemThread = NULL;
    }

    /* Unregister callback */
    if (g_pCallbackHandle) {
        PsSetCreateProcessNotifyRoutine(FilterProcessNotify, TRUE);
        g_pCallbackHandle = NULL;
    }

    /* Restore module-list relationship before teardown */
    RelinkToModuleList(DriverObject);

    /* Detach filter and release target reference */
    if (g_nextDevice != NULL) {
        IoDetachDevice(g_nextDevice);
        g_nextDevice = NULL;
    }
    if (g_pTargetObject != NULL) {
        ObDereferenceObject(g_pTargetObject);
        g_pTargetObject = NULL;
    }

    /* Delete symbolic link and device */
    IoDeleteSymbolicLink(&symLink);
    if (g_pDeviceObject) {
        IoDeleteDevice(g_pDeviceObject);
        g_pDeviceObject = NULL;
    }

    UNREFERENCED_PARAMETER(DriverObject);
}

/* ---------------------------------------------------------------------------
 * DriverEntry
 * ------------------------------------------------------------------------- */
NTSTATUS DriverEntry(IN PDRIVER_OBJECT DriverObject, IN PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING deviceName;
    UNICODE_STRING symLink;
    UNICODE_STRING targetName;
    OBJECT_ATTRIBUTES objAttr;
    PDEVICE_OBJECT targetDev;

    UNREFERENCED_PARAMETER(RegistryPath);

    RtlInitUnicodeString(&deviceName, DEVICE_NAME);
    RtlInitUnicodeString(&symLink, SYM_LINK_NAME);
    RtlInitUnicodeString(&targetName, TARGET_NAME);

    /* Create our own device object */
    status = IoCreateDevice(
        DriverObject,
        0,
        &deviceName,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &g_pDeviceObject);
    if (!NT_SUCCESS(status)) return status;

    status = IoCreateSymbolicLink(&symLink, &deviceName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_pDeviceObject);
        return status;
    }

    /* Dispatch table (pass-through filter behaviour) */
    DriverObject->MajorFunction[IRP_MJ_CREATE]         = FilterDispatch;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = FilterDispatch;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP]        = FilterDispatch;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = FilterDispatch;
    DriverObject->DriverUnload                         = DriverUnload;

    /* Attach as pass-through filter above the CSTLabActive device.
     * Best-effort: the driver remains fully functional without it. */
    status = ObReferenceObjectByName(
        &targetName,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        NULL,
        0,
        *IoDeviceObjectType,
        KernelMode,
        NULL,
        &g_pTargetObject);
    if (NT_SUCCESS(status)) {
        targetDev = (PDEVICE_OBJECT)g_pTargetObject;
        g_nextDevice = IoAttachDeviceToDeviceStack(g_pDeviceObject, targetDev);
        if (g_nextDevice != NULL) {
            /* Match buffering strategy of the target */
            g_pDeviceObject->Flags |=
                (targetDev->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO));
        } else {
            ObDereferenceObject(g_pTargetObject);
            g_pTargetObject = NULL;
        }
    }

    /* Driver initialisation complete -- allow attachment/open */
    g_pDeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

    /* Register process creation callback */
    status = PsSetCreateProcessNotifyRoutine(FilterProcessNotify, FALSE);
    if (NT_SUCCESS(status)) {
        g_pCallbackHandle = (PVOID)1; /* marker */
    }

    /* Create system thread (thread-to-module teaching evidence) */
    InitializeObjectAttributes(&objAttr, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    status = PsCreateSystemThread(
        &g_hSystemThread,
        GENERIC_ALL,
        &objAttr,
        NULL,
        NULL,
        FilterSystemThread,
        NULL);
    if (NT_SUCCESS(status)) {
        ObReferenceObjectByHandle(
            g_hSystemThread,
            THREAD_ALL_ACCESS,
            *PsThreadType,
            KernelMode,
            (PVOID*)&g_pSystemThread,
            NULL);
        ZwClose(g_hSystemThread);
    }

    /* LAST STEP: detach our loader entry from the linked module list.
     * Image stays resident and operational; this only manipulates the
     * list linkage (the classic module-list concealment technique). */
    UnlinkFromModuleList(DriverObject);

    return STATUS_SUCCESS;
}
