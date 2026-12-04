/*
 * cstlabactive.c - CSTLabActive.sys
 * Active teaching driver for CST3510 Week 12.
 * Remains loaded at capture time. Demonstrates:
 *   - Driver object / device object
 *   - IRP dispatch table
 *   - Process creation callback (PsSetCreateProcessNotifyRoutine)
 *   - KTIMER + DPC (periodic)
 *   - System thread
 *   - Clean unload path
 *
 * Build: WDK 7.1.0, Windows 7 x86 Free Build Environment
 * NOTE: WDK 7.1.0 uses a C89-only compiler. No C99 features
 *       (compound literals, designated initializers, mid-block
 *       declarations) are used anywhere in this file.
 */

#include <ntddk.h>

#define DEVICE_NAME     L"\\Device\\CSTLabActive"
#define SYM_LINK_NAME   L"\\DosDevices\\CSTLabActive"
#define POOL_TAG        'tLSC'   /* "CSLt" reversed for pool tagging */

/* Driver global state */
static PDEVICE_OBJECT   g_pDeviceObject = NULL;
static PVOID            g_pCallbackHandle = NULL;
static KTIMER           g_Timer;
static KDPC             g_Dpc;
static HANDLE           g_hSystemThread = NULL;
static PETHREAD         g_pSystemThread = NULL;
static LONG             g_Counter = 0;
static BOOLEAN          g_bThreadRunning = FALSE;

/* ---------------------------------------------------------------------------
 * Process notify callback (harmless -- just counts)
 * ------------------------------------------------------------------------- */
static VOID NTAPI ProcessNotifyCallback(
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
 * DPC routine (harmless -- triggered by timer)
 * ------------------------------------------------------------------------- */
static VOID NTAPI TimerDpcRoutine(
    IN PKDPC Dpc,
    IN PVOID DeferredContext,
    IN PVOID SystemArgument1,
    IN PVOID SystemArgument2)
{
    UNREFERENCED_PARAMETER(Dpc);
    UNREFERENCED_PARAMETER(DeferredContext);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);
    /* Harmless periodic tick */
    InterlockedIncrement(&g_Counter);
}

/* ---------------------------------------------------------------------------
 * System thread (harmless -- increments counter and sleeps)
 * ------------------------------------------------------------------------- */
static VOID SystemThreadRoutine(IN PVOID Context)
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
 * IRP dispatch handlers
 * ------------------------------------------------------------------------- */
static NTSTATUS DispatchCreate(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchClose(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchDeviceControl(IN PDEVICE_OBJECT DeviceObject, IN PIRP Irp)
{
    PIO_STACK_LOCATION stack;
    NTSTATUS status;
    ULONG_PTR info;

    UNREFERENCED_PARAMETER(DeviceObject);

    stack = IoGetCurrentIrpStackLocation(Irp);
    status = STATUS_SUCCESS;
    info = 0;

    switch (stack->Parameters.DeviceIoControl.IoControlCode) {
    case CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS):
        /* Harmless IOCTL -- return the counter value */
        if (stack->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(LONG)) {
            *(PLONG)Irp->AssociatedIrp.SystemBuffer = g_Counter;
            info = sizeof(LONG);
        }
        break;
    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

/* ---------------------------------------------------------------------------
 * DriverUnload -- clean up everything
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

    /* Cancel timer */
    KeCancelTimer(&g_Timer);

    /* Unregister callback */
    if (g_pCallbackHandle) {
        PsSetCreateProcessNotifyRoutine(ProcessNotifyCallback, TRUE);
        g_pCallbackHandle = NULL;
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
    OBJECT_ATTRIBUTES objAttr;
    LARGE_INTEGER dueTime;

    UNREFERENCED_PARAMETER(RegistryPath);

    RtlInitUnicodeString(&deviceName, DEVICE_NAME);
    RtlInitUnicodeString(&symLink, SYM_LINK_NAME);

    /* Create device object */
    status = IoCreateDevice(
        DriverObject,
        0,
        &deviceName,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &g_pDeviceObject);
    if (!NT_SUCCESS(status)) return status;

    /* Create symbolic link */
    status = IoCreateSymbolicLink(&symLink, &deviceName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_pDeviceObject);
        return status;
    }

    /* Set up dispatch table */
    DriverObject->MajorFunction[IRP_MJ_CREATE]         = DispatchCreate;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = DispatchClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchDeviceControl;
    DriverObject->DriverUnload                         = DriverUnload;

    /* Register process creation callback */
    status = PsSetCreateProcessNotifyRoutine(ProcessNotifyCallback, FALSE);
    if (NT_SUCCESS(status)) {
        g_pCallbackHandle = (PVOID)1; /* marker */
    }

    /* Initialize and start periodic timer (5-second interval) */
    KeInitializeTimer(&g_Timer);
    KeInitializeDpc(&g_Dpc, TimerDpcRoutine, NULL);
    dueTime.QuadPart = -50000000;   /* 5 seconds, negative = relative time */
    KeSetTimerEx(&g_Timer, dueTime, 5000, &g_Dpc);

    /* Create system thread */
    InitializeObjectAttributes(&objAttr, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    status = PsCreateSystemThread(
        &g_hSystemThread,
        GENERIC_ALL,
        &objAttr,
        NULL,
        NULL,
        SystemThreadRoutine,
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

    return STATUS_SUCCESS;
}
