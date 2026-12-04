/*
 * cstlabcycle.c - CSTLabCycle.sys
 * Lifecycle teaching driver for CST3510 Week 12.
 * Loaded, exercised, then unloaded before capture.
 * Demonstrates:
 *   - Driver load/unload lifecycle
 *   - Appears in unloadedmodules
 *   - May leave residual modscan evidence
 *   - Simple device creation and cleanup
 *
 * Build: WDK 7.1.0, Windows 7 x86 Free Build Environment
 */

#include <ntddk.h>

#define DEVICE_NAME     L"\\Device\\CSTLabCycle"
#define SYM_LINK_NAME   L"\\DosDevices\\CSTLabCycle"
#define POOL_TAG        'yLSC'

static PDEVICE_OBJECT g_pDeviceObject = NULL;

// ---------------------------------------------------------------------------
// IRP dispatch (minimal)
// ---------------------------------------------------------------------------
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

// ---------------------------------------------------------------------------
// DriverUnload
// ---------------------------------------------------------------------------
static VOID DriverUnload(IN PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING symLink;
    RtlInitUnicodeString(&symLink, SYM_LINK_NAME);
    IoDeleteSymbolicLink(&symLink);
    if (g_pDeviceObject) {
        IoDeleteDevice(g_pDeviceObject);
        g_pDeviceObject = NULL;
    }
    UNREFERENCED_PARAMETER(DriverObject);
}

// ---------------------------------------------------------------------------
// DriverEntry
// ---------------------------------------------------------------------------
NTSTATUS DriverEntry(IN PDRIVER_OBJECT DriverObject, IN PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING deviceName, symLink;

    UNREFERENCED_PARAMETER(RegistryPath);

    RtlInitUnicodeString(&deviceName, DEVICE_NAME);
    RtlInitUnicodeString(&symLink, SYM_LINK_NAME);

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

    DriverObject->MajorFunction[IRP_MJ_CREATE] = DispatchCreate;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]  = DispatchClose;
    DriverObject->DriverUnload                 = DriverUnload;

    return STATUS_SUCCESS;
}
