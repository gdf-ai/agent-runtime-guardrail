/*
 * AIProtect WFP Callout Driver
 * Intercepts outbound TCP connections for monitored PIDs using WFP.
 * Pends the connection and waits for a user-mode verdict from Bedrock AI.
 *
 * Registers at FWPM_LAYER_ALE_AUTH_CONNECT_V4 and V6.
 */

#include "aiprotect_net.h"

/* ---- Globals ---- */

PDEVICE_OBJECT          g_DeviceObject = NULL;
HANDLE                  g_EngineHandle = NULL;
UINT32                  g_CalloutIdV4 = 0;
UINT32                  g_CalloutIdV6 = 0;
AIP_PID_LIST            g_PidList;
AIP_NET_PENDING_TABLE   g_PendingTable;
AIP_NET_EVENT_QUEUE     g_EventQueue;
volatile LONGLONG       g_NextRequestId = 0;

static UINT64 g_FilterIdV4 = 0;
static UINT64 g_FilterIdV6 = 0;
static BOOLEAN g_CalloutsRegistered = FALSE;
static BOOLEAN g_EngineOpened = FALSE;

/* ---- Forward declarations (callout.c) ---- */

VOID NTAPI AipClassifyConnect(
    const FWPS_INCOMING_VALUES0*, const FWPS_INCOMING_METADATA_VALUES0*,
    VOID*, const void*, const FWPS_FILTER3*, UINT64, FWPS_CLASSIFY_OUT0*);
VOID NTAPI AipClassifyConnectV6(
    const FWPS_INCOMING_VALUES0*, const FWPS_INCOMING_METADATA_VALUES0*,
    VOID*, const void*, const FWPS_FILTER3*, UINT64, FWPS_CLASSIFY_OUT0*);
NTSTATUS NTAPI AipNotifyConnect(
    FWPS_CALLOUT_NOTIFY_TYPE, const GUID*, FWPS_FILTER3*);

/* ---- WFP registration helpers ---- */

static NTSTATUS AipRegisterCallouts(PDEVICE_OBJECT DeviceObject)
{
    NTSTATUS status;

    /* Register V4 callout */
    FWPS_CALLOUT3 sCalloutV4 = { 0 };
    sCalloutV4.calloutKey = AIP_CALLOUT_V4_GUID;
    sCalloutV4.classifyFn = (FWPS_CALLOUT_CLASSIFY_FN3)AipClassifyConnect;
    sCalloutV4.notifyFn = (FWPS_CALLOUT_NOTIFY_FN3)AipNotifyConnect;

    status = FwpsCalloutRegister3(DeviceObject, &sCalloutV4, &g_CalloutIdV4);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[AiProtect-Net] FwpsCalloutRegister3 V4 failed: 0x%08X\n", status);
        return status;
    }

    /* Register V6 callout */
    FWPS_CALLOUT3 sCalloutV6 = { 0 };
    sCalloutV6.calloutKey = AIP_CALLOUT_V6_GUID;
    sCalloutV6.classifyFn = (FWPS_CALLOUT_CLASSIFY_FN3)AipClassifyConnectV6;
    sCalloutV6.notifyFn = (FWPS_CALLOUT_NOTIFY_FN3)AipNotifyConnect;

    status = FwpsCalloutRegister3(DeviceObject, &sCalloutV6, &g_CalloutIdV6);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[AiProtect-Net] FwpsCalloutRegister3 V6 failed: 0x%08X\n", status);
        FwpsCalloutUnregisterById0(g_CalloutIdV4);
        return status;
    }

    g_CalloutsRegistered = TRUE;
    return STATUS_SUCCESS;
}

static NTSTATUS AipAddWfpObjects(void)
{
    NTSTATUS status;

    /* Open BFE engine */
    status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_DEFAULT, NULL, NULL, &g_EngineHandle);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[AiProtect-Net] FwpmEngineOpen0 failed: 0x%08X\n", status);
        return status;
    }
    g_EngineOpened = TRUE;

    /* Add sublayer */
    FWPM_SUBLAYER0 sublayer = { 0 };
    sublayer.subLayerKey = AIP_SUBLAYER_GUID;
    sublayer.displayData.name = L"AiProtect Network Monitor";
    sublayer.displayData.description = L"AI session egress monitoring";
    sublayer.weight = 0xFFFF;

    status = FwpmSubLayerAdd0(g_EngineHandle, &sublayer, NULL);
    if (!NT_SUCCESS(status) && status != STATUS_FWP_ALREADY_EXISTS) {
        DbgPrint("[AiProtect-Net] FwpmSubLayerAdd0 failed: 0x%08X\n", status);
        return status;
    }

    /* Add V4 callout object to WFP */
    FWPM_CALLOUT0 mCalloutV4 = { 0 };
    mCalloutV4.calloutKey = AIP_CALLOUT_V4_GUID;
    mCalloutV4.displayData.name = L"AiProtect Connect V4";
    mCalloutV4.applicableLayer = FWPM_LAYER_ALE_AUTH_CONNECT_V4;

    status = FwpmCalloutAdd0(g_EngineHandle, &mCalloutV4, NULL, NULL);
    if (!NT_SUCCESS(status) && status != STATUS_FWP_ALREADY_EXISTS) {
        DbgPrint("[AiProtect-Net] FwpmCalloutAdd0 V4 failed: 0x%08X\n", status);
        return status;
    }

    /* Add V6 callout object */
    FWPM_CALLOUT0 mCalloutV6 = { 0 };
    mCalloutV6.calloutKey = AIP_CALLOUT_V6_GUID;
    mCalloutV6.displayData.name = L"AiProtect Connect V6";
    mCalloutV6.applicableLayer = FWPM_LAYER_ALE_AUTH_CONNECT_V6;

    status = FwpmCalloutAdd0(g_EngineHandle, &mCalloutV6, NULL, NULL);
    if (!NT_SUCCESS(status) && status != STATUS_FWP_ALREADY_EXISTS) {
        DbgPrint("[AiProtect-Net] FwpmCalloutAdd0 V6 failed: 0x%08X\n", status);
        return status;
    }

    /* Add V4 filter */
    FWPM_FILTER0 filterV4 = { 0 };
    filterV4.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    filterV4.displayData.name = L"AiProtect Filter V4";
    filterV4.action.type = FWP_ACTION_CALLOUT_TERMINATING;
    filterV4.action.calloutKey = AIP_CALLOUT_V4_GUID;
    filterV4.subLayerKey = AIP_SUBLAYER_GUID;
    filterV4.weight.type = FWP_UINT8;
    filterV4.weight.uint8 = 0x0F;

    status = FwpmFilterAdd0(g_EngineHandle, &filterV4, NULL, &g_FilterIdV4);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[AiProtect-Net] FwpmFilterAdd0 V4 failed: 0x%08X\n", status);
        return status;
    }

    /* Add V6 filter */
    FWPM_FILTER0 filterV6 = { 0 };
    filterV6.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
    filterV6.displayData.name = L"AiProtect Filter V6";
    filterV6.action.type = FWP_ACTION_CALLOUT_TERMINATING;
    filterV6.action.calloutKey = AIP_CALLOUT_V6_GUID;
    filterV6.subLayerKey = AIP_SUBLAYER_GUID;
    filterV6.weight.type = FWP_UINT8;
    filterV6.weight.uint8 = 0x0F;

    status = FwpmFilterAdd0(g_EngineHandle, &filterV6, NULL, &g_FilterIdV6);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[AiProtect-Net] FwpmFilterAdd0 V6 failed: 0x%08X\n", status);
        return status;
    }

    DbgPrint("[AiProtect-Net] WFP objects registered\n");
    return STATUS_SUCCESS;
}

/* ---- Unload ---- */

VOID AipNetUnload(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);

    DbgPrint("[AiProtect-Net] Unloading...\n");

    /* Remove WFP filters and objects */
    if (g_EngineHandle) {
        if (g_FilterIdV4) FwpmFilterDeleteById0(g_EngineHandle, g_FilterIdV4);
        if (g_FilterIdV6) FwpmFilterDeleteById0(g_EngineHandle, g_FilterIdV6);
        FwpmSubLayerDeleteByKey0(g_EngineHandle, &AIP_SUBLAYER_GUID);
        FwpmCalloutDeleteByKey0(g_EngineHandle, &AIP_CALLOUT_V4_GUID);
        FwpmCalloutDeleteByKey0(g_EngineHandle, &AIP_CALLOUT_V6_GUID);
    }

    /* Unregister callouts */
    if (g_CalloutsRegistered) {
        FwpsCalloutUnregisterById0(g_CalloutIdV4);
        FwpsCalloutUnregisterById0(g_CalloutIdV6);
    }

    /* Close engine */
    if (g_EngineOpened && g_EngineHandle) {
        FwpmEngineClose0(g_EngineHandle);
        g_EngineHandle = NULL;
    }

    /* Cancel any pending GET_EVENT IRP */
    {
        KIRQL oldIrql;
        PIRP irp = NULL;
        KeAcquireSpinLock(&g_NetPendingIrpLock, &oldIrql);
        irp = g_NetPendingGetEventIrp;
        g_NetPendingGetEventIrp = NULL;
        KeReleaseSpinLock(&g_NetPendingIrpLock, oldIrql);
        if (irp && IoSetCancelRoutine(irp, NULL) != NULL) {
            irp->IoStatus.Status = STATUS_CANCELLED;
            irp->IoStatus.Information = 0;
            IoCompleteRequest(irp, IO_NO_INCREMENT);
        }
    }

    /* Drain pending requests */
    AipNetPendingDrainAll(&g_PendingTable);

    LARGE_INTEGER delay;
    delay.QuadPart = -10000000LL;
    KeDelayExecutionThread(KernelMode, FALSE, &delay);

    /* Delete device */
    UNICODE_STRING symlinkName = RTL_CONSTANT_STRING(AIP_NET_SYMLINK_NAME);
    IoDeleteSymbolicLink(&symlinkName);
    if (g_DeviceObject) IoDeleteDevice(g_DeviceObject);

    DbgPrint("[AiProtect-Net] Unloaded.\n");
}

/* ---- Driver entry ---- */

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    NTSTATUS status;
    UNICODE_STRING devName = RTL_CONSTANT_STRING(AIP_NET_DEVICE_NAME);
    UNICODE_STRING symlinkName = RTL_CONSTANT_STRING(AIP_NET_SYMLINK_NAME);

    DbgPrint("[AiProtect-Net] Loading...\n");

    AipPidListInit(&g_PidList);
    AipNetPendingInit(&g_PendingTable);
    AipNetEventQueueInit(&g_EventQueue);
    KeInitializeSpinLock(&g_NetPendingIrpLock);

    /* Create device */
    status = IoCreateDevice(DriverObject, 0, &devName, FILE_DEVICE_NETWORK, 0, FALSE, &g_DeviceObject);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[AiProtect-Net] IoCreateDevice failed: 0x%08X\n", status);
        return status;
    }

    status = IoCreateSymbolicLink(&symlinkName, &devName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_DeviceObject);
        return status;
    }

    /* Register WFP callouts */
    status = AipRegisterCallouts(g_DeviceObject);
    if (!NT_SUCCESS(status)) {
        IoDeleteSymbolicLink(&symlinkName);
        IoDeleteDevice(g_DeviceObject);
        return status;
    }

    /* Add WFP management objects */
    status = AipAddWfpObjects();
    if (!NT_SUCCESS(status)) {
        FwpsCalloutUnregisterById0(g_CalloutIdV4);
        FwpsCalloutUnregisterById0(g_CalloutIdV6);
        IoDeleteSymbolicLink(&symlinkName);
        IoDeleteDevice(g_DeviceObject);
        return status;
    }

    /* IRP dispatch */
    DriverObject->MajorFunction[IRP_MJ_CREATE] = AipNetDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = AipNetDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = AipNetDispatchIoctl;
    DriverObject->DriverUnload = AipNetUnload;

    DbgPrint("[AiProtect-Net] Loaded.\n");
    return STATUS_SUCCESS;
}
