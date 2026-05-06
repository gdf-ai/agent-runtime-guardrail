/*
 * AIProtect Process Creation Driver
 * Intercepts process creation for monitored PIDs using PsSetCreateProcessNotifyRoutineEx.
 * Can block process creation pending a user-mode verdict from Bedrock AI.
 *
 * Communication: Device object + IOCTLs (inverted call pattern).
 * Default: fail-open with 5s timeout.
 */

#include "aiprotect_proc.h"

/* ---- Globals ---- */

PDEVICE_OBJECT      g_DeviceObject = NULL;
AIP_PID_LIST        g_PidList;
AIP_PENDING_TABLE   g_PendingTable;
AIP_EVENT_QUEUE     g_EventQueue;
volatile LONGLONG   g_NextRequestId = 0;
BOOLEAN             g_CallbackRegistered = FALSE;

/* ---- Forward declarations (from communication.c) ---- */

NTSTATUS AipProcDispatchIoctl(PDEVICE_OBJECT DeviceObject, PIRP Irp);
NTSTATUS AipProcDispatchCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp);

/* ---- Process creation callback ---- */

VOID AipCreateProcessNotifyEx(
    PEPROCESS Process,
    HANDLE ProcessId,
    PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    UNREFERENCED_PARAMETER(Process);

    /* NULL CreateInfo = process exit, skip */
    if (!CreateInfo)
        return;

    ULONG parentPid = HandleToULong(CreateInfo->ParentProcessId);
    ULONG childPid = HandleToULong(ProcessId);

    /* Only intercept if parent is a monitored PID */
    if (!AipPidListContains(&g_PidList, parentPid))
        return;

    DbgPrint("[AiProtect-Proc] Process creation: parent=%u child=%u image=%wZ\n",
             parentPid, childPid,
             CreateInfo->ImageFileName ? CreateInfo->ImageFileName : &(UNICODE_STRING)RTL_CONSTANT_STRING(L"<unknown>"));

    /* Auto-add the child to monitored PIDs (inherit monitoring) */
    AipPidListAdd(&g_PidList, childPid);

    /* Build event for user-mode */
    AIP_PROC_EVENT evt = { 0 };
    evt.RequestId = (ULONGLONG)InterlockedIncrement64(&g_NextRequestId);
    evt.ParentPid = parentPid;
    evt.ChildPid = childPid;

    if (CreateInfo->ImageFileName) {
        ULONG copyLen = min(CreateInfo->ImageFileName->Length, (AIP_MAX_PATH - 1) * sizeof(WCHAR));
        RtlCopyMemory(evt.ImageFileName, CreateInfo->ImageFileName->Buffer, copyLen);
    }

    if (CreateInfo->CommandLine) {
        ULONG copyLen = min(CreateInfo->CommandLine->Length, (AIP_MAX_CMDLINE - 1) * sizeof(WCHAR));
        RtlCopyMemory(evt.CommandLine, CreateInfo->CommandLine->Buffer, copyLen);
    }

    /* Allocate pending request */
    AIP_PENDING_REQUEST* pendReq = (AIP_PENDING_REQUEST*)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(AIP_PENDING_REQUEST), AIP_TAG_PEND);

    if (!pendReq) {
        /* Fail open on OOM */
        DbgPrint("[AiProtect-Proc] OOM allocating pending request, allowing\n");
        return;
    }

    pendReq->RequestId = evt.RequestId;
    pendReq->Verdict = AipVerdictAllow;  /* Default: fail-open */
    KeInitializeEvent(&pendReq->CompletionEvent, NotificationEvent, FALSE);

    /* Insert into pending table */
    if (!AipPendingTableInsert(&g_PendingTable, pendReq)) {
        /* Too many pending ops, fail open */
        DbgPrint("[AiProtect-Proc] Pending table full, allowing\n");
        ExFreePoolWithTag(pendReq, AIP_TAG_PEND);
        return;
    }

    /* Queue event for user-mode */
    if (!AipEventQueuePush(&g_EventQueue, &evt)) {
        /* Event queue full, fail open */
        DbgPrint("[AiProtect-Proc] Event queue full, allowing\n");
        AipPendingTableRemove(&g_PendingTable, pendReq);
        ExFreePoolWithTag(pendReq, AIP_TAG_PEND);
        return;
    }

    /* Wait for verdict with timeout */
    LARGE_INTEGER timeout;
    timeout.QuadPart = -((LONGLONG)AIP_VERDICT_TIMEOUT_MS * 10000);  /* Relative, 100ns units */

    NTSTATUS waitStatus = KeWaitForSingleObject(
        &pendReq->CompletionEvent,
        Executive,
        KernelMode,
        FALSE,
        &timeout);

    /* Apply verdict */
    AIP_VERDICT verdict = pendReq->Verdict;

    AipPendingTableRemove(&g_PendingTable, pendReq);
    ExFreePoolWithTag(pendReq, AIP_TAG_PEND);

    if (waitStatus == STATUS_TIMEOUT) {
        DbgPrint("[AiProtect-Proc] Verdict timeout for request %llu, allowing (fail-open)\n",
                 evt.RequestId);
        return;  /* Fail open */
    }

    if (verdict == AipVerdictBlock) {
        DbgPrint("[AiProtect-Proc] BLOCKING process creation: parent=%u child=%u\n",
                 parentPid, childPid);
        CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
    } else {
        DbgPrint("[AiProtect-Proc] Allowing process creation: parent=%u child=%u\n",
                 parentPid, childPid);
    }
}

/* ---- Driver unload ---- */

VOID AipProcUnload(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);

    DbgPrint("[AiProtect-Proc] Unloading...\n");

    /* Unregister process callback first */
    if (g_CallbackRegistered) {
        PsSetCreateProcessNotifyRoutineEx(AipCreateProcessNotifyEx, TRUE);
        g_CallbackRegistered = FALSE;
    }

    /* Signal all pending requests to allow (so they don't hang) */
    {
        KIRQL oldIrql;
        KeAcquireSpinLock(&g_PendingTable.Lock, &oldIrql);

        PLIST_ENTRY entry = g_PendingTable.Head.Flink;
        while (entry != &g_PendingTable.Head) {
            AIP_PENDING_REQUEST* req = CONTAINING_RECORD(entry, AIP_PENDING_REQUEST, ListEntry);
            req->Verdict = AipVerdictAllow;
            KeSetEvent(&req->CompletionEvent, IO_NO_INCREMENT, FALSE);
            entry = entry->Flink;
        }

        KeReleaseSpinLock(&g_PendingTable.Lock, oldIrql);
    }

    /* Cancel any pending GET_EVENT IRP */
    {
        KIRQL oldIrql;
        PIRP irp = NULL;
        KeAcquireSpinLock(&g_PendingIrpLock, &oldIrql);
        irp = g_PendingGetEventIrp;
        g_PendingGetEventIrp = NULL;
        KeReleaseSpinLock(&g_PendingIrpLock, oldIrql);
        if (irp && IoSetCancelRoutine(irp, NULL) != NULL) {
            irp->IoStatus.Status = STATUS_CANCELLED;
            irp->IoStatus.Information = 0;
            IoCompleteRequest(irp, IO_NO_INCREMENT);
        }
    }

    /* Brief delay to let in-flight callbacks drain */
    LARGE_INTEGER delay;
    delay.QuadPart = -10000000LL;  /* 1 second */
    KeDelayExecutionThread(KernelMode, FALSE, &delay);

    /* Delete device */
    UNICODE_STRING symlinkName = RTL_CONSTANT_STRING(AIP_PROC_SYMLINK_NAME);
    IoDeleteSymbolicLink(&symlinkName);

    if (g_DeviceObject) {
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
    }

    DbgPrint("[AiProtect-Proc] Unloaded.\n");
}

/* ---- Driver entry ---- */

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    NTSTATUS status;
    UNICODE_STRING devName = RTL_CONSTANT_STRING(AIP_PROC_DEVICE_NAME);
    UNICODE_STRING symlinkName = RTL_CONSTANT_STRING(AIP_PROC_SYMLINK_NAME);

    DbgPrint("[AiProtect-Proc] Loading...\n");

    /* Initialize data structures */
    AipPidListInit(&g_PidList);
    AipPendingTableInit(&g_PendingTable);
    AipEventQueueInit(&g_EventQueue);
    KeInitializeSpinLock(&g_PendingIrpLock);

    /* Create device object */
    status = IoCreateDevice(
        DriverObject,
        0,
        &devName,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &g_DeviceObject);

    if (!NT_SUCCESS(status)) {
        DbgPrint("[AiProtect-Proc] IoCreateDevice failed: 0x%08X\n", status);
        return status;
    }

    /* Create symbolic link for user-mode access */
    status = IoCreateSymbolicLink(&symlinkName, &devName);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[AiProtect-Proc] IoCreateSymbolicLink failed: 0x%08X\n", status);
        IoDeleteDevice(g_DeviceObject);
        return status;
    }

    /* Set up IRP dispatch */
    DriverObject->MajorFunction[IRP_MJ_CREATE] = AipProcDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = AipProcDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = AipProcDispatchIoctl;
    DriverObject->DriverUnload = AipProcUnload;

    /* Register process creation callback */
    status = PsSetCreateProcessNotifyRoutineEx(AipCreateProcessNotifyEx, FALSE);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[AiProtect-Proc] PsSetCreateProcessNotifyRoutineEx failed: 0x%08X\n", status);
        IoDeleteSymbolicLink(&symlinkName);
        IoDeleteDevice(g_DeviceObject);
        return status;
    }
    g_CallbackRegistered = TRUE;

    DbgPrint("[AiProtect-Proc] Loaded. Device: %wZ\n", &devName);
    return STATUS_SUCCESS;
}
