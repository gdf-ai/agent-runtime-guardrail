/*
 * AIProtect WFP Driver - Device I/O, IOCTL dispatch, event queue, pending table
 */

#include "aiprotect_net.h"

/* ---- Pending GET_EVENT IRP ---- */

PIRP       g_NetPendingGetEventIrp = NULL;
KSPIN_LOCK g_NetPendingIrpLock;

VOID AipNetCancelGetEventIrp(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    IoReleaseCancelSpinLock(Irp->CancelIrql);

    KIRQL oldIrql;
    KeAcquireSpinLock(&g_NetPendingIrpLock, &oldIrql);
    if (g_NetPendingGetEventIrp == Irp)
        g_NetPendingGetEventIrp = NULL;
    KeReleaseSpinLock(&g_NetPendingIrpLock, oldIrql);

    Irp->IoStatus.Status = STATUS_CANCELLED;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
}

/* ---- Event Queue ---- */

VOID AipNetEventQueueInit(AIP_NET_EVENT_QUEUE* Queue)
{
    KeInitializeSpinLock(&Queue->Lock);
    KeInitializeEvent(&Queue->DataAvailable, SynchronizationEvent, FALSE);
    Queue->Head = 0;
    Queue->Tail = 0;
    Queue->Count = 0;
}

BOOLEAN AipNetEventQueuePush(AIP_NET_EVENT_QUEUE* Queue, const AIP_NET_EVENT* Event)
{
    KIRQL oldIrql;

    /* If there's a pending GET_EVENT IRP, complete it directly */
    KeAcquireSpinLock(&g_NetPendingIrpLock, &oldIrql);
    PIRP irp = g_NetPendingGetEventIrp;
    g_NetPendingGetEventIrp = NULL;
    KeReleaseSpinLock(&g_NetPendingIrpLock, oldIrql);

    if (irp && IoSetCancelRoutine(irp, NULL) != NULL) {
        PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(irp);
        ULONG outputLen = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
        if (outputLen >= sizeof(AIP_NET_EVENT)) {
            RtlCopyMemory(irp->AssociatedIrp.SystemBuffer, Event, sizeof(AIP_NET_EVENT));
            irp->IoStatus.Status = STATUS_SUCCESS;
            irp->IoStatus.Information = sizeof(AIP_NET_EVENT);
        } else {
            irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
            irp->IoStatus.Information = 0;
        }
        IoCompleteRequest(irp, IO_NO_INCREMENT);
        return TRUE;
    }

    /* No pending IRP — queue */
    BOOLEAN result = FALSE;
    KeAcquireSpinLock(&Queue->Lock, &oldIrql);
    if (Queue->Count < AIP_NET_EVENT_QUEUE_SIZE) {
        RtlCopyMemory(&Queue->Events[Queue->Tail], Event, sizeof(AIP_NET_EVENT));
        Queue->Tail = (Queue->Tail + 1) % AIP_NET_EVENT_QUEUE_SIZE;
        Queue->Count++;
        result = TRUE;
    }
    KeReleaseSpinLock(&Queue->Lock, oldIrql);
    if (result) KeSetEvent(&Queue->DataAvailable, IO_NO_INCREMENT, FALSE);
    return result;
}

BOOLEAN AipNetEventQueuePop(AIP_NET_EVENT_QUEUE* Queue, AIP_NET_EVENT* Event)
{
    KIRQL oldIrql;
    BOOLEAN result = FALSE;
    KeAcquireSpinLock(&Queue->Lock, &oldIrql);
    if (Queue->Count > 0) {
        RtlCopyMemory(Event, &Queue->Events[Queue->Head], sizeof(AIP_NET_EVENT));
        Queue->Head = (Queue->Head + 1) % AIP_NET_EVENT_QUEUE_SIZE;
        Queue->Count--;
        result = TRUE;
    }
    KeReleaseSpinLock(&Queue->Lock, oldIrql);
    return result;
}

/* ---- Pending Table ---- */

VOID AipNetPendingInit(AIP_NET_PENDING_TABLE* Table)
{
    KeInitializeSpinLock(&Table->Lock);
    InitializeListHead(&Table->Head);
    Table->Count = 0;
}

BOOLEAN AipNetPendingInsert(AIP_NET_PENDING_TABLE* Table, AIP_NET_PENDING* Req)
{
    KIRQL oldIrql;
    BOOLEAN result = FALSE;
    KeAcquireSpinLock(&Table->Lock, &oldIrql);
    if (Table->Count < AIP_MAX_PENDING_OPS) {
        InsertTailList(&Table->Head, &Req->ListEntry);
        Table->Count++;
        result = TRUE;
    }
    KeReleaseSpinLock(&Table->Lock, oldIrql);
    return result;
}

AIP_NET_PENDING* AipNetPendingFind(AIP_NET_PENDING_TABLE* Table, ULONGLONG RequestId)
{
    KIRQL oldIrql;
    AIP_NET_PENDING* found = NULL;
    KeAcquireSpinLock(&Table->Lock, &oldIrql);
    PLIST_ENTRY entry = Table->Head.Flink;
    while (entry != &Table->Head) {
        AIP_NET_PENDING* req = CONTAINING_RECORD(entry, AIP_NET_PENDING, ListEntry);
        if (req->RequestId == RequestId) { found = req; break; }
        entry = entry->Flink;
    }
    KeReleaseSpinLock(&Table->Lock, oldIrql);
    return found;
}

VOID AipNetPendingRemove(AIP_NET_PENDING_TABLE* Table, AIP_NET_PENDING* Req)
{
    KIRQL oldIrql;
    KeAcquireSpinLock(&Table->Lock, &oldIrql);
    RemoveEntryList(&Req->ListEntry);
    Table->Count--;
    KeReleaseSpinLock(&Table->Lock, oldIrql);
}

VOID AipNetPendingDrainAll(AIP_NET_PENDING_TABLE* Table)
{
    KIRQL oldIrql;
    KeAcquireSpinLock(&Table->Lock, &oldIrql);
    PLIST_ENTRY entry = Table->Head.Flink;
    while (entry != &Table->Head) {
        AIP_NET_PENDING* req = CONTAINING_RECORD(entry, AIP_NET_PENDING, ListEntry);
        req->Verdict = AipVerdictAllow;
        KeSetEvent(&req->CompletionEvent, IO_NO_INCREMENT, FALSE);
        entry = entry->Flink;
    }
    KeReleaseSpinLock(&Table->Lock, oldIrql);
}

/* ---- IOCTL Dispatch ---- */

NTSTATUS AipNetDispatchIoctl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_SUCCESS;
    ULONG bytesReturned = 0;
    PVOID inputBuffer = Irp->AssociatedIrp.SystemBuffer;
    PVOID outputBuffer = Irp->AssociatedIrp.SystemBuffer;
    ULONG inputLen = irpSp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outputLen = irpSp->Parameters.DeviceIoControl.OutputBufferLength;

    switch (irpSp->Parameters.DeviceIoControl.IoControlCode) {

    case IOCTL_AIP_ADD_PID:
        if (inputLen < sizeof(AIP_PID_MSG)) { status = STATUS_BUFFER_TOO_SMALL; break; }
        AipPidListAdd(&g_PidList, ((AIP_PID_MSG*)inputBuffer)->Pid);
        DbgPrint("[AiProtect-Net] Added PID: %u\n", ((AIP_PID_MSG*)inputBuffer)->Pid);
        break;

    case IOCTL_AIP_REMOVE_PID:
        if (inputLen < sizeof(AIP_PID_MSG)) { status = STATUS_BUFFER_TOO_SMALL; break; }
        AipPidListRemove(&g_PidList, ((AIP_PID_MSG*)inputBuffer)->Pid);
        break;

    case IOCTL_AIP_GET_EVENT:
        if (outputLen < sizeof(AIP_NET_EVENT)) { status = STATUS_BUFFER_TOO_SMALL; break; }
        {
            AIP_NET_EVENT evt;
            if (AipNetEventQueuePop(&g_EventQueue, &evt)) {
                RtlCopyMemory(outputBuffer, &evt, sizeof(AIP_NET_EVENT));
                bytesReturned = sizeof(AIP_NET_EVENT);
                status = STATUS_SUCCESS;
            } else {
                /* No data — pend the IRP */
                KIRQL oldIrql;
                IoMarkIrpPending(Irp);
                IoSetCancelRoutine(Irp, AipNetCancelGetEventIrp);

                KeAcquireSpinLock(&g_NetPendingIrpLock, &oldIrql);
                if (g_NetPendingGetEventIrp) {
                    PIRP oldIrp = g_NetPendingGetEventIrp;
                    g_NetPendingGetEventIrp = NULL;
                    KeReleaseSpinLock(&g_NetPendingIrpLock, oldIrql);
                    if (IoSetCancelRoutine(oldIrp, NULL) != NULL) {
                        oldIrp->IoStatus.Status = STATUS_CANCELLED;
                        oldIrp->IoStatus.Information = 0;
                        IoCompleteRequest(oldIrp, IO_NO_INCREMENT);
                    }
                    KeAcquireSpinLock(&g_NetPendingIrpLock, &oldIrql);
                }
                g_NetPendingGetEventIrp = Irp;
                KeReleaseSpinLock(&g_NetPendingIrpLock, oldIrql);
                return STATUS_PENDING;
            }
        }
        break;

    case IOCTL_AIP_SEND_VERDICT:
        if (inputLen < sizeof(AIP_VERDICT_MSG)) { status = STATUS_BUFFER_TOO_SMALL; break; }
        {
            AIP_VERDICT_MSG* msg = (AIP_VERDICT_MSG*)inputBuffer;
            AIP_NET_PENDING* req = AipNetPendingFind(&g_PendingTable, msg->RequestId);
            if (req) {
                req->Verdict = msg->Verdict;
                KeSetEvent(&req->CompletionEvent, IO_NO_INCREMENT, FALSE);
            } else {
                status = STATUS_NOT_FOUND;
            }
        }
        break;

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = bytesReturned;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

NTSTATUS AipNetDispatchCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}
