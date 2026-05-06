/*
 * AIProtect Process Driver - Device I/O and IOCTL dispatch
 * Handles communication between kernel and user-mode bridge.
 */

#include "aiprotect_proc.h"

/* ---- Pending GET_EVENT IRP support ---- */

PIRP       g_PendingGetEventIrp = NULL;
KSPIN_LOCK g_PendingIrpLock;

VOID AipCancelGetEventIrp(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    IoReleaseCancelSpinLock(Irp->CancelIrql);

    KIRQL oldIrql;
    KeAcquireSpinLock(&g_PendingIrpLock, &oldIrql);
    if (g_PendingGetEventIrp == Irp)
        g_PendingGetEventIrp = NULL;
    KeReleaseSpinLock(&g_PendingIrpLock, oldIrql);

    Irp->IoStatus.Status = STATUS_CANCELLED;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
}

VOID AipCompleteGetEventIrp(const AIP_PROC_EVENT* Event)
{
    KIRQL oldIrql;
    PIRP irp = NULL;

    KeAcquireSpinLock(&g_PendingIrpLock, &oldIrql);
    irp = g_PendingGetEventIrp;
    g_PendingGetEventIrp = NULL;
    KeReleaseSpinLock(&g_PendingIrpLock, oldIrql);

    if (irp) {
        /* Clear cancel routine before completing */
        if (IoSetCancelRoutine(irp, NULL) != NULL) {
            PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(irp);
            ULONG outputLen = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
            if (outputLen >= sizeof(AIP_PROC_EVENT)) {
                RtlCopyMemory(irp->AssociatedIrp.SystemBuffer, Event, sizeof(AIP_PROC_EVENT));
                irp->IoStatus.Status = STATUS_SUCCESS;
                irp->IoStatus.Information = sizeof(AIP_PROC_EVENT);
            } else {
                irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
                irp->IoStatus.Information = 0;
            }
            IoCompleteRequest(irp, IO_NO_INCREMENT);
        }
        /* else: cancel routine already ran, don't complete again */
    }
}

/* ---- Event Queue Implementation ---- */

VOID AipEventQueueInit(AIP_EVENT_QUEUE* Queue)
{
    KeInitializeSpinLock(&Queue->Lock);
    KeInitializeEvent(&Queue->DataAvailable, SynchronizationEvent, FALSE);
    Queue->Head = 0;
    Queue->Tail = 0;
    Queue->Count = 0;
}

BOOLEAN AipEventQueuePush(AIP_EVENT_QUEUE* Queue, const AIP_PROC_EVENT* Event)
{
    KIRQL oldIrql;

    /* If there's a pending GET_EVENT IRP, complete it directly */
    KeAcquireSpinLock(&g_PendingIrpLock, &oldIrql);
    PIRP irp = g_PendingGetEventIrp;
    g_PendingGetEventIrp = NULL;
    KeReleaseSpinLock(&g_PendingIrpLock, oldIrql);

    if (irp && IoSetCancelRoutine(irp, NULL) != NULL) {
        PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(irp);
        ULONG outputLen = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
        if (outputLen >= sizeof(AIP_PROC_EVENT)) {
            RtlCopyMemory(irp->AssociatedIrp.SystemBuffer, Event, sizeof(AIP_PROC_EVENT));
            irp->IoStatus.Status = STATUS_SUCCESS;
            irp->IoStatus.Information = sizeof(AIP_PROC_EVENT);
        } else {
            irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
            irp->IoStatus.Information = 0;
        }
        IoCompleteRequest(irp, IO_NO_INCREMENT);
        return TRUE;  /* Delivered directly, no need to queue */
    }

    /* No pending IRP — queue the event for later retrieval */
    BOOLEAN result = FALSE;
    KeAcquireSpinLock(&Queue->Lock, &oldIrql);

    if (Queue->Count < AIP_EVENT_QUEUE_SIZE) {
        RtlCopyMemory(&Queue->Events[Queue->Tail], Event, sizeof(AIP_PROC_EVENT));
        Queue->Tail = (Queue->Tail + 1) % AIP_EVENT_QUEUE_SIZE;
        Queue->Count++;
        result = TRUE;
    }

    KeReleaseSpinLock(&Queue->Lock, oldIrql);

    if (result) {
        KeSetEvent(&Queue->DataAvailable, IO_NO_INCREMENT, FALSE);
    }

    return result;
}

BOOLEAN AipEventQueuePop(AIP_EVENT_QUEUE* Queue, AIP_PROC_EVENT* Event)
{
    KIRQL oldIrql;
    BOOLEAN result = FALSE;

    KeAcquireSpinLock(&Queue->Lock, &oldIrql);

    if (Queue->Count > 0) {
        RtlCopyMemory(Event, &Queue->Events[Queue->Head], sizeof(AIP_PROC_EVENT));
        Queue->Head = (Queue->Head + 1) % AIP_EVENT_QUEUE_SIZE;
        Queue->Count--;
        result = TRUE;
    }

    KeReleaseSpinLock(&Queue->Lock, oldIrql);
    return result;
}

/* ---- Pending Table Implementation ---- */

VOID AipPendingTableInit(AIP_PENDING_TABLE* Table)
{
    KeInitializeSpinLock(&Table->Lock);
    InitializeListHead(&Table->Head);
    Table->Count = 0;
}

BOOLEAN AipPendingTableInsert(AIP_PENDING_TABLE* Table, AIP_PENDING_REQUEST* Request)
{
    KIRQL oldIrql;
    BOOLEAN result = FALSE;

    KeAcquireSpinLock(&Table->Lock, &oldIrql);

    if (Table->Count < AIP_MAX_PENDING_OPS) {
        InsertTailList(&Table->Head, &Request->ListEntry);
        Table->Count++;
        result = TRUE;
    }

    KeReleaseSpinLock(&Table->Lock, oldIrql);
    return result;
}

AIP_PENDING_REQUEST* AipPendingTableFind(AIP_PENDING_TABLE* Table, ULONGLONG RequestId)
{
    KIRQL oldIrql;
    AIP_PENDING_REQUEST* found = NULL;

    KeAcquireSpinLock(&Table->Lock, &oldIrql);

    PLIST_ENTRY entry = Table->Head.Flink;
    while (entry != &Table->Head) {
        AIP_PENDING_REQUEST* req = CONTAINING_RECORD(entry, AIP_PENDING_REQUEST, ListEntry);
        if (req->RequestId == RequestId) {
            found = req;
            break;
        }
        entry = entry->Flink;
    }

    KeReleaseSpinLock(&Table->Lock, oldIrql);
    return found;
}

VOID AipPendingTableRemove(AIP_PENDING_TABLE* Table, AIP_PENDING_REQUEST* Request)
{
    KIRQL oldIrql;

    KeAcquireSpinLock(&Table->Lock, &oldIrql);
    RemoveEntryList(&Request->ListEntry);
    Table->Count--;
    KeReleaseSpinLock(&Table->Lock, oldIrql);
}

/* ---- IOCTL Dispatch ---- */

NTSTATUS AipProcDispatchIoctl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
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
        if (inputLen < sizeof(AIP_PID_MSG)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        {
            AIP_PID_MSG* msg = (AIP_PID_MSG*)inputBuffer;
            if (!AipPidListAdd(&g_PidList, msg->Pid)) {
                status = STATUS_INSUFFICIENT_RESOURCES;
            }
            DbgPrint("[AiProtect-Proc] Added monitored PID: %u\n", msg->Pid);
        }
        break;

    case IOCTL_AIP_REMOVE_PID:
        if (inputLen < sizeof(AIP_PID_MSG)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        {
            AIP_PID_MSG* msg = (AIP_PID_MSG*)inputBuffer;
            AipPidListRemove(&g_PidList, msg->Pid);
            DbgPrint("[AiProtect-Proc] Removed monitored PID: %u\n", msg->Pid);
        }
        break;

    case IOCTL_AIP_GET_EVENT:
        /*
         * Async pattern: if data is available, return it immediately.
         * Otherwise, pend the IRP and complete it later when data arrives.
         */
        if (outputLen < sizeof(AIP_PROC_EVENT)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        {
            AIP_PROC_EVENT evt;
            if (AipEventQueuePop(&g_EventQueue, &evt)) {
                /* Data available now */
                RtlCopyMemory(outputBuffer, &evt, sizeof(AIP_PROC_EVENT));
                bytesReturned = sizeof(AIP_PROC_EVENT);
                status = STATUS_SUCCESS;
            } else {
                /* No data — pend the IRP */
                KIRQL oldIrql;
                IoMarkIrpPending(Irp);
                IoSetCancelRoutine(Irp, AipCancelGetEventIrp);

                KeAcquireSpinLock(&g_PendingIrpLock, &oldIrql);
                /* If there's already a pending IRP, cancel the old one */
                if (g_PendingGetEventIrp) {
                    PIRP oldIrp = g_PendingGetEventIrp;
                    g_PendingGetEventIrp = NULL;
                    KeReleaseSpinLock(&g_PendingIrpLock, oldIrql);

                    if (IoSetCancelRoutine(oldIrp, NULL) != NULL) {
                        oldIrp->IoStatus.Status = STATUS_CANCELLED;
                        oldIrp->IoStatus.Information = 0;
                        IoCompleteRequest(oldIrp, IO_NO_INCREMENT);
                    }
                    KeAcquireSpinLock(&g_PendingIrpLock, &oldIrql);
                }
                g_PendingGetEventIrp = Irp;
                KeReleaseSpinLock(&g_PendingIrpLock, oldIrql);

                return STATUS_PENDING;
            }
        }
        break;

    case IOCTL_AIP_SEND_VERDICT:
        if (inputLen < sizeof(AIP_VERDICT_MSG)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        {
            AIP_VERDICT_MSG* msg = (AIP_VERDICT_MSG*)inputBuffer;
            AIP_PENDING_REQUEST* req = AipPendingTableFind(&g_PendingTable, msg->RequestId);
            if (req) {
                req->Verdict = msg->Verdict;
                KeSetEvent(&req->CompletionEvent, IO_NO_INCREMENT, FALSE);
                DbgPrint("[AiProtect-Proc] Verdict for request %llu: %s\n",
                         msg->RequestId,
                         msg->Verdict == AipVerdictBlock ? "BLOCK" : "ALLOW");
            } else {
                DbgPrint("[AiProtect-Proc] Verdict for unknown request %llu (expired?)\n",
                         msg->RequestId);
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

NTSTATUS AipProcDispatchCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}
