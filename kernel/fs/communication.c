/*
 * AIProtect Minifilter - Filter Communication Port
 * Handles user-mode connection and message exchange (PID management + verdict delivery).
 */

#include "aiprotect_fs.h"

/* ---- Pending table implementation ---- */

VOID AipFsPendingInit(AIP_FS_PENDING_TABLE* Table)
{
    KeInitializeSpinLock(&Table->Lock);
    InitializeListHead(&Table->Head);
    Table->Count = 0;
}

BOOLEAN AipFsPendingInsert(AIP_FS_PENDING_TABLE* Table, AIP_FS_PENDING* Req)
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

AIP_FS_PENDING* AipFsPendingFind(AIP_FS_PENDING_TABLE* Table, ULONGLONG RequestId)
{
    KIRQL oldIrql;
    AIP_FS_PENDING* found = NULL;

    KeAcquireSpinLock(&Table->Lock, &oldIrql);
    PLIST_ENTRY entry = Table->Head.Flink;
    while (entry != &Table->Head) {
        AIP_FS_PENDING* req = CONTAINING_RECORD(entry, AIP_FS_PENDING, ListEntry);
        if (req->RequestId == RequestId) {
            found = req;
            break;
        }
        entry = entry->Flink;
    }
    KeReleaseSpinLock(&Table->Lock, oldIrql);
    return found;
}

VOID AipFsPendingRemove(AIP_FS_PENDING_TABLE* Table, AIP_FS_PENDING* Req)
{
    KIRQL oldIrql;
    KeAcquireSpinLock(&Table->Lock, &oldIrql);
    RemoveEntryList(&Req->ListEntry);
    Table->Count--;
    KeReleaseSpinLock(&Table->Lock, oldIrql);
}

VOID AipFsPendingDrainAll(AIP_FS_PENDING_TABLE* Table)
{
    KIRQL oldIrql;
    KeAcquireSpinLock(&Table->Lock, &oldIrql);
    PLIST_ENTRY entry = Table->Head.Flink;
    while (entry != &Table->Head) {
        AIP_FS_PENDING* req = CONTAINING_RECORD(entry, AIP_FS_PENDING, ListEntry);
        req->Verdict = AipVerdictAllow;
        KeSetEvent(&req->CompletionEvent, IO_NO_INCREMENT, FALSE);
        entry = entry->Flink;
    }
    KeReleaseSpinLock(&Table->Lock, oldIrql);
}

/* ---- Filter port callbacks ---- */

NTSTATUS AipFsConnectNotify(
    PFLT_PORT ClientPort,
    PVOID ServerPortCookie,
    PVOID ConnectionContext,
    ULONG SizeOfContext,
    PVOID* ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    UNREFERENCED_PARAMETER(ConnectionCookie);

    DbgPrint("[AiProtect-Fs] Client connected\n");
    g_ClientPort = ClientPort;
    return STATUS_SUCCESS;
}

VOID AipFsDisconnectNotify(PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);

    DbgPrint("[AiProtect-Fs] Client disconnected\n");
    FltCloseClientPort(g_FilterHandle, &g_ClientPort);
    g_ClientPort = NULL;
}

/*
 * Message handler: receives messages FROM user-mode.
 * Used for:
 *   - PID add/remove (input only)
 *   - Verdict replies (input only)
 */
NTSTATUS AipFsMessageNotify(
    PVOID PortCookie,
    PVOID InputBuffer,
    ULONG InputBufferLength,
    PVOID OutputBuffer,
    ULONG OutputBufferLength,
    PULONG ReturnOutputBufferLength)
{
    UNREFERENCED_PARAMETER(PortCookie);
    UNREFERENCED_PARAMETER(OutputBuffer);
    UNREFERENCED_PARAMETER(OutputBufferLength);

    if (ReturnOutputBufferLength)
        *ReturnOutputBufferLength = 0;

    if (!InputBuffer || InputBufferLength < sizeof(ULONG))
        return STATUS_INVALID_PARAMETER;

    /*
     * We use a simple protocol: first ULONG is the message type.
     *   1 = add PID
     *   2 = remove PID
     *   3 = verdict reply
     */
    ULONG msgType = *(ULONG*)InputBuffer;

    switch (msgType) {
    case 1:  /* Add PID */
        if (InputBufferLength < sizeof(ULONG) + sizeof(AIP_PID_MSG))
            return STATUS_BUFFER_TOO_SMALL;
        {
            AIP_PID_MSG* pidMsg = (AIP_PID_MSG*)((PUCHAR)InputBuffer + sizeof(ULONG));
            AipPidListAdd(&g_PidList, pidMsg->Pid);
            DbgPrint("[AiProtect-Fs] Added monitored PID: %u\n", pidMsg->Pid);
        }
        break;

    case 2:  /* Remove PID */
        if (InputBufferLength < sizeof(ULONG) + sizeof(AIP_PID_MSG))
            return STATUS_BUFFER_TOO_SMALL;
        {
            AIP_PID_MSG* pidMsg = (AIP_PID_MSG*)((PUCHAR)InputBuffer + sizeof(ULONG));
            AipPidListRemove(&g_PidList, pidMsg->Pid);
            DbgPrint("[AiProtect-Fs] Removed monitored PID: %u\n", pidMsg->Pid);
        }
        break;

    case 3:  /* Verdict */
        if (InputBufferLength < sizeof(ULONG) + sizeof(AIP_FS_REPLY))
            return STATUS_BUFFER_TOO_SMALL;
        {
            AIP_FS_REPLY* reply = (AIP_FS_REPLY*)((PUCHAR)InputBuffer + sizeof(ULONG));
            AIP_FS_PENDING* req = AipFsPendingFind(&g_PendingTable, reply->RequestId);
            if (req) {
                req->Verdict = reply->Verdict;
                KeSetEvent(&req->CompletionEvent, IO_NO_INCREMENT, FALSE);
                DbgPrint("[AiProtect-Fs] Verdict for %llu: %s\n",
                         reply->RequestId,
                         reply->Verdict == AipVerdictBlock ? "BLOCK" : "ALLOW");
            }
        }
        break;

    default:
        return STATUS_INVALID_PARAMETER;
    }

    return STATUS_SUCCESS;
}

/* ---- Setup / teardown ---- */

NTSTATUS AipFsSetupCommunication(PFLT_FILTER Filter)
{
    NTSTATUS status;
    UNICODE_STRING portName = RTL_CONSTANT_STRING(AIP_FS_PORT_NAME);
    OBJECT_ATTRIBUTES oa;
    PSECURITY_DESCRIPTOR sd = NULL;

    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status))
        return status;

    InitializeObjectAttributes(&oa, &portName,
        OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, sd);

    status = FltCreateCommunicationPort(
        Filter,
        &g_ServerPort,
        &oa,
        NULL,                       /* ServerPortCookie */
        AipFsConnectNotify,
        AipFsDisconnectNotify,
        AipFsMessageNotify,
        1);                         /* MaxConnections */

    FltFreeSecurityDescriptor(sd);
    return status;
}

VOID AipFsTeardownCommunication(void)
{
    if (g_ServerPort) {
        FltCloseCommunicationPort(g_ServerPort);
        g_ServerPort = NULL;
    }
}
