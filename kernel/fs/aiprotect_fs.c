/*
 * AIProtect Minifilter Driver
 * Intercepts file I/O (create, write, rename) for monitored PIDs.
 * Pends operations and waits for a user-mode verdict from Bedrock AI.
 *
 * Communication: Filter Communication Port.
 * Default: fail-open with 5s timeout.
 */

#include "aiprotect_fs.h"

/* ---- Globals ---- */

PFLT_FILTER          g_FilterHandle = NULL;
PFLT_PORT            g_ServerPort = NULL;
PFLT_PORT            g_ClientPort = NULL;
AIP_PID_LIST         g_PidList;
AIP_FS_PENDING_TABLE g_PendingTable;
volatile LONGLONG    g_NextRequestId = 0;

/* ---- Helper: get file path from callback data ---- */

static NTSTATUS AipGetFilePath(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    WCHAR* PathBuffer,
    ULONG PathBufferSize)
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;

    status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo);

    if (NT_SUCCESS(status)) {
        FltParseFileNameInformation(nameInfo);
        ULONG copyLen = min(nameInfo->Name.Length, (PathBufferSize - 1) * sizeof(WCHAR));
        RtlCopyMemory(PathBuffer, nameInfo->Name.Buffer, copyLen);
        PathBuffer[copyLen / sizeof(WCHAR)] = L'\0';
        FltReleaseFileNameInformation(nameInfo);
    }

    return status;
}

/* ---- Helper: pend operation and wait for verdict ---- */

static FLT_PREOP_CALLBACK_STATUS AipPendAndWait(
    PFLT_CALLBACK_DATA Data,
    AIP_EVENT_TYPE EventType,
    const WCHAR* FilePath,
    ULONG DesiredAccess,
    ULONG CreateDisposition)
{
    /* No client connected, fail open */
    if (!g_ClientPort)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    /* Allocate pending request */
    AIP_FS_PENDING* pendReq = (AIP_FS_PENDING*)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(AIP_FS_PENDING), AIP_TAG_PEND);
    if (!pendReq)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;  /* Fail open on OOM */

    pendReq->RequestId = (ULONGLONG)InterlockedIncrement64(&g_NextRequestId);
    pendReq->Verdict = AipVerdictAllow;
    KeInitializeEvent(&pendReq->CompletionEvent, NotificationEvent, FALSE);

    if (!AipFsPendingInsert(&g_PendingTable, pendReq)) {
        ExFreePoolWithTag(pendReq, AIP_TAG_PEND);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;  /* Table full, fail open */
    }

    /* Build request message for user-mode */
    AIP_FS_REQUEST req = { 0 };
    req.RequestId = pendReq->RequestId;
    req.ProcessId = FltGetRequestorProcessId(Data);
    req.ThreadId = HandleToULong(PsGetCurrentThreadId());
    req.EventType = EventType;
    req.DesiredAccess = DesiredAccess;
    req.CreateDisposition = CreateDisposition;

    if (FilePath) {
        ULONG copyLen = (ULONG)wcslen(FilePath);
        if (copyLen >= AIP_MAX_PATH) copyLen = AIP_MAX_PATH - 1;
        RtlCopyMemory(req.FilePath, FilePath, copyLen * sizeof(WCHAR));
    }

    /* Send to user-mode via filter port (non-blocking fire) */
    ULONG replyLen = 0;
    FltSendMessage(g_FilterHandle, &g_ClientPort, &req, sizeof(req), NULL, &replyLen, NULL);

    /* Wait for verdict with timeout */
    LARGE_INTEGER timeout;
    timeout.QuadPart = -((LONGLONG)AIP_VERDICT_TIMEOUT_MS * 10000);

    NTSTATUS waitStatus = KeWaitForSingleObject(
        &pendReq->CompletionEvent,
        Executive, KernelMode, FALSE, &timeout);

    AIP_VERDICT verdict = pendReq->Verdict;

    AipFsPendingRemove(&g_PendingTable, pendReq);
    ExFreePoolWithTag(pendReq, AIP_TAG_PEND);

    if (waitStatus == STATUS_TIMEOUT) {
        DbgPrint("[AiProtect-Fs] Verdict timeout, allowing (fail-open)\n");
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (verdict == AipVerdictBlock) {
        DbgPrint("[AiProtect-Fs] BLOCKING file operation: type=%d\n", EventType);
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

/* ---- Pre-operation callbacks ---- */

FLT_PREOP_CALLBACK_STATUS AipPreCreate(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(CompletionContext);

    ULONG pid = FltGetRequestorProcessId(Data);
    if (!AipPidListContains(&g_PidList, pid))
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    /* Only intercept creates that write (not pure reads) */
    ULONG createDisp = (Data->Iopb->Parameters.Create.Options >> 24) & 0xFF;
    ACCESS_MASK desiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;

    BOOLEAN isWrite = (desiredAccess & (FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE)) != 0;
    BOOLEAN isCreate = (createDisp == FILE_CREATE || createDisp == FILE_OPEN_IF ||
                        createDisp == FILE_OVERWRITE_IF || createDisp == FILE_SUPERSEDE);

    if (!isWrite && !isCreate)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    WCHAR pathBuf[AIP_MAX_PATH] = { 0 };
    AipGetFilePath(Data, FltObjects, pathBuf, AIP_MAX_PATH);

    AIP_EVENT_TYPE evtType = isCreate ? AipEventFileCreate : AipEventFileWrite;

    return AipPendAndWait(Data, evtType, pathBuf, (ULONG)desiredAccess, createDisp);
}

FLT_PREOP_CALLBACK_STATUS AipPreWrite(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(CompletionContext);

    ULONG pid = FltGetRequestorProcessId(Data);
    if (!AipPidListContains(&g_PidList, pid))
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    WCHAR pathBuf[AIP_MAX_PATH] = { 0 };
    AipGetFilePath(Data, FltObjects, pathBuf, AIP_MAX_PATH);

    return AipPendAndWait(Data, AipEventFileWrite, pathBuf, 0, 0);
}

FLT_PREOP_CALLBACK_STATUS AipPreSetInfo(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(CompletionContext);

    ULONG pid = FltGetRequestorProcessId(Data);
    if (!AipPidListContains(&g_PidList, pid))
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    /* Only intercept rename/delete operations */
    FILE_INFORMATION_CLASS infoClass =
        Data->Iopb->Parameters.SetFileInformation.FileInformationClass;

    if (infoClass != FileRenameInformation &&
        infoClass != FileRenameInformationEx &&
        infoClass != FileDispositionInformation &&
        infoClass != FileDispositionInformationEx)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    WCHAR pathBuf[AIP_MAX_PATH] = { 0 };
    AipGetFilePath(Data, FltObjects, pathBuf, AIP_MAX_PATH);

    AIP_EVENT_TYPE evtType =
        (infoClass == FileDispositionInformation || infoClass == FileDispositionInformationEx)
        ? AipEventFileDelete : AipEventFileRename;

    return AipPendAndWait(Data, evtType, pathBuf, 0, 0);
}

/* ---- Forward declarations ---- */

NTSTATUS AipFsUnload(FLT_FILTER_UNLOAD_FLAGS Flags);

/* ---- Filter registration ---- */

const FLT_OPERATION_REGISTRATION Callbacks[] = {
    { IRP_MJ_CREATE,            0, AipPreCreate,  NULL },
    { IRP_MJ_WRITE,             0, AipPreWrite,   NULL },
    { IRP_MJ_SET_INFORMATION,   0, AipPreSetInfo, NULL },
    { IRP_MJ_OPERATION_END }
};

const FLT_REGISTRATION FilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,                          /* Flags */
    NULL,                       /* Context registration */
    Callbacks,
    AipFsUnload,
    NULL,                       /* InstanceSetup */
    NULL,                       /* InstanceQueryTeardown */
    NULL, NULL, NULL, NULL, NULL
};

/* ---- Unload ---- */

NTSTATUS AipFsUnload(FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);

    DbgPrint("[AiProtect-Fs] Unloading...\n");

    /* Tear down communication first (prevents new events) */
    AipFsTeardownCommunication();

    /* Drain all pending requests */
    AipFsPendingDrainAll(&g_PendingTable);

    /* Brief delay to let in-flight callbacks drain */
    LARGE_INTEGER delay;
    delay.QuadPart = -10000000LL;  /* 1 second */
    KeDelayExecutionThread(KernelMode, FALSE, &delay);

    /* Unregister filter */
    if (g_FilterHandle) {
        FltUnregisterFilter(g_FilterHandle);
        g_FilterHandle = NULL;
    }

    DbgPrint("[AiProtect-Fs] Unloaded.\n");
    return STATUS_SUCCESS;
}

/* ---- Driver entry ---- */

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    NTSTATUS status;

    DbgPrint("[AiProtect-Fs] Loading...\n");

    /* Initialize data structures */
    AipPidListInit(&g_PidList);
    AipFsPendingInit(&g_PendingTable);

    /* Register minifilter */
    status = FltRegisterFilter(DriverObject, &FilterRegistration, &g_FilterHandle);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[AiProtect-Fs] FltRegisterFilter failed: 0x%08X\n", status);
        return status;
    }

    /* Set up communication port */
    status = AipFsSetupCommunication(g_FilterHandle);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[AiProtect-Fs] Communication setup failed: 0x%08X\n", status);
        FltUnregisterFilter(g_FilterHandle);
        return status;
    }

    /* Start filtering */
    status = FltStartFiltering(g_FilterHandle);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[AiProtect-Fs] FltStartFiltering failed: 0x%08X\n", status);
        AipFsTeardownCommunication();
        FltUnregisterFilter(g_FilterHandle);
        return status;
    }

    DbgPrint("[AiProtect-Fs] Loaded. Altitude: " AIP_FS_ALTITUDE "\n");
    return STATUS_SUCCESS;
}
