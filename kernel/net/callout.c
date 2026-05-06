/*
 * AIProtect WFP Callout - Classify function for outbound connections
 * Intercepts TCP connections from monitored PIDs.
 */

#include "aiprotect_net.h"

/*
 * ClassifyFn: called for every outbound TCP connection attempt.
 * For monitored PIDs, we queue an event and block the thread
 * waiting for a user-mode verdict.
 *
 * NOTE: WFP classify functions run at DISPATCH_LEVEL in some paths.
 * We cannot do KeWaitForSingleObject at DISPATCH_LEVEL.
 * The ALE_AUTH_CONNECT layer runs at PASSIVE_LEVEL, so we're safe here.
 * But we verify the IRQL just in case.
 */
VOID NTAPI AipClassifyConnect(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData,
    const void* classifyContext,
    const FWPS_FILTER3* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut)
{
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    /* Default: permit */
    classifyOut->actionType = FWP_ACTION_PERMIT;

    if (!(classifyOut->rights & FWPS_RIGHT_ACTION_WRITE))
        return;  /* Another callout already made a hard decision */

    /* Get process ID */
    ULONG pid = 0;
    if (inMetaValues->currentMetadataValues & FWPS_METADATA_FIELD_PROCESS_ID) {
        pid = (ULONG)inMetaValues->processId;
    }
    if (pid == 0 || pid == 4)
        return;  /* System process, skip */

    if (!AipPidListContains(&g_PidList, pid))
        return;

    /* Verify we're at PASSIVE_LEVEL (safe to block) */
    if (KeGetCurrentIrql() > PASSIVE_LEVEL) {
        DbgPrint("[AiProtect-Net] Classify called above PASSIVE_LEVEL, skipping\n");
        return;
    }

    /* Extract connection details based on IP version */
    AIP_NET_EVENT evt = { 0 };
    evt.RequestId = (ULONGLONG)InterlockedIncrement64(&g_NextRequestId);
    evt.ProcessId = pid;

    USHORT ipVersion = inFixedValues->incomingValue[
        FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_ADDRESS_TYPE].value.uint16;

    /* Determine if this is V4 or V6 from the layer fields */
    /* For V4: remote address is at index FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS */
    evt.RemoteIpV4 = inFixedValues->incomingValue[
        FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS].value.uint32;
    evt.RemotePort = inFixedValues->incomingValue[
        FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT].value.uint16;
    evt.LocalPort = inFixedValues->incomingValue[
        FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_PORT].value.uint16;
    evt.IpVersion = 4;
    evt.Protocol = inFixedValues->incomingValue[
        FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_PROTOCOL].value.uint8;

    DbgPrint("[AiProtect-Net] Connection from PID %u -> %u.%u.%u.%u:%u\n",
             pid,
             (evt.RemoteIpV4 >> 24) & 0xFF,
             (evt.RemoteIpV4 >> 16) & 0xFF,
             (evt.RemoteIpV4 >> 8) & 0xFF,
             evt.RemoteIpV4 & 0xFF,
             evt.RemotePort);

    /* Allocate pending request */
    AIP_NET_PENDING* pendReq = (AIP_NET_PENDING*)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(AIP_NET_PENDING), AIP_TAG_PEND);
    if (!pendReq)
        return;  /* Fail open */

    pendReq->RequestId = evt.RequestId;
    pendReq->Verdict = AipVerdictAllow;
    KeInitializeEvent(&pendReq->CompletionEvent, NotificationEvent, FALSE);

    if (!AipNetPendingInsert(&g_PendingTable, pendReq)) {
        ExFreePoolWithTag(pendReq, AIP_TAG_PEND);
        return;  /* Table full, fail open */
    }

    /* Queue for user-mode */
    if (!AipNetEventQueuePush(&g_EventQueue, &evt)) {
        AipNetPendingRemove(&g_PendingTable, pendReq);
        ExFreePoolWithTag(pendReq, AIP_TAG_PEND);
        return;  /* Queue full, fail open */
    }

    /* Wait for verdict */
    LARGE_INTEGER timeout;
    timeout.QuadPart = -((LONGLONG)AIP_VERDICT_TIMEOUT_MS * 10000);

    NTSTATUS waitStatus = KeWaitForSingleObject(
        &pendReq->CompletionEvent,
        Executive, KernelMode, FALSE, &timeout);

    AIP_VERDICT verdict = pendReq->Verdict;

    AipNetPendingRemove(&g_PendingTable, pendReq);
    ExFreePoolWithTag(pendReq, AIP_TAG_PEND);

    if (waitStatus == STATUS_TIMEOUT) {
        DbgPrint("[AiProtect-Net] Verdict timeout, allowing\n");
        return;
    }

    if (verdict == AipVerdictBlock) {
        DbgPrint("[AiProtect-Net] BLOCKING connection from PID %u\n", pid);
        classifyOut->actionType = FWP_ACTION_BLOCK;
        classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    }
}

/* V6 classify - same logic but uses V6 field indices */
VOID NTAPI AipClassifyConnectV6(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData,
    const void* classifyContext,
    const FWPS_FILTER3* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut)
{
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    classifyOut->actionType = FWP_ACTION_PERMIT;

    if (!(classifyOut->rights & FWPS_RIGHT_ACTION_WRITE))
        return;

    ULONG pid = 0;
    if (inMetaValues->currentMetadataValues & FWPS_METADATA_FIELD_PROCESS_ID)
        pid = (ULONG)inMetaValues->processId;

    if (pid == 0 || pid == 4 || !AipPidListContains(&g_PidList, pid))
        return;

    if (KeGetCurrentIrql() > PASSIVE_LEVEL)
        return;

    AIP_NET_EVENT evt = { 0 };
    evt.RequestId = (ULONGLONG)InterlockedIncrement64(&g_NextRequestId);
    evt.ProcessId = pid;
    evt.IpVersion = 6;
    evt.RemotePort = inFixedValues->incomingValue[
        FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_PORT].value.uint16;

    /* Copy V6 remote address (16 bytes) */
    FWP_BYTE_ARRAY16* remoteAddr = inFixedValues->incomingValue[
        FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS].value.byteArray16;
    if (remoteAddr)
        RtlCopyMemory(evt.RemoteIpV6, remoteAddr->byteArray16, 16);

    /* Same pend-and-wait pattern */
    AIP_NET_PENDING* pendReq = (AIP_NET_PENDING*)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(AIP_NET_PENDING), AIP_TAG_PEND);
    if (!pendReq) return;

    pendReq->RequestId = evt.RequestId;
    pendReq->Verdict = AipVerdictAllow;
    KeInitializeEvent(&pendReq->CompletionEvent, NotificationEvent, FALSE);

    if (!AipNetPendingInsert(&g_PendingTable, pendReq)) {
        ExFreePoolWithTag(pendReq, AIP_TAG_PEND);
        return;
    }

    if (!AipNetEventQueuePush(&g_EventQueue, &evt)) {
        AipNetPendingRemove(&g_PendingTable, pendReq);
        ExFreePoolWithTag(pendReq, AIP_TAG_PEND);
        return;
    }

    LARGE_INTEGER timeout;
    timeout.QuadPart = -((LONGLONG)AIP_VERDICT_TIMEOUT_MS * 10000);
    NTSTATUS waitStatus = KeWaitForSingleObject(
        &pendReq->CompletionEvent, Executive, KernelMode, FALSE, &timeout);

    AIP_VERDICT verdict = pendReq->Verdict;
    AipNetPendingRemove(&g_PendingTable, pendReq);
    ExFreePoolWithTag(pendReq, AIP_TAG_PEND);

    if (waitStatus == STATUS_TIMEOUT) return;

    if (verdict == AipVerdictBlock) {
        classifyOut->actionType = FWP_ACTION_BLOCK;
        classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    }
}

/* NotifyFn - required by WFP but we don't need it */
NTSTATUS NTAPI AipNotifyConnect(
    FWPS_CALLOUT_NOTIFY_TYPE notifyType,
    const GUID* filterKey,
    FWPS_FILTER3* filter)
{
    UNREFERENCED_PARAMETER(notifyType);
    UNREFERENCED_PARAMETER(filterKey);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}
