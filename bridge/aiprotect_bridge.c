/*
 * AIProtect Bridge DLL
 * Connects to the three kernel drivers and provides a unified C API
 * that Python loads via ctypes.
 *
 * Architecture:
 *   - Proc driver: opened via CreateFile(\\.\AiProtectProc), IOCTLs
 *   - Net driver:  opened via CreateFile(\\.\AiProtectNet), IOCTLs
 *   - FS driver:   connected via FilterConnectCommunicationPort
 *   - Three listener threads (one per driver) feed a unified event queue
 *   - AipGetNextEvent() blocks on the unified queue
 */

#ifndef AIP_BRIDGE_EXPORTS
#define AIP_BRIDGE_EXPORTS
#endif
#include "aiprotect_bridge.h"
#include <fltuser.h>
#include <stdio.h>

#pragma comment(lib, "fltlib.lib")

/* ---- Internal state ---- */

#define AIP_QUEUE_SIZE 512

static HANDLE g_procDevice = INVALID_HANDLE_VALUE;
static HANDLE g_netDevice = INVALID_HANDLE_VALUE;
static HANDLE g_fsPort = INVALID_HANDLE_VALUE;

static HANDLE g_procThread = NULL;
static HANDLE g_netThread = NULL;
static HANDLE g_fsThread = NULL;

static volatile BOOL g_running = FALSE;
static HANDLE g_stopEvent = NULL;  /* Signaled on disconnect to wake threads */

/* Unified event queue */
static AIP_EVENT g_queue[AIP_QUEUE_SIZE];
static volatile LONG g_queueHead = 0;
static volatile LONG g_queueTail = 0;
static volatile LONG g_queueCount = 0;
static HANDLE g_queueEvent = NULL;
static CRITICAL_SECTION g_queueLock;

/* Request ID -> driver mapping (to route verdicts) */
#define AIP_SRC_PROC    1
#define AIP_SRC_NET     2
#define AIP_SRC_FS      4

typedef struct {
    ULONGLONG requestId;
    DWORD source;
} AIP_REQUEST_MAP_ENTRY;

#define AIP_MAP_SIZE 256
static AIP_REQUEST_MAP_ENTRY g_requestMap[AIP_MAP_SIZE];
static volatile LONG g_requestMapCount = 0;
static CRITICAL_SECTION g_requestMapLock;

/* ---- Queue helpers ---- */

static void QueuePush(const AIP_EVENT* evt, DWORD source)
{
    EnterCriticalSection(&g_queueLock);
    if (g_queueCount < AIP_QUEUE_SIZE) {
        g_queue[g_queueTail] = *evt;
        g_queueTail = (g_queueTail + 1) % AIP_QUEUE_SIZE;
        g_queueCount++;

        /* Track source for verdict routing */
        EnterCriticalSection(&g_requestMapLock);
        if (g_requestMapCount < AIP_MAP_SIZE) {
            g_requestMap[g_requestMapCount].requestId = evt->RequestId;
            g_requestMap[g_requestMapCount].source = source;
            g_requestMapCount++;
        }
        LeaveCriticalSection(&g_requestMapLock);
    }
    LeaveCriticalSection(&g_queueLock);
    SetEvent(g_queueEvent);
}

static BOOL QueuePop(AIP_EVENT* evt)
{
    BOOL result = FALSE;
    EnterCriticalSection(&g_queueLock);
    if (g_queueCount > 0) {
        *evt = g_queue[g_queueHead];
        g_queueHead = (g_queueHead + 1) % AIP_QUEUE_SIZE;
        g_queueCount--;
        result = TRUE;
    }
    LeaveCriticalSection(&g_queueLock);
    return result;
}

static DWORD FindRequestSource(ULONGLONG requestId)
{
    DWORD source = 0;
    EnterCriticalSection(&g_requestMapLock);
    for (LONG i = 0; i < g_requestMapCount; i++) {
        if (g_requestMap[i].requestId == requestId) {
            source = g_requestMap[i].source;
            g_requestMap[i] = g_requestMap[g_requestMapCount - 1];
            g_requestMapCount--;
            break;
        }
    }
    LeaveCriticalSection(&g_requestMapLock);
    return source;
}

/* ---- Helper: overlapped IOCTL with cancellation support ---- */

static BOOL IoctlWithCancel(
    HANDLE device,
    DWORD ioctl,
    LPVOID inBuf, DWORD inSize,
    LPVOID outBuf, DWORD outSize,
    LPDWORD bytesReturned)
{
    OVERLAPPED ov = { 0 };
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ov.hEvent) return FALSE;

    BOOL ok = DeviceIoControl(device, ioctl,
        inBuf, inSize, outBuf, outSize, bytesReturned, &ov);

    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        /* Wait for either the IOCTL to complete or the stop event */
        HANDLE waitHandles[2] = { ov.hEvent, g_stopEvent };
        DWORD waitResult = WaitForMultipleObjects(2, waitHandles, FALSE, INFINITE);

        if (waitResult == WAIT_OBJECT_0) {
            /* IOCTL completed */
            ok = GetOverlappedResult(device, &ov, bytesReturned, FALSE);
        } else {
            /* Stop event signaled — cancel the pending IOCTL */
            CancelIoEx(device, &ov);
            GetOverlappedResult(device, &ov, bytesReturned, TRUE);
            ok = FALSE;
        }
    }

    CloseHandle(ov.hEvent);
    return ok;
}

/* ---- Listener threads ---- */

static DWORD WINAPI ProcListenerThread(LPVOID param)
{
    (void)param;
    while (g_running) {
        AIP_PROC_EVENT procEvt = { 0 };
        DWORD returned = 0;

        BOOL ok = IoctlWithCancel(
            g_procDevice, IOCTL_AIP_GET_EVENT,
            NULL, 0, &procEvt, sizeof(procEvt), &returned);

        if (!g_running) break;
        if (!ok || returned < sizeof(AIP_PROC_EVENT))
            continue;

        AIP_EVENT evt = { 0 };
        evt.Type = AipEventProcSpawn;
        evt.RequestId = procEvt.RequestId;
        evt.Proc = procEvt;
        QueuePush(&evt, AIP_SRC_PROC);
    }
    return 0;
}

static DWORD WINAPI NetListenerThread(LPVOID param)
{
    (void)param;
    while (g_running) {
        AIP_NET_EVENT netEvt = { 0 };
        DWORD returned = 0;

        BOOL ok = IoctlWithCancel(
            g_netDevice, IOCTL_AIP_GET_EVENT,
            NULL, 0, &netEvt, sizeof(netEvt), &returned);

        if (!g_running) break;
        if (!ok || returned < sizeof(AIP_NET_EVENT))
            continue;

        AIP_EVENT evt = { 0 };
        evt.Type = AipEventNetConnect;
        evt.RequestId = netEvt.RequestId;
        evt.Net = netEvt;
        QueuePush(&evt, AIP_SRC_NET);
    }
    return 0;
}

static DWORD WINAPI FsListenerThread(LPVOID param)
{
    (void)param;

    DWORD msgSize = sizeof(FILTER_MESSAGE_HEADER) + sizeof(AIP_FS_REQUEST);
    BYTE* msgBuf = (BYTE*)malloc(msgSize);
    if (!msgBuf) return 1;

    /*
     * FilterGetMessage with NULL overlapped is synchronous.
     * Use an OVERLAPPED with the stop event to allow cancellation.
     */
    while (g_running) {
        OVERLAPPED ov = { 0 };
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!ov.hEvent) break;

        HRESULT hr = FilterGetMessage(g_fsPort, (PFILTER_MESSAGE_HEADER)msgBuf, msgSize, &ov);

        if (hr == HRESULT_FROM_WIN32(ERROR_IO_PENDING)) {
            HANDLE waitHandles[2] = { ov.hEvent, g_stopEvent };
            DWORD waitResult = WaitForMultipleObjects(2, waitHandles, FALSE, INFINITE);

            if (waitResult == WAIT_OBJECT_0) {
                DWORD transferred = 0;
                if (GetOverlappedResult((HANDLE)g_fsPort, &ov, &transferred, FALSE))
                    hr = S_OK;
                else
                    hr = HRESULT_FROM_WIN32(GetLastError());
            } else {
                CancelIoEx((HANDLE)g_fsPort, &ov);
                DWORD transferred = 0;
                GetOverlappedResult((HANDLE)g_fsPort, &ov, &transferred, TRUE);
                CloseHandle(ov.hEvent);
                break;
            }
        }

        CloseHandle(ov.hEvent);

        if (!g_running) break;
        if (FAILED(hr)) continue;

        AIP_FS_REQUEST* fsReq = (AIP_FS_REQUEST*)(msgBuf + sizeof(FILTER_MESSAGE_HEADER));

        AIP_EVENT evt = { 0 };
        evt.Type = (AIP_EVENT_TYPE)fsReq->EventType;
        evt.RequestId = fsReq->RequestId;
        evt.File = *fsReq;
        QueuePush(&evt, AIP_SRC_FS);
    }

    free(msgBuf);
    return 0;
}

/* ---- Public API ---- */

AIP_API HRESULT AipConnect(void)
{
    InitializeCriticalSection(&g_queueLock);
    InitializeCriticalSection(&g_requestMapLock);
    g_queueEvent = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_stopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);  /* Manual reset */
    g_queueHead = g_queueTail = g_queueCount = 0;
    g_requestMapCount = 0;
    g_running = TRUE;

    /* Process driver — open with FILE_FLAG_OVERLAPPED for cancellable I/O */
    g_procDevice = CreateFileW(AIP_PROC_USER_PATH,
        GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED, NULL);
    if (g_procDevice != INVALID_HANDLE_VALUE) {
        g_procThread = CreateThread(NULL, 0, ProcListenerThread, NULL, 0, NULL);
    }

    /* Network driver */
    g_netDevice = CreateFileW(AIP_NET_USER_PATH,
        GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED, NULL);
    if (g_netDevice != INVALID_HANDLE_VALUE) {
        g_netThread = CreateThread(NULL, 0, NetListenerThread, NULL, 0, NULL);
    }

    /* FS minifilter */
    HRESULT hr = FilterConnectCommunicationPort(
        AIP_FS_PORT_NAME, 0, NULL, 0, NULL, &g_fsPort);
    if (SUCCEEDED(hr)) {
        g_fsThread = CreateThread(NULL, 0, FsListenerThread, NULL, 0, NULL);
    }

    /* At least one driver must be connected */
    if (g_procDevice == INVALID_HANDLE_VALUE &&
        g_netDevice == INVALID_HANDLE_VALUE &&
        g_fsPort == INVALID_HANDLE_VALUE) {
        AipDisconnect();
        return E_FAIL;
    }

    return S_OK;
}

AIP_API void AipDisconnect(void)
{
    g_running = FALSE;

    /* Signal the stop event to wake all waiting threads */
    if (g_stopEvent) {
        SetEvent(g_stopEvent);
    }

    /* Also signal the queue event in case GetNextEvent is waiting */
    if (g_queueEvent) {
        SetEvent(g_queueEvent);
    }

    /* Wait for threads to exit (they check g_running after being woken) */
    if (g_procThread) { WaitForSingleObject(g_procThread, 5000); CloseHandle(g_procThread); g_procThread = NULL; }
    if (g_netThread) { WaitForSingleObject(g_netThread, 5000); CloseHandle(g_netThread); g_netThread = NULL; }
    if (g_fsThread) { WaitForSingleObject(g_fsThread, 5000); CloseHandle(g_fsThread); g_fsThread = NULL; }

    /* Now close handles (threads are done) */
    if (g_procDevice != INVALID_HANDLE_VALUE) {
        CloseHandle(g_procDevice);
        g_procDevice = INVALID_HANDLE_VALUE;
    }
    if (g_netDevice != INVALID_HANDLE_VALUE) {
        CloseHandle(g_netDevice);
        g_netDevice = INVALID_HANDLE_VALUE;
    }
    if (g_fsPort != INVALID_HANDLE_VALUE) {
        FilterClose(g_fsPort);
        g_fsPort = INVALID_HANDLE_VALUE;
    }

    if (g_stopEvent) { CloseHandle(g_stopEvent); g_stopEvent = NULL; }
    if (g_queueEvent) { CloseHandle(g_queueEvent); g_queueEvent = NULL; }
    DeleteCriticalSection(&g_queueLock);
    DeleteCriticalSection(&g_requestMapLock);
}

AIP_API HRESULT AipAddMonitoredPid(ULONG pid)
{
    AIP_PID_MSG msg = { pid };
    DWORD returned = 0;

    /* Send to proc driver (use overlapped for consistency) */
    if (g_procDevice != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov = { 0 };
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DeviceIoControl(g_procDevice, IOCTL_AIP_ADD_PID,
            &msg, sizeof(msg), NULL, 0, &returned, &ov);
        if (GetLastError() == ERROR_IO_PENDING)
            GetOverlappedResult(g_procDevice, &ov, &returned, TRUE);
        CloseHandle(ov.hEvent);
    }

    /* Send to net driver */
    if (g_netDevice != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov = { 0 };
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DeviceIoControl(g_netDevice, IOCTL_AIP_ADD_PID,
            &msg, sizeof(msg), NULL, 0, &returned, &ov);
        if (GetLastError() == ERROR_IO_PENDING)
            GetOverlappedResult(g_netDevice, &ov, &returned, TRUE);
        CloseHandle(ov.hEvent);
    }

    /* Send to FS minifilter */
    if (g_fsPort != INVALID_HANDLE_VALUE) {
        BYTE buf[sizeof(ULONG) + sizeof(AIP_PID_MSG)];
        *(ULONG*)buf = 1;
        *(AIP_PID_MSG*)(buf + sizeof(ULONG)) = msg;
        DWORD replyLen = 0;
        FilterSendMessage(g_fsPort, buf, sizeof(buf), NULL, 0, &replyLen);
    }

    return S_OK;
}

AIP_API HRESULT AipRemoveMonitoredPid(ULONG pid)
{
    AIP_PID_MSG msg = { pid };
    DWORD returned = 0;

    if (g_procDevice != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov = { 0 };
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DeviceIoControl(g_procDevice, IOCTL_AIP_REMOVE_PID,
            &msg, sizeof(msg), NULL, 0, &returned, &ov);
        if (GetLastError() == ERROR_IO_PENDING)
            GetOverlappedResult(g_procDevice, &ov, &returned, TRUE);
        CloseHandle(ov.hEvent);
    }
    if (g_netDevice != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov = { 0 };
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DeviceIoControl(g_netDevice, IOCTL_AIP_REMOVE_PID,
            &msg, sizeof(msg), NULL, 0, &returned, &ov);
        if (GetLastError() == ERROR_IO_PENDING)
            GetOverlappedResult(g_netDevice, &ov, &returned, TRUE);
        CloseHandle(ov.hEvent);
    }
    if (g_fsPort != INVALID_HANDLE_VALUE) {
        BYTE buf[sizeof(ULONG) + sizeof(AIP_PID_MSG)];
        *(ULONG*)buf = 2;
        *(AIP_PID_MSG*)(buf + sizeof(ULONG)) = msg;
        DWORD replyLen = 0;
        FilterSendMessage(g_fsPort, buf, sizeof(buf), NULL, 0, &replyLen);
    }

    return S_OK;
}

AIP_API HRESULT AipGetNextEvent(AIP_EVENT* evt, DWORD timeoutMs)
{
    if (!g_running) return E_FAIL;

    HANDLE waitHandles[2] = { g_queueEvent, g_stopEvent };
    DWORD result = WaitForMultipleObjects(2, waitHandles, FALSE, timeoutMs);

    if (result == WAIT_TIMEOUT)
        return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
    if (result == WAIT_OBJECT_0 + 1)
        return E_ABORT;  /* Stop signaled */
    if (result != WAIT_OBJECT_0)
        return E_FAIL;

    if (QueuePop(evt))
        return S_OK;

    return HRESULT_FROM_WIN32(ERROR_EMPTY);
}

AIP_API HRESULT AipSendVerdict(ULONGLONG requestId, AIP_VERDICT verdict)
{
    DWORD source = FindRequestSource(requestId);
    if (source == 0)
        return HRESULT_FROM_WIN32(ERROR_NOT_FOUND);

    AIP_VERDICT_MSG msg = { requestId, verdict };
    DWORD returned = 0;

    if (source == AIP_SRC_PROC && g_procDevice != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov = { 0 };
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DeviceIoControl(g_procDevice, IOCTL_AIP_SEND_VERDICT,
            &msg, sizeof(msg), NULL, 0, &returned, &ov);
        if (GetLastError() == ERROR_IO_PENDING)
            GetOverlappedResult(g_procDevice, &ov, &returned, TRUE);
        CloseHandle(ov.hEvent);
    }
    else if (source == AIP_SRC_NET && g_netDevice != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov = { 0 };
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DeviceIoControl(g_netDevice, IOCTL_AIP_SEND_VERDICT,
            &msg, sizeof(msg), NULL, 0, &returned, &ov);
        if (GetLastError() == ERROR_IO_PENDING)
            GetOverlappedResult(g_netDevice, &ov, &returned, TRUE);
        CloseHandle(ov.hEvent);
    }
    else if (source == AIP_SRC_FS && g_fsPort != INVALID_HANDLE_VALUE) {
        AIP_FS_REPLY reply = { requestId, verdict };
        BYTE buf[sizeof(ULONG) + sizeof(AIP_FS_REPLY)];
        *(ULONG*)buf = 3;
        *(AIP_FS_REPLY*)(buf + sizeof(ULONG)) = reply;
        DWORD replyLen = 0;
        FilterSendMessage(g_fsPort, buf, sizeof(buf), NULL, 0, &replyLen);
    }

    return S_OK;
}

AIP_API DWORD AipGetConnectedDrivers(void)
{
    DWORD mask = 0;
    if (g_procDevice != INVALID_HANDLE_VALUE) mask |= AIP_SRC_PROC;
    if (g_netDevice != INVALID_HANDLE_VALUE) mask |= AIP_SRC_NET;
    if (g_fsPort != INVALID_HANDLE_VALUE) mask |= AIP_SRC_FS;
    return mask;
}
