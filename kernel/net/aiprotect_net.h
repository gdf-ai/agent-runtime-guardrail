#pragma once

#include <ntddk.h>
#include <fwpsk.h>
#include <fwpmk.h>
#include "../common/aiprotect_common.h"

/* ---- GUIDs ---- */

static const GUID AIP_CALLOUT_V4_GUID = AIP_NET_CALLOUT_V4_GUID;
static const GUID AIP_CALLOUT_V6_GUID = AIP_NET_CALLOUT_V6_GUID;
static const GUID AIP_SUBLAYER_GUID = AIP_NET_SUBLAYER_GUID;

/* ---- PID List ---- */

typedef struct _AIP_PID_LIST {
    KSPIN_LOCK  Lock;
    ULONG       Count;
    ULONG       Pids[AIP_MAX_MONITORED_PIDS];
} AIP_PID_LIST;

VOID AipPidListInit(AIP_PID_LIST* List);
BOOLEAN AipPidListAdd(AIP_PID_LIST* List, ULONG Pid);
BOOLEAN AipPidListRemove(AIP_PID_LIST* List, ULONG Pid);
BOOLEAN AipPidListContains(AIP_PID_LIST* List, ULONG Pid);

/* ---- Pending request ---- */

typedef struct _AIP_NET_PENDING {
    LIST_ENTRY          ListEntry;
    ULONGLONG           RequestId;
    KEVENT              CompletionEvent;
    AIP_VERDICT         Verdict;
} AIP_NET_PENDING;

typedef struct _AIP_NET_PENDING_TABLE {
    KSPIN_LOCK      Lock;
    LIST_ENTRY      Head;
    LONG            Count;
} AIP_NET_PENDING_TABLE;

VOID AipNetPendingInit(AIP_NET_PENDING_TABLE* Table);
BOOLEAN AipNetPendingInsert(AIP_NET_PENDING_TABLE* Table, AIP_NET_PENDING* Req);
AIP_NET_PENDING* AipNetPendingFind(AIP_NET_PENDING_TABLE* Table, ULONGLONG RequestId);
VOID AipNetPendingRemove(AIP_NET_PENDING_TABLE* Table, AIP_NET_PENDING* Req);
VOID AipNetPendingDrainAll(AIP_NET_PENDING_TABLE* Table);

/* ---- Event queue ---- */

#define AIP_NET_EVENT_QUEUE_SIZE 128

typedef struct _AIP_NET_EVENT_QUEUE {
    KSPIN_LOCK          Lock;
    KEVENT              DataAvailable;
    AIP_NET_EVENT       Events[AIP_NET_EVENT_QUEUE_SIZE];
    ULONG               Head;
    ULONG               Tail;
    ULONG               Count;
} AIP_NET_EVENT_QUEUE;

VOID AipNetEventQueueInit(AIP_NET_EVENT_QUEUE* Queue);
BOOLEAN AipNetEventQueuePush(AIP_NET_EVENT_QUEUE* Queue, const AIP_NET_EVENT* Event);
BOOLEAN AipNetEventQueuePop(AIP_NET_EVENT_QUEUE* Queue, AIP_NET_EVENT* Event);

/* ---- Pending GET_EVENT IRP ---- */

extern PIRP                     g_NetPendingGetEventIrp;
extern KSPIN_LOCK               g_NetPendingIrpLock;

VOID AipNetCancelGetEventIrp(PDEVICE_OBJECT DeviceObject, PIRP Irp);

/* ---- Globals ---- */

extern PDEVICE_OBJECT           g_DeviceObject;
extern HANDLE                   g_EngineHandle;
extern UINT32                   g_CalloutIdV4;
extern UINT32                   g_CalloutIdV6;
extern AIP_PID_LIST             g_PidList;
extern AIP_NET_PENDING_TABLE    g_PendingTable;
extern AIP_NET_EVENT_QUEUE      g_EventQueue;
extern volatile LONGLONG        g_NextRequestId;

/* ---- IOCTL dispatch (communication.c) ---- */

NTSTATUS AipNetDispatchIoctl(PDEVICE_OBJECT DeviceObject, PIRP Irp);
NTSTATUS AipNetDispatchCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp);
