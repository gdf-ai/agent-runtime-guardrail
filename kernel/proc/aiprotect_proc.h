#pragma once

#include <ntddk.h>
#include "../common/aiprotect_common.h"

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

/* ---- Pending request tracking ---- */

typedef struct _AIP_PENDING_REQUEST {
    LIST_ENTRY      ListEntry;
    ULONGLONG       RequestId;
    KEVENT          CompletionEvent;
    AIP_VERDICT     Verdict;
} AIP_PENDING_REQUEST;

typedef struct _AIP_PENDING_TABLE {
    KSPIN_LOCK      Lock;
    LIST_ENTRY      Head;
    LONG            Count;
} AIP_PENDING_TABLE;

VOID AipPendingTableInit(AIP_PENDING_TABLE* Table);
BOOLEAN AipPendingTableInsert(AIP_PENDING_TABLE* Table, AIP_PENDING_REQUEST* Request);
AIP_PENDING_REQUEST* AipPendingTableFind(AIP_PENDING_TABLE* Table, ULONGLONG RequestId);
VOID AipPendingTableRemove(AIP_PENDING_TABLE* Table, AIP_PENDING_REQUEST* Request);

/* ---- Event queue (kernel -> user-mode) ---- */

#define AIP_EVENT_QUEUE_SIZE 128

typedef struct _AIP_EVENT_QUEUE {
    KSPIN_LOCK          Lock;
    KEVENT              DataAvailable;      /* Signaled when queue non-empty */
    AIP_PROC_EVENT      Events[AIP_EVENT_QUEUE_SIZE];
    ULONG               Head;
    ULONG               Tail;
    ULONG               Count;
} AIP_EVENT_QUEUE;

VOID AipEventQueueInit(AIP_EVENT_QUEUE* Queue);
BOOLEAN AipEventQueuePush(AIP_EVENT_QUEUE* Queue, const AIP_PROC_EVENT* Event);
BOOLEAN AipEventQueuePop(AIP_EVENT_QUEUE* Queue, AIP_PROC_EVENT* Event);

/* ---- Pending GET_EVENT IRP ---- */
/* Only one reader (the bridge) so we track a single pending IRP */

extern PIRP                g_PendingGetEventIrp;
extern KSPIN_LOCK          g_PendingIrpLock;

VOID AipCompleteGetEventIrp(const AIP_PROC_EVENT* Event);
VOID AipCancelGetEventIrp(PDEVICE_OBJECT DeviceObject, PIRP Irp);

/* ---- Driver globals ---- */

extern PDEVICE_OBJECT      g_DeviceObject;
extern AIP_PID_LIST        g_PidList;
extern AIP_PENDING_TABLE   g_PendingTable;
extern AIP_EVENT_QUEUE     g_EventQueue;
extern volatile LONGLONG   g_NextRequestId;
extern BOOLEAN             g_CallbackRegistered;
