#pragma once

#include <fltKernel.h>
#include "../common/aiprotect_common.h"

/* ---- PID List (same pattern as proc driver) ---- */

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

typedef struct _AIP_FS_PENDING {
    LIST_ENTRY      ListEntry;
    ULONGLONG       RequestId;
    KEVENT          CompletionEvent;
    AIP_VERDICT     Verdict;
} AIP_FS_PENDING;

typedef struct _AIP_FS_PENDING_TABLE {
    KSPIN_LOCK      Lock;
    LIST_ENTRY      Head;
    LONG            Count;
} AIP_FS_PENDING_TABLE;

VOID AipFsPendingInit(AIP_FS_PENDING_TABLE* Table);
BOOLEAN AipFsPendingInsert(AIP_FS_PENDING_TABLE* Table, AIP_FS_PENDING* Req);
AIP_FS_PENDING* AipFsPendingFind(AIP_FS_PENDING_TABLE* Table, ULONGLONG RequestId);
VOID AipFsPendingRemove(AIP_FS_PENDING_TABLE* Table, AIP_FS_PENDING* Req);
VOID AipFsPendingDrainAll(AIP_FS_PENDING_TABLE* Table);

/* ---- Globals ---- */

extern PFLT_FILTER          g_FilterHandle;
extern PFLT_PORT            g_ServerPort;
extern PFLT_PORT            g_ClientPort;
extern AIP_PID_LIST         g_PidList;
extern AIP_FS_PENDING_TABLE g_PendingTable;
extern volatile LONGLONG    g_NextRequestId;

/* ---- Communication (communication.c) ---- */

NTSTATUS AipFsSetupCommunication(PFLT_FILTER Filter);
VOID AipFsTeardownCommunication(void);
