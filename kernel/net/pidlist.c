/*
 * AIProtect WFP Driver - PID List (same implementation)
 */

#include "aiprotect_net.h"

VOID AipPidListInit(AIP_PID_LIST* List)
{
    KeInitializeSpinLock(&List->Lock);
    List->Count = 0;
    RtlZeroMemory(List->Pids, sizeof(List->Pids));
}

BOOLEAN AipPidListAdd(AIP_PID_LIST* List, ULONG Pid)
{
    KIRQL oldIrql;
    BOOLEAN result = FALSE;
    KeAcquireSpinLock(&List->Lock, &oldIrql);
    for (ULONG i = 0; i < List->Count; i++) {
        if (List->Pids[i] == Pid) { result = TRUE; goto done; }
    }
    if (List->Count < AIP_MAX_MONITORED_PIDS) {
        List->Pids[List->Count++] = Pid;
        result = TRUE;
    }
done:
    KeReleaseSpinLock(&List->Lock, oldIrql);
    return result;
}

BOOLEAN AipPidListRemove(AIP_PID_LIST* List, ULONG Pid)
{
    KIRQL oldIrql;
    BOOLEAN result = FALSE;
    KeAcquireSpinLock(&List->Lock, &oldIrql);
    for (ULONG i = 0; i < List->Count; i++) {
        if (List->Pids[i] == Pid) {
            List->Pids[i] = List->Pids[--List->Count];
            result = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&List->Lock, oldIrql);
    return result;
}

BOOLEAN AipPidListContains(AIP_PID_LIST* List, ULONG Pid)
{
    KIRQL oldIrql;
    BOOLEAN result = FALSE;
    KeAcquireSpinLock(&List->Lock, &oldIrql);
    for (ULONG i = 0; i < List->Count; i++) {
        if (List->Pids[i] == Pid) { result = TRUE; break; }
    }
    KeReleaseSpinLock(&List->Lock, oldIrql);
    return result;
}
