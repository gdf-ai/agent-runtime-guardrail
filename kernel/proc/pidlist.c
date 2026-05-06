/*
 * AIProtect - Monitored PID List
 * Spinlock-protected array of PIDs to monitor.
 * Shared pattern used by all three drivers.
 */

#include "aiprotect_proc.h"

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

    /* Check if already present */
    for (ULONG i = 0; i < List->Count; i++) {
        if (List->Pids[i] == Pid) {
            result = TRUE;  /* Already there */
            goto done;
        }
    }

    /* Add if room */
    if (List->Count < AIP_MAX_MONITORED_PIDS) {
        List->Pids[List->Count] = Pid;
        List->Count++;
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
            /* Swap with last element */
            List->Pids[i] = List->Pids[List->Count - 1];
            List->Count--;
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
        if (List->Pids[i] == Pid) {
            result = TRUE;
            break;
        }
    }

    KeReleaseSpinLock(&List->Lock, oldIrql);
    return result;
}
