#pragma once

/*
 * AIProtect Bridge DLL - Public API
 * Loaded by Python via ctypes. Connects to all three kernel drivers
 * and provides a unified event/verdict interface.
 */

#ifdef __cplusplus
extern "C" {
#endif

#ifdef AIP_BRIDGE_EXPORTS
#define AIP_API __declspec(dllexport)
#else
#define AIP_API __declspec(dllimport)
#endif

#include <windows.h>

/* Import common types (without kernel headers) */
#include "../kernel/common/aiprotect_common.h"

/* ---- Public API ---- */

/* Connect to all available drivers. Returns S_OK or error HRESULT. */
AIP_API HRESULT AipConnect(void);

/* Disconnect from all drivers and clean up. */
AIP_API void AipDisconnect(void);

/* Add a PID to the monitored list (sent to all drivers). */
AIP_API HRESULT AipAddMonitoredPid(ULONG pid);

/* Remove a PID from the monitored list. */
AIP_API HRESULT AipRemoveMonitoredPid(ULONG pid);

/* Blocking call: get next event from any driver. Returns S_OK or timeout. */
AIP_API HRESULT AipGetNextEvent(AIP_EVENT* evt, DWORD timeoutMs);

/* Send verdict for a pending kernel request. */
AIP_API HRESULT AipSendVerdict(ULONGLONG requestId, AIP_VERDICT verdict);

/* Check which drivers are connected. Returns bitmask: 1=proc, 2=net, 4=fs */
AIP_API DWORD AipGetConnectedDrivers(void);

#ifdef __cplusplus
}
#endif
