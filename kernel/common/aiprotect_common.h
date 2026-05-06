#pragma once

/*
 * AIProtect Common Header
 * Shared between kernel drivers and user-mode bridge DLL.
 * Defines the communication protocol, event types, IOCTLs, and data structures.
 */

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <windows.h>
#endif

/* ---- Constants ---- */

#define AIP_MAX_MONITORED_PIDS      256
#define AIP_VERDICT_TIMEOUT_MS      5000    /* Kernel-side timeout for verdict */
#define AIP_MAX_PENDING_OPS         64      /* Max concurrent pended operations */
#define AIP_MAX_PATH                520
#define AIP_MAX_CMDLINE             1024

/* ---- Filter port names ---- */

#define AIP_FS_PORT_NAME            L"\\AiProtectFsPort"

/* ---- Device names ---- */

#define AIP_NET_DEVICE_NAME         L"\\Device\\AiProtectNet"
#define AIP_NET_SYMLINK_NAME        L"\\DosDevices\\AiProtectNet"
#define AIP_PROC_DEVICE_NAME        L"\\Device\\AiProtectProc"
#define AIP_PROC_SYMLINK_NAME       L"\\DosDevices\\AiProtectProc"

/* User-mode device paths */
#define AIP_NET_USER_PATH           L"\\\\.\\AiProtectNet"
#define AIP_PROC_USER_PATH          L"\\\\.\\AiProtectProc"

/* ---- Minifilter altitude ---- */
/* FSFilter Activity Monitor range: 360000-389999 */
#define AIP_FS_ALTITUDE             L"370020"

/* ---- GUIDs (for WFP callouts and sublayer) ---- */

/* {A1B2C3D4-1111-2222-3333-AABBCCDDEEFF} */
#define AIP_NET_CALLOUT_V4_GUID     {0xa1b2c3d4, 0x1111, 0x2222, {0x33, 0x33, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}}

/* {A1B2C3D4-1111-2222-3333-AABBCCDDEF00} */
#define AIP_NET_CALLOUT_V6_GUID     {0xa1b2c3d4, 0x1111, 0x2222, {0x33, 0x33, 0xaa, 0xbb, 0xcc, 0xdd, 0xef, 0x00}}

/* {A1B2C3D4-1111-2222-3333-AABBCCDDEF01} */
#define AIP_NET_SUBLAYER_GUID       {0xa1b2c3d4, 0x1111, 0x2222, {0x33, 0x33, 0xaa, 0xbb, 0xcc, 0xdd, 0xef, 0x01}}

/* ---- Pool tags (kernel only) ---- */

#define AIP_TAG_GENERAL             'PiA '  /* "AiP " reversed */
#define AIP_TAG_PEND                'dPiA'  /* "AiPd" reversed */
#define AIP_TAG_PID                 'pPiA'  /* "AiPp" reversed */

/* ---- Verdict enum ---- */

typedef enum _AIP_VERDICT {
    AipVerdictAllow = 0,
    AipVerdictBlock = 1,
} AIP_VERDICT;

/* ---- Event types (matches Python EventType values) ---- */

typedef enum _AIP_EVENT_TYPE {
    AipEventFileCreate  = 1,
    AipEventFileWrite   = 2,
    AipEventFileRename  = 3,
    AipEventFileDelete  = 4,
    AipEventNetConnect  = 10,
    AipEventProcSpawn   = 20,
} AIP_EVENT_TYPE;

/* ---- IOCTL definitions (for net and proc drivers) ---- */

#define AIP_DEVICE_TYPE             0x8000

#define IOCTL_AIP_ADD_PID \
    CTL_CODE(AIP_DEVICE_TYPE, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_AIP_REMOVE_PID \
    CTL_CODE(AIP_DEVICE_TYPE, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_AIP_GET_EVENT \
    CTL_CODE(AIP_DEVICE_TYPE, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_AIP_SEND_VERDICT \
    CTL_CODE(AIP_DEVICE_TYPE, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* ---- Message structures ---- */

/* PID add/remove (used by all drivers) */
typedef struct _AIP_PID_MSG {
    ULONG Pid;
} AIP_PID_MSG;

/* File system event (minifilter -> user-mode) */
typedef struct _AIP_FS_REQUEST {
    ULONGLONG       RequestId;
    ULONG           ProcessId;
    ULONG           ThreadId;
    AIP_EVENT_TYPE  EventType;
    WCHAR           FilePath[AIP_MAX_PATH];
    ULONG           DesiredAccess;
    ULONG           CreateDisposition;
    ULONGLONG       FileSize;
} AIP_FS_REQUEST;

/* File system verdict (user-mode -> minifilter) */
typedef struct _AIP_FS_REPLY {
    ULONGLONG       RequestId;
    AIP_VERDICT     Verdict;
} AIP_FS_REPLY;

/* Network event (WFP callout -> user-mode) */
typedef struct _AIP_NET_EVENT {
    ULONGLONG       RequestId;
    ULONG           ProcessId;
    ULONG           RemoteIpV4;         /* Network byte order */
    USHORT          RemotePort;         /* Host byte order */
    USHORT          LocalPort;          /* Host byte order */
    USHORT          IpVersion;          /* 4 or 6 */
    USHORT          Protocol;           /* IPPROTO_TCP etc. */
    UCHAR           RemoteIpV6[16];     /* For IPv6 */
} AIP_NET_EVENT;

/* Process event (proc callback -> user-mode) */
typedef struct _AIP_PROC_EVENT {
    ULONGLONG       RequestId;
    ULONG           ParentPid;
    ULONG           ChildPid;
    WCHAR           ImageFileName[AIP_MAX_PATH];
    WCHAR           CommandLine[AIP_MAX_CMDLINE];
} AIP_PROC_EVENT;

/* Verdict message (user-mode -> net/proc drivers) */
typedef struct _AIP_VERDICT_MSG {
    ULONGLONG       RequestId;
    AIP_VERDICT     Verdict;
} AIP_VERDICT_MSG;

/* Generic event wrapper (used by bridge DLL) */
typedef struct _AIP_EVENT {
    AIP_EVENT_TYPE  Type;
    ULONGLONG       RequestId;
    union {
        AIP_FS_REQUEST  File;
        AIP_NET_EVENT   Net;
        AIP_PROC_EVENT  Proc;
    };
} AIP_EVENT;
