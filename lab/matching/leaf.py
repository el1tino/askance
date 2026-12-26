"""A harmless program that plays the flagged process.

It writes down who it is, so the test knows the right answer. The label comes from an
environment variable, which appears neither in Sysmon nor in the telemetry.
"""

import ctypes
import json
import os
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path


def started() -> datetime:
    """When Windows says this process started."""
    if sys.platform != "win32":
        raise SystemExit("Windows only")
    times = [ctypes.c_uint64() for _ in range(4)]
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    kernel.GetProcessTimes.argtypes = [ctypes.c_void_p] + [ctypes.POINTER(ctypes.c_uint64)] * 4
    if not kernel.GetProcessTimes(kernel.GetCurrentProcess(), *map(ctypes.byref, times)):
        raise ctypes.WinError(ctypes.get_last_error())
    return datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=times[0].value // 10)


def command_line() -> str:
    """What Windows says, not what Python made of it."""
    if sys.platform != "win32":
        raise SystemExit("Windows only")
    kernel = ctypes.WinDLL("kernel32")
    kernel.GetCommandLineW.restype = ctypes.c_wchar_p
    return str(kernel.GetCommandLineW())


if __name__ == "__main__":
    time.sleep(1)  # Long enough for a short-lived parent to be gone.
    label = os.environ["ASKANCE_LABEL"]
    record = {
        "label": label,
        "pid": os.getpid(),
        "parent": os.getppid(),
        "line": command_line(),
        "image": sys.executable,
        "started": started().isoformat(),
    }
    target = Path(os.environ["ASKANCE_OUT"]) / f"{label}.json"
    target.with_suffix(".tmp").write_text(json.dumps(record), encoding="utf-8")
    target.with_suffix(".tmp").replace(target)
