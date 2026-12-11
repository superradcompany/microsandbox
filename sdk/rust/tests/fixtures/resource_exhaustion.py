"""Synthetic stress inputs, run only inside the dedicated capped test VM."""

import errno
import os
from pathlib import Path
import subprocess
import sys
import time


def exhaust_memory():
    # Preserve the guest agent by making this allocator the preferred OOM victim.
    Path("/proc/self/oom_score_adj").write_text("1000")
    chunks = []
    try:
        for index in range(256):
            chunks.append(bytearray(b"\x55" * (8 * 1024 * 1024)))
            if index == 31:
                # Retain half the VM's memory until the neighbor has responded.
                print(f"stress-ready memory pid={os.getpid()}", flush=True)
                assert input() == "neighbor-responsive"
            time.sleep(0.1)
    except MemoryError:
        print("allocation-failed MemoryError", flush=True)
        return 42
    raise AssertionError("allocated 2 GiB without hitting the VM memory limit")


def flood_processes():
    children = []
    failure = None
    try:
        for _ in range(256):
            try:
                children.append(subprocess.Popen(["/bin/sleep", "120"]))
            except OSError as error:
                failure = error
                break
        if failure is not None:
            # Keep the process table full until the neighbor has responded.
            print(f"stress-ready fork pid={os.getpid()}", flush=True)
            assert input() == "neighbor-responsive"
    finally:
        for child in children:
            child.kill()
        for child in children:
            child.wait()
    if failure is None:
        raise AssertionError("256 children without hitting nproc=64")
    print(f"fork-failure errno={failure.errno}", flush=True)
    return 42 if failure.errno == errno.EAGAIN else 43


if sys.argv[1] == "memory":
    sys.exit(exhaust_memory())
if sys.argv[1] == "fork":
    sys.exit(flood_processes())
raise ValueError("expected memory or fork")
