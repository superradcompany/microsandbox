# Probe three independent offsets. A successful pread must not populate the
# page used by the later mmap fault. Run the fault in a disposable child.
import json
import mmap
import os
import time


def mapped(path):
    fd = os.open(path, os.O_RDONLY)
    view = mmap.mmap(fd, 0, access=mmap.ACCESS_READ, trackfd=False)
    assert view[0] == 73
    return fd, view


def check(pair):
    fd, view = pair
    result = {"device": os.fstat(fd).st_dev, "cached": view[0]}
    try:
        result["pread"] = os.pread(fd, 1, 6 << 20)[0]
    except OSError as err:
        result["errno"] = err.errno
    os.close(fd)
    pid = os.fork()
    if not pid:
        os._exit(0 if view[12 << 20] == 73 else 1)
    result["fault_exit"] = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    view.close()
    return result


with open("/dev/shm/control", "wb") as file:
    file.write(b"I" * (16 << 20))

old = mapped("/tools/data")
local = mapped("/dev/shm/control")
open("/tmp/ready", "w").close()
while not os.path.exists("/tmp/go"):
    time.sleep(0.05)

print(json.dumps({
    "local": check(local),
    "original": check(old),
    "reopened": check(mapped("/tools/data")),
}))
