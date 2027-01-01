"""Shared reentrant process lock for writers and generation replacement."""
from contextlib import contextmanager
import os
from pathlib import Path
import threading

_mutex = threading.RLock()
_local = threading.local()


@contextmanager
def locked(root):
    with _mutex:
        if getattr(_local, 'depth', 0):
            _local.depth += 1
            try:
                yield
            finally:
                _local.depth -= 1
            return
        Path(root).mkdir(parents=True, exist_ok=True)
        f = (Path(root) / '.writer.lock').open('a+b')
        try:
            f.seek(0, 2)
            if f.tell() == 0:
                f.write(b'0'); f.flush()
            f.seek(0)
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)
            else:
                import fcntl
                fcntl.flock(f, fcntl.LOCK_EX)
            _local.depth = 1
            try:
                yield
            finally:
                _local.depth = 0
                f.seek(0)
                if os.name == 'nt':
                    msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(f, fcntl.LOCK_UN)
        finally:
            f.close()


def writer(function):
    def wrapped(root, *args, **kwargs):
        with locked(root):
            return function(root, *args, **kwargs)
    return wrapped
