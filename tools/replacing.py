"""A file written whole or not at all: a new file at a random name beside it (nucleo/files.py create_exclusive: O_EXCL and
O_NOFOLLOW, so a link put at a fixed `.tmp` name is never followed), renamed over the path once written."""
import contextlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from nucleo.files import create_exclusive  # noqa: E402


@contextlib.contextmanager
def replacing(path, text=False):
    fd, tmp = create_exclusive(os.path.dirname(path) or ".", os.path.basename(path) + ".", ".tmp", 0o666)
    os.close(fd)
    try:
        with (open(tmp, "w", encoding="utf-8", newline="\n") if text else open(tmp, "wb")) as fh:     # fh.name is a path
            yield fh
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
