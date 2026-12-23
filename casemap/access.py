"""One reader for every file the builder opens. Standard library only.

Open a file for a named purpose and read it as bytes or text. A binary file seeks
by byte offset. Every byte that comes back from the file is counted, per file and
per purpose:

- ``recognise``: deciding what a file is, from a prefix of at most one buffer
- ``read``: an input the map uses (a timeline, a list, a sign-in log, the manifest)
- ``carry``: cited rows' contents
- ``asset``: a viewer file bundled with the builder (the page, scripts, fonts, licences)

The count is an integer add on the read. A ``BufferedReader`` fills ``BUFFER`` bytes
at a time, so a short read of a large file counts one fill, not the whole file, and
not only the bytes the caller asked for.

``session`` collects the counts for one build. Paths inside the case root are relative
posix paths; a bundled viewer file is ``casemap/<path>``. With no session the read
still works and the counts are dropped.

Progress, when passed in, is told the file position after each read. That position
is this layer's ``tell``, so the progress line and the count cannot come from two
counters. On a forward read from the start they are the same number.
"""

import contextvars
import io
import os
from contextlib import contextmanager
from pathlib import Path

PURPOSES = ("recognise", "read", "carry", "asset")
BUFFER = 64 * 1024  # one fill of the buffered reader; a short read of a larger file costs this

_PACKAGE = Path(os.path.abspath(__file__)).parent
_current = contextvars.ContextVar("casemap_access", default=None)
# real path -> (size, mtime_ns, decision). discover.py is loaded once per caller, so the decision
# lives here, the one module they share. A rewrite changes the size or the mtime and drops it.
_formats = {}


class Counter:
    __slots__ = ("n",)

    def __init__(self):
        self.n = 0


class Ledger:
    """Bytes read during one session."""

    def __init__(self, root=None):
        self.root = None if root is None else Path(os.path.abspath(root))
        self._files = {purpose: {} for purpose in PURPOSES}

    def counter(self, purpose, key):
        files = self._files[purpose]
        found = files.get(key)
        if found is None:
            found = files[key] = Counter()
        return found

    def snapshot(self):
        """``{purpose: {file: bytes}}``, files in path order, every purpose present."""
        return {purpose: {key: counter.n for key, counter in sorted(files.items())}
                for purpose, files in self._files.items()}


def file_key(path, root):
    """A stable key: case-relative, else ``casemap/`` for a bundled file, else absolute."""
    path = Path(os.path.abspath(path))
    if root is not None:
        try:
            return path.relative_to(root).as_posix()
        except ValueError:
            pass
    try:
        return "casemap/" + path.relative_to(_PACKAGE).as_posix()
    except ValueError:
        try:
            return "casemap/" + path.resolve().relative_to(_PACKAGE.resolve()).as_posix()
        except ValueError:
            return path.as_posix()


def cached_format(path):
    """The format decision remembered for this file, when its size and mtime are unchanged."""
    try:
        real = os.path.realpath(path)
        st = os.stat(real)
    except OSError:
        return None
    found = _formats.get(real)
    if found is None or found[0] != st.st_size or found[1] != st.st_mtime_ns:
        return None
    return found[2]


def remember_format(path, size, mtime_ns, decision):
    """Remember ``decision`` at the size and mtime the caller observed before it read."""
    try:
        real = os.path.realpath(path)
    except OSError:
        return
    _formats[real] = (size, mtime_ns, decision)


@contextmanager
def session(root=None):
    """Count every read until this block ends. ``root`` is the case root."""
    ledger = Ledger(root)
    token = _current.set(ledger)
    try:
        yield ledger
    finally:
        _current.reset(token)


class CountingRaw(io.RawIOBase):
    """The file itself. ``readinto`` adds the bytes it got; ``seek`` adds nothing."""

    def __init__(self, raw, counter, progress, total):
        self.raw = raw
        self.counter = counter
        self.progress = progress
        self.total = total

    def readable(self):
        return True

    def writable(self):
        return False

    def seekable(self):
        return True

    def tell(self):
        return self.raw.tell()

    def seek(self, offset, whence=io.SEEK_SET):
        return self.raw.seek(offset, whence)

    def readinto(self, buffer):
        n = self.raw.readinto(buffer)
        if n:
            self.counter.n += n
        if self.progress is not None and n is not None:
            self.progress.tick(bytes=(self.raw.tell(), self.total))
        return n

    def close(self):
        if not self.closed:
            try:
                self.raw.close()
            finally:
                super().close()


@contextmanager
def open(path, purpose, mode="r", *, encoding="utf-8-sig", newline=None, progress=None,
         display_path=None, **progress_counts):
    """Open ``path`` for ``purpose``. ``mode`` is ``"r"`` or ``"rb"``.

    ``progress``, when given, hears the position in the file. ``display_path`` is the
    path it shows; ``progress_counts`` are the other facts on that line (``file``,
    ``rows``).
    """
    if purpose not in PURPOSES:
        raise ValueError(f"purpose must be one of {', '.join(PURPOSES)}")
    if mode not in ("r", "rb"):
        raise ValueError("access.open reads; mode must be 'r' or 'rb'")
    path = Path(path)
    total = path.stat().st_size
    if progress is not None:
        progress.tick(path=path if display_path is None else display_path, bytes=(0, total), **progress_counts)
    raw = _open_binary(path)
    try:
        ledger = _current.get()
        counter = (ledger.counter(purpose, file_key(path, ledger.root)) if ledger is not None
                   else Counter())
        counted = CountingRaw(raw, counter, progress, total)
        binary = io.BufferedReader(counted, buffer_size=BUFFER)
        handle = binary if mode == "rb" else io.TextIOWrapper(binary, encoding=encoding, newline=newline)
        try:
            yield handle
        finally:
            handle.close()
    except Exception:
        raw.close()
        raise


def _open_binary(path):
    """The one place a case file or a bundled asset is opened for reading."""
    return io.open(path, "rb", buffering=0)
