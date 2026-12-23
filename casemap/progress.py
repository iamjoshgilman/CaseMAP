"""Calm stderr progress. Callers supply facts; only this module knows about terminals.

A read's byte position is supplied by access.py, from the same read it counts.
"""

import sys
import time
import os
import unicodedata
from pathlib import Path


def safe(text):
    """Paths are data, including embedded newlines, terminal controls and undecodable file names."""
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(text))


def cells(text):
    return sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def clipped(text, limit):
    out, width = [], 0
    for c in text:
        width += cells(c)
        if width > limit:
            break
        out.append(c)
    return "".join(out)


def shortened(text, limit):
    if cells(text) <= limit:
        return text
    return "..." + clipped(text[::-1], max(0, limit - 3))[::-1]


class Progress:
    def __init__(self, *, stream=None, clock=time.monotonic, is_tty=None, quiet=False, columns=None):
        self.stream = sys.stderr if stream is None else stream
        self.clock = clock
        self.tty = self.stream.isatty() if is_tty is None else is_tty
        self.quiet = quiet
        self.phase = ""
        self.active = False
        self.path = ""
        self.counts = {}
        self.width = 0
        self.columns = columns
        self.interval = 0.25 if self.tty else 5
        self.root = None

    def start(self, phase, *, path="", **counts):
        self.finish()
        self.phase, self.path, self.counts = phase, path, counts
        self.active = True
        self.started = self.clock()
        self.last = self.started
        self.next_update = self.started + self.interval
        self._show(self.started)

    def tick(self, *, path=None, **counts):
        if path is not None:
            self.path = path
        self.counts.update(counts)
        if self.quiet:
            return
        now = self.clock()
        if now - self.last >= self.interval:
            self._show(now)
            self.last = now
            self.next_update = now + self.interval

    def due(self):
        """Cheap poll for hot loops: format and copy counts only when a redraw is due."""
        return not self.quiet and self.clock() >= self.next_update

    def _show(self, now):
        if self.quiet:
            return
        counts = ", ".join(f"{k} {v}" if k in ("file", "pass") else f"{v} {k}"
                           for k, v in self.counts.items() if k != "bytes")
        prefix = f"{self.phase}: {counts} | "
        byte_text = ""
        if "bytes" in self.counts:
            read, total = self.counts["bytes"]
            byte_text = (f" | {read / 1_000_000:.1f}/{total / 1_000_000:.1f} MB" if total >= 3_000_000
                         else f" | {read}/{total} bytes")
        suffix = byte_text + f" | {now - self.started:.1f}s"
        if self.tty:
            columns = self.columns
            if columns is None:
                try:
                    columns = os.get_terminal_size(self.stream.fileno()).columns
                except (OSError, ValueError):
                    columns = 80
            limit = max(1, columns - 1)  # leave the last cell free: no terminal autowrap
            path = shortened(self._path(), max(3, limit - len(prefix) - len(suffix)))
            line = clipped(prefix + path + suffix, limit)
            width = cells(line)
            self.stream.write("\r" + line + " " * max(0, self.width - width))
            self.width = max(self.width, width)
        else:
            line = prefix + shortened(self._path(), 120) + suffix
            self.stream.write(line + "\n")
        self.stream.flush()

    def finish(self):
        """Publish the final facts even when the work finished between heartbeats."""
        if self.active:
            self._show(self.clock())
            self.active = False

    def done(self):
        self.finish()
        self.clear()

    def clear(self):
        if self.tty and not self.quiet and self.width:
            self.stream.write("\r" + " " * self.width + "\r")
            self.stream.flush()
        self.width = 0

    def interrupt(self):
        self.clear()
        self.stream.write(f"casemap: interrupted during {self.phase}: {self._path()}\n")
        self.stream.flush()

    def _path(self):
        encoding = getattr(self.stream, "encoding", None) or "utf-8"
        path = Path(self.path)
        if self.root is not None and path.is_absolute():
            try:
                path = path.relative_to(self.root)
            except ValueError:
                pass  # an output directory can live outside the case
        return safe(path.as_posix()).encode(encoding, errors="backslashreplace").decode(encoding)
