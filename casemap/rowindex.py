"""Disposable sparse CSV offsets, kept in the map's output folder. Standard library only."""

import hashlib
import json
import os
import tempfile
from bisect import bisect_right
from pathlib import Path

THRESHOLD = 1024 * 1024
STRIDE = 1024
MAX_INDEX = 16 * 1024 * 1024


def identity(path):
    stat = path.stat()
    return [str(path.resolve()), stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns, stat.st_dev, stat.st_ino]


def packed(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("ascii")


class Index:
    def __init__(self, path, out, access):
        self.source, self.access = path, access
        self.key = identity(path)
        # Windows ctime is creation time, not a change counter. Coarse whole-second timestamps cannot
        # distinguish an edit within one tick. Prefer a fresh scan where identity cannot be checked safely.
        self.enabled = self.key[1] > THRESHOLD and os.name != "nt" and self.key[3] % 1_000_000_000 != 0
        name = hashlib.sha256(os.fsencode(self.key[0])).hexdigest() + ".idx.json"
        self.folder = Path(out) / ".row-index"
        self.path = self.folder / name
        self.offsets = {0: 0}
        self.loaded = False
        if not self.enabled:
            return
        try:
            # A cache symlink must never turn an output write into an evidence write.
            if self.folder.is_symlink() or self.path.is_symlink():
                self.enabled = False
                return
            length = self.path.stat().st_size
            if length > MAX_INDEX:
                return
            with access.open(self.path, "carry", "rb") as f:
                data = json.loads(f.read(length + 1))
            payload = data["payload"]
            if data["sha256"] != hashlib.sha256(packed(payload)).hexdigest():
                return
            if payload["version"] != 1 or payload["key"] != self.key or payload["stride"] != STRIDE:
                return
            offsets = payload["offsets"]
            if not isinstance(offsets, list) or not offsets or offsets[0] != [0, 0]:
                return
            previous_row, previous_offset = -1, -1
            for row, offset in offsets:
                if (type(row) is not int or type(offset) is not int or row < 0 or row % STRIDE
                        or row <= previous_row or offset <= previous_offset or offset >= self.key[1]):
                    return
                previous_row, previous_offset = row, offset
            self.offsets = dict(offsets)
            self.loaded = True
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            pass

    def disable(self):
        """Neither use nor keep offsets for this file."""
        self.enabled, self.offsets = False, {0: 0}

    def groups(self, wanted):
        """Nearby requests share a forward scan; distant ones seek to their preceding checkpoint."""
        checkpoints = sorted(self.offsets)
        groups = []
        for row in sorted(wanted | {0}):
            start = checkpoints[bisect_right(checkpoints, row) - 1]
            if groups and start <= groups[-1][2] + STRIDE:
                groups[-1][2] = row
            else:
                groups.append([start, self.offsets[start], row])
        return groups

    def note(self, row, offset):
        if self.enabled and row > 0 and row % STRIDE == 0:
            self.offsets[row] = offset

    def save(self):
        if not self.enabled or identity(self.source) != self.key:
            return
        payload = {"version": 1, "key": self.key, "stride": STRIDE,
                   "offsets": sorted(self.offsets.items())}
        data = packed({"payload": payload, "sha256": hashlib.sha256(packed(payload)).hexdigest()})
        if len(data) > MAX_INDEX:
            return
        temporary = None
        try:
            if self.folder.is_symlink() or self.path.is_symlink():
                return
            self.folder.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(mode="wb", dir=self.folder, delete=False) as f:
                temporary = Path(f.name)
                f.write(data)
            os.replace(temporary, self.path)
        except OSError:
            pass  # a cache is optional, including on a read-only output cache folder
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass
