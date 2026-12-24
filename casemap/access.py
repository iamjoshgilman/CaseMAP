"""One reader for every file the builder opens. Standard library only.

Open a file for a named purpose and read it as bytes or text. A binary file seeks
by byte offset. Every byte that comes back from the file is counted, per file and
per purpose:

- ``recognise``: deciding what a file is, from a prefix of at most one buffer
- ``read``: an input the map uses (a timeline, a list, a sign-in log, the manifest)
- ``carry``: cited rows' contents
- ``compare``: another copy of a list, and the one used, to say in the report how they differ
- ``asset``: a viewer file bundled with the builder (the page, scripts, fonts, licences)

The count is an integer add on the read. A ``BufferedReader`` fills ``BUFFER`` bytes
at a time, so a short read of a large file counts one fill, not the whole file, and
not only the bytes the caller asked for.

What is read or carried is UTF-8, whatever the file is written in, so no reader deals
with an encoding: ``open`` recodes UTF-16 and Windows-1252 on the way. The counts and
the progress line stay the file's own bytes.

``session`` collects the counts for one build. Paths inside the case root are relative
posix paths; a bundled viewer file is ``casemap/<path>``. With no session the read
still works and the counts are dropped.

Progress, when passed in, is told the file position after each read. That position
is this layer's ``tell``, so the progress line and the count cannot come from two
counters. On a forward read from the start they are the same number.
"""

import codecs
import contextvars
import io
import os
import re
from contextlib import contextmanager
from pathlib import Path

PURPOSES = ("recognise", "read", "carry", "compare", "asset")
BUFFER = 64 * 1024  # one fill of the buffered reader; a short read of a larger file costs this

_PACKAGE = Path(os.path.abspath(__file__)).parent
_current = contextvars.ContextVar("casemap_access", default=None)
# real path -> (size, mtime_ns, decision). discover.py is loaded once per caller, so the decision
# lives here, the one module they share. A rewrite changes the size or the mtime and drops it.
_formats = {}
# real path -> (size, mtime_ns, codec): the one encoding each file is read in, kept for the same reason
_encodings = {}

UTF_8, UTF_16_LE, UTF_16_BE, WINDOWS_1252 = "utf-8", "utf-16-le", "utf-16-be", "cp1252"
# UTF-16 with no byte order mark: the same two codecs under their other spelling, so that a file's codec also says
# whether its text starts after a mark (_text_start).
BARE_UTF_16_LE, BARE_UTF_16_BE = "utf_16_le", "utf_16_be"
# What the report and the map call an encoding that isn't UTF-8.
ENCODING_NAMES = {UTF_16_LE: "UTF-16", UTF_16_BE: "UTF-16", BARE_UTF_16_LE: "UTF-16", BARE_UTF_16_BE: "UTF-16",
                  WINDOWS_1252: "Windows-1252"}
_MARKS = ((b"\xff\xfe", UTF_16_LE), (b"\xfe\xff", UTF_16_BE))
PLAIN_BYTES = 64  # how much of a file's start says it is UTF-16 without a mark (plainly_utf16)
# What text in Windows-1252 never holds: the five bytes it leaves undefined, and control characters other than a tab, a
# line feed or a carriage return. A well-formed UTF-8 character says the file is damaged UTF-8 instead.
_NOT_1252 = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x81\x8d\x8f\x90\x9d]")
_UTF_8_CHARACTER = re.compile(
    rb"[\xc2-\xdf][\x80-\xbf]"
    rb"|(?:\xe0[\xa0-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]|\xed[\x80-\x9f])[\x80-\xbf]"
    rb"|(?:\xf0[\x90-\xbf]|[\xf1-\xf3][\x80-\xbf]|\xf4[\x80-\x8f])[\x80-\xbf]{2}")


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
    return _recall(_formats, path)


def _recall(table, path):
    try:
        real = os.path.realpath(path)
        st = os.stat(real)
    except OSError:
        return None
    found = table.get(real)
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


# ---- the encoding a file is read in (docs/inputs.md, "Text encodings") ----

def decided_encoding(path):
    """The codec decided for this file, or None while it is only taken for UTF-8. A file with no byte order mark is
    UTF-8 until a byte says otherwise: discover.stray_byte then decides it, once, for the whole file."""
    return _recall(_encodings, path)


def encoding_name(path):
    """What the map calls the encoding the file was read in, or None for UTF-8."""
    return ENCODING_NAMES.get(decided_encoding(path))


def remember_encoding(path, codec):
    real = os.path.realpath(path)
    st = os.stat(real)
    _encodings[real] = (st.st_size, st.st_mtime_ns, codec)


def marked(head):
    """The codec a UTF-16 byte order mark states, or None."""
    return next((codec for mark, codec in _MARKS if head.startswith(mark)), None)


def plainly_utf16(head):
    """The codec of a file with no byte order mark whose first bytes can only be UTF-16, or None: at least two
    characters, each an ASCII character and a zero byte, the zero on the same side every time. That side is the byte
    order. Text in UTF-8 or Windows-1252 holds no zero byte, so no such file is taken for this. A file whose first
    characters aren't all ASCII is left alone: its order would be a guess."""
    head = head[:PLAIN_BYTES]
    head = head[:len(head) - len(head) % 2]
    if len(head) < 4:
        return None
    for codec, zeros, text in ((BARE_UTF_16_LE, head[1::2], head[::2]), (BARE_UTF_16_BE, head[::2], head[1::2])):
        if not any(zeros) and all(text) and text.isascii():
            return codec
    return None


def reads_as_1252(chunks):
    """Whether bytes hold a character past ASCII, all of them read as Windows-1252, and none is a UTF-8 character.

    So everything before the first byte that isn't UTF-8 is ASCII, the same text in both encodings."""
    found, tail = False, b""
    for chunk in chunks:
        if _NOT_1252.search(chunk):
            return False
        if tail or not chunk.isascii():
            found = True
            joined = tail + chunk
            if _UTF_8_CHARACTER.search(joined):
                return False
            tail = b"" if joined[-3:].isascii() else joined[-3:]  # a character may go on in the next chunk
    return found


def head_as_utf8(head):
    """A file's first bytes as UTF-8, to recognise it by: UTF-16 by its mark, Windows-1252 when they aren't UTF-8 and
    read as that. Only the read of the whole file decides its encoding."""
    codec = marked(head) or plainly_utf16(head)
    if codec is None and head.isascii():
        return head
    if codec is None:
        try:
            codecs.getincrementaldecoder("utf-8")().decode(head)  # a character cut off at the end is no error
            return head
        except UnicodeDecodeError:
            if not reads_as_1252([head]):
                return head
            codec = WINDOWS_1252
    return _Recode(codec).feed(head[_text_start(codec):])[1]


def _text_start(codec):
    return 2 if codec in (UTF_16_LE, UTF_16_BE) else 0  # past the UTF-16 mark, in a file that has one


class _Recode:
    """A file's bytes in ``codec``, a piece at a time, as (the text, that text in UTF-8). What isn't a character there
    comes out as bytes that aren't UTF-8 either, so a reader meets damage in the same place."""

    def __init__(self, codec):
        self.codec = codec
        self.errors = "surrogateescape" if codec == WINDOWS_1252 else "surrogatepass"
        self._decoder = codecs.getincrementaldecoder(codec)(self.errors)

    def feed(self, data):
        text = self._decoder.decode(data)
        return text, text.encode("utf-8", "surrogatepass")

    def rest(self):
        """What is left when the file has ended: a byte that isn't UTF-8 for a character cut off, or nothing."""
        return b"\xff" if self._decoder.getstate()[0] else b""


class _Utf8View(io.RawIOBase):
    """A file in another encoding, read as UTF-8 without a byte order mark. Offsets are the view's own: file_offset
    gives the file's. It seeks to its start only."""

    def __init__(self, binary, codec):
        self._binary, self._codec = binary, codec
        self._rewind()

    def _rewind(self):
        self._binary.seek(_text_start(self._codec))
        self._recode, self._out, self._at, self._ended = _Recode(self._codec), b"", 0, False

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._at

    def seek(self, offset, whence=io.SEEK_SET):
        if whence != io.SEEK_SET or offset:
            raise io.UnsupportedOperation("a file that isn't UTF-8 is read from its start")
        self._rewind()
        return 0

    def readinto(self, buffer):
        while not self._out and not self._ended:
            data = self._binary.read(BUFFER)
            self._out = self._recode.feed(data)[1] if data else self._recode.rest()
            self._ended = not data
        n = min(len(buffer), len(self._out))
        buffer[:n], self._out = self._out[:n], self._out[n:]
        self._at += n
        return n

    def close(self):
        if not self.closed:
            try:
                self._binary.close()
            finally:
                super().close()


def file_offset(handle, codec, at):
    """The offset, in a file in ``codec``, of the byte at ``at`` in its UTF-8 view. handle: the file's own bytes, read up
    to there."""
    recode, where = _Recode(codec), _text_start(codec)
    handle.seek(where)
    while True:
        data = handle.read(BUFFER)
        if not data:
            return where
        text, out = recode.feed(data)
        if len(out) > at:
            text = out[:at].decode("utf-8", "surrogatepass")
            return where + len(text.encode(codec, recode.errors))
        at -= len(out)
        where += len(text.encode(codec, recode.errors))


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
         display_path=None, codec=None, **progress_counts):
    """Open ``path`` for ``purpose``. ``mode`` is ``"r"`` or ``"rb"``.

    A file opened to ``read``, ``carry`` or ``compare`` comes back as UTF-8, bytes and text alike: one with a UTF-16 mark, or one
    decided to be Windows-1252, is recoded on the way. A UTF-8 file's bytes are the file's own. ``codec`` overrides
    what is known of the file: ``UTF_8`` gives its bytes untouched. The other purposes never recode.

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
        if codec is None and purpose in ("read", "carry", "compare"):
            head = binary.peek(PLAIN_BYTES)  # the first fill, which the read then takes from the buffer
            codec = marked(head) or plainly_utf16(head)
            if codec is None:
                codec = decided_encoding(path)
            elif decided_encoding(path) is None:
                remember_encoding(path, codec)
        if codec in ENCODING_NAMES:
            binary = io.BufferedReader(_Utf8View(binary, codec), buffer_size=BUFFER)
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
