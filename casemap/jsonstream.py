"""Incremental top-level JSON array records, with a caller-supplied stdlib decoder."""

import json

CHUNK = 64 * 1024


class _Utf8Reader:
    """Text from binary UTF-8. A leading BOM is dropped. The first byte that is not UTF-8 ends the text.

    A multi-byte sequence split across reads is finished on the next read. The bad byte is not raised:
    a caller scanning records must be able to keep the ones that finished before it. ``damaged`` says it was
    met, and once the text before it is read, ``next_offset`` is its place in the file.
    """

    def __init__(self, binary):
        self._binary = binary
        self._pending = b""
        self._text = ""
        self._origin = 0  # file offset of self._text[0]
        self._bom = True
        self._stopped = False
        self.damaged = False

    def read(self, n=-1):
        if n is None or n < 0:
            n = CHUNK
        while len(self._text) < n and not self._stopped:
            self._pull(n)
        out, self._text = self._text[:n], self._text[n:]
        self._origin += len(out.encode("utf-8"))
        return out

    @property
    def next_offset(self):
        """File offset of the next character read() will return."""
        return self._origin

    def _pull(self, n):
        if self._stopped:
            return
        chunk = self._binary.read(n)
        self._pending += chunk
        if self._bom:
            if self._pending.startswith(b"\xef\xbb\xbf"):
                self._pending = self._pending[3:]
                self._bom = False
                if not self._text:
                    self._origin += 3
            elif len(self._pending) >= 3 or not chunk:
                self._bom = False
            elif b"\xef\xbb\xbf".startswith(self._pending):
                return
            else:
                self._bom = False
        if not self._pending:
            if not chunk:
                self._stopped = True
            return
        try:
            text = self._pending.decode("utf-8")
        except UnicodeDecodeError as err:
            # A sequence cut off at the end of this chunk can still be valid once more bytes arrive.
            if err.reason == "unexpected end of data" and chunk and err.end >= len(self._pending):
                if err.start > 0:
                    self._text += self._pending[:err.start].decode("utf-8")
                    self._pending = self._pending[err.start:]
                return
            if err.start > 0:
                self._text += self._pending[:err.start].decode("utf-8")
            self._pending = b""
            self._stopped = self.damaged = True
            return
        self._text += text
        self._pending = b""
        if not chunk:
            self._stopped = True


def text_reader(binary):
    """The text view carry and the Entra array read share. Stops at the first bad UTF-8 byte."""
    return _Utf8Reader(binary)


class ArrayDamage(ValueError):
    """Decoding an array value failed, so nothing after it was read.

    ``record`` is the 1-based index of that value. ``byte`` is its first byte in the file.
    MemoryError is not this, and is not caught.
    """

    def __init__(self, record, byte):
        self.record = record
        self.byte = byte
        super().__init__(f"damaged at record {record} byte {byte}")


class TrailingDamage(ValueError):
    """The array ended, every item in it was yielded, and a byte after it is not UTF-8.

    ``byte`` is that byte's place in the file. Nothing from there on was read.
    """

    def __init__(self, byte):
        self.byte = byte
        super().__init__(f"damaged after the array at byte {byte}")


def array_items(reader, decoder=None):
    """Yield one array item at a time; retain only the current item and a read buffer.

    Passing a JSONDecoder allows evidence readers to preserve number literals and duplicate keys.
    The caller may stop after its last wanted item without reading or decoding the array's tail.
    """
    decoder = decoder or json.JSONDecoder()
    text, pos, eof, window, count = "", 0, False, 0, 0

    def fill(amount=CHUNK):
        nonlocal text, pos, eof, window
        more = reader.read(amount)
        # A reader that knows file offsets (text_reader) reports the byte of this chunk. One that does not
        # leaves window as a count of decoded bytes, which is enough for a caller that only wants the items.
        more_at = None
        if hasattr(reader, "next_offset"):
            more_at = reader.next_offset - len(more.encode("utf-8"))
        if pos:
            window += len(text[:pos].encode("utf-8"))
            text = text[pos:]
            pos = 0
        if more_at is not None and text == "":
            window = more_at
        text += more
        eof = not more

    def damage():
        raise ArrayDamage(count + 1, window + len(text[:pos].encode("utf-8")))

    def space():
        nonlocal pos
        while True:
            while pos < len(text) and text[pos] in " \t\r\n":
                pos += 1
            if pos < len(text) or eof:
                return
            fill()

    def finish():
        space()
        if pos < len(text):
            raise ValueError("data after JSON array")
        if getattr(reader, "damaged", False):
            raise TrailingDamage(reader.next_offset)

    space()
    if pos == len(text) or text[pos] != "[":
        raise ValueError("not a JSON array")
    pos += 1
    space()
    if pos < len(text) and text[pos] == "]":
        pos += 1
        finish()
        return
    while True:
        amount = CHUNK
        while True:
            try:
                value, end = decoder.raw_decode(text, pos)
                # A scalar at a chunk boundary may be just the prefix of a number (1e+20).
                # Require a following delimiter before accepting it.
                delimiter = end
                while delimiter < len(text) and text[delimiter] in " \t\r\n":
                    delimiter += 1
                if delimiter < len(text) and text[delimiter] in ",]":
                    break
                if eof:
                    damage()
            except json.JSONDecodeError:
                if eof:
                    damage()
            except (ValueError, RecursionError):
                # A number the runtime will not convert, or nesting deeper than the decoder can walk.
                # Not a reason to read more of the file, and not MemoryError.
                damage()
            fill(amount)
            amount = min(amount * 2, 4 * 1024 * 1024)
        pos = delimiter + 1
        final = text[delimiter] == "]"
        yield value
        count += 1
        if final:
            finish()
            return
        space()
