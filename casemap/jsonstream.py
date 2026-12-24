"""Incremental JSON records, from a top-level array, the pages of a list response or a Log Analytics query response,
with a caller-supplied stdlib decoder."""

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


class _Unreadable(Exception):
    """The text at the cursor is not the JSON it has to be. The caller says what that cost."""


class _Cursor:
    """A place in a JSON text read a chunk at a time. Only the value being decoded and a read buffer are held."""

    def __init__(self, reader, decoder=None):
        self.reader = reader
        self.decoder = decoder or json.JSONDecoder()
        self.text, self.pos, self.eof, self.window = "", 0, False, 0

    def fill(self, amount=None):
        more = self.reader.read(CHUNK if amount is None else amount)
        # A reader that knows file offsets (text_reader) reports the byte of this chunk. One that does not
        # leaves window as a count of decoded bytes, which is enough for a caller that only wants the items.
        more_at = None
        if hasattr(self.reader, "next_offset"):
            more_at = self.reader.next_offset - len(more.encode("utf-8"))
        if self.pos:
            self.window += len(self.text[:self.pos].encode("utf-8"))
            self.text = self.text[self.pos:]
            self.pos = 0
        if more_at is not None and self.text == "":
            self.window = more_at
        self.text += more
        self.eof = not more

    def offset(self):
        """The cursor's byte in the file."""
        return self.window + len(self.text[:self.pos].encode("utf-8"))

    def peek(self):
        """The next character that isn't whitespace, or '' at the end of the text. The cursor stops on it."""
        while True:
            while self.pos < len(self.text) and self.text[self.pos] in " \t\r\n":
                self.pos += 1
            if self.pos < len(self.text):
                return self.text[self.pos]
            if self.eof:
                return ""
            self.fill()

    def skip(self, char):
        """Whether the next character is `char`, which is then passed."""
        if self.peek() != char:
            return False
        self.pos += 1
        return True

    def take(self, char):
        if not self.skip(char):
            raise _Unreadable

    def more(self, close):
        """Past a value: whether a comma says another follows (True) or `close` ends the container (False)."""
        if self.skip(","):
            return True
        self.take(close)
        return False

    def value(self, ends, decoder=None):
        """The value at the cursor, which moves to the delimiter after it (one of `ends`). A value that can't be
        decoded leaves the cursor at its first character."""
        decoder = decoder or self.decoder
        amount = CHUNK
        while True:
            try:
                value, end = decoder.raw_decode(self.text, self.pos)
            except json.JSONDecodeError:
                pass
            except (ValueError, RecursionError):
                # A number the runtime will not convert, or nesting deeper than the decoder can walk.
                # Not a reason to read more of the file, and not MemoryError.
                raise _Unreadable from None
            else:
                # A scalar at a chunk boundary may be just the prefix of a number (1e+20).
                # Require a following delimiter before accepting it.
                while end < len(self.text) and self.text[end] in " \t\r\n":
                    end += 1
                if end < len(self.text) and self.text[end] in ends:
                    self.pos = end
                    return value
            if self.eof:
                raise _Unreadable
            self.fill(amount)
            amount = min(amount * 2, 4 * 1024 * 1024)

    def key(self):
        """An object member's key; the cursor moves to the first character of its value."""
        self.peek()
        name = self.value(":")
        if not isinstance(name, str):
            raise _Unreadable
        self.pos += 1
        self.peek()
        return name


def array_items(reader, decoder=None, pages=None):
    """Yield one array item at a time; retain only the current item and a read buffer.

    Passing a JSONDecoder allows evidence readers to preserve number literals and duplicate keys.
    The caller may stop after its last wanted item without reading or decoding the array's tail.

    A list response, `{..., "value": [...]}`, is read as the array its `value` holds: Microsoft Graph and Azure's REST
    API return every list that way, a page at a time. Pages saved one after another in a file are one array, and an item
    counts on from the page before it. Whatever else a page holds (`@odata.context`, a link to the next page) is passed
    over. A page that can't be read, or an object that holds no `value` array, is ArrayDamage at the item that would
    have come next; an error response among the pages is passed over and counted. pages: a Pages that is told what the
    pages say of themselves.
    """
    cursor = _Cursor(reader, decoder)
    count = 0
    if cursor.peek() == "{":
        yield from _page_items(cursor, Pages() if pages is None else pages)
    else:
        if not cursor.skip("["):
            raise ValueError("not a JSON array")
        more = not cursor.skip("]")
        while more:
            cursor.peek()
            try:
                value = cursor.value(",]")
            except _Unreadable:
                raise ArrayDamage(count + 1, cursor.offset()) from None
            more = cursor.text[cursor.pos] == ","
            cursor.pos += 1
            yield value
            count += 1
    if cursor.peek():
        raise ValueError("data after JSON array")
    if getattr(reader, "damaged", False):
        raise TrailingDamage(reader.next_offset)


PAGE_ITEMS = "value"  # the member of a list response that holds its items


NEXT_LINKS = ("@odata.nextLink", "nextLink")  # Graph's and Azure's REST API's link from a page to the one after it
STATED_COUNT = "@odata.count"                 # how many items Graph says the whole list has, when it was asked to


class Pages:
    """What the pages of a list response say of themselves, once array_items has read them.

    ``read``: how many pages were read whole. ``more``: the last of them links to a page after it, so the file stops
    before the list does. ``errors``: how many error responses stand where a page would (an object with `error` and no
    `value`: a request that failed); ``failed``: whether there is one. ``stated``: the first `@odata.count` a page
    gives, a whole number, or None.
    """

    def __init__(self):
        self.read, self.more, self.errors, self.stated = 0, False, 0, None

    @property
    def failed(self):
        return self.errors > 0


def _page_items(cursor, pages):
    """Each item of each page at the cursor, which stops at whatever follows the last page.

    Every page must hold its items: an object with no `value` array is no page of the list, and is ArrayDamage at the
    item that would have come next, at the byte the object starts. The one exception is an error response saved where
    a page would be (`error`, and no `value`): it is counted (pages.errors) and passed over, since the pages after it
    are still the list's, and the caller says the list is not whole."""
    plain = json.JSONDecoder()  # what isn't an item is read plainly, whatever decoder the items need
    count = 0
    while cursor.peek() == "{":
        start, link = cursor.offset(), False
        try:
            cursor.take("{")
            more, found, error = not cursor.skip("}"), False, False
            while more:
                name = cursor.key()
                if name != PAGE_ITEMS:
                    other = cursor.value(",}", plain)
                    if name in NEXT_LINKS:
                        link = isinstance(other, str) and bool(other.strip())
                    elif name == STATED_COUNT and pages.stated is None:
                        pages.stated = other if isinstance(other, int) and not isinstance(other, bool) else None
                    error = error or name == "error"
                elif found:
                    raise _Unreadable  # items under a second member of the same name would be lost silently
                else:
                    found = True
                    cursor.take("[")
                    items = not cursor.skip("]")
                    while items:
                        cursor.peek()
                        value = cursor.value(",]")
                        items = cursor.text[cursor.pos] == ","
                        cursor.pos += 1
                        count += 1
                        yield value
                more = cursor.more("}")
        except _Unreadable:
            raise ArrayDamage(count + 1, cursor.offset()) from None
        if not found and error:
            pages.errors += 1  # a request that failed: what it would have returned is missing, and the list goes on
            continue
        if not found:
            raise ArrayDamage(count + 1, start)
        pages.read += 1
        pages.more = link
    if cursor.peek():
        # Something that is no page where a page would be: an array, text. What it cost can't be known, as above.
        raise ArrayDamage(count + 1, cursor.offset())


def column_names(columns):
    """A response table's column names in order, or None when `columns` isn't its list of named columns."""
    if (not isinstance(columns, list) or not columns
            or not all(isinstance(c, dict) and isinstance(c.get("name"), str) for c in columns)):
        return None
    return [c["name"] for c in columns]


class TableRows:
    """The rows of a Log Analytics query response, `{"tables": [{"name", "columns", "rows"}, ...]}`, one at a time.

    Iterating yields (column names, row) for every row of every table, in file order, as the file holds the row: a
    caller pairs the two and decides what to do with a row that doesn't fit its columns. ``columns`` must come before
    ``rows`` in a table, as Microsoft documents and every response has it, since a row means nothing without them.
    ``partial`` is true once the response's own ``error`` was read: the query failed part way and the rows are not
    all it should have returned.

    Text that isn't such a response raises ArrayDamage while rows could still follow (``record`` counts the rows
    through all the tables), and TrailingDamage once the tables have ended. MemoryError is not caught.
    """

    def __init__(self, reader, decoder=None):
        self.partial = False
        self._reader, self._cursor = reader, _Cursor(reader, decoder)
        self._names = json.JSONDecoder()  # keys and columns are read plainly, whatever decoder the rows need
        self._count, self._ended = 0, False

    def __iter__(self):
        cursor = self._cursor
        try:
            cursor.take("{")
            more, found = not cursor.skip("}"), False
            while more:
                name = cursor.key()
                if name == "tables":
                    if found:
                        raise _Unreadable  # rows under a second key of the same name would be lost silently
                    found = True
                    yield from self._tables(cursor)
                    self._ended = True
                else:
                    value = cursor.value(",}", self._names)
                    if name == "error" and value is not None:
                        self.partial = True
                more = cursor.more("}")
            if cursor.peek() or getattr(self._reader, "damaged", False):
                raise _Unreadable
        except _Unreadable:
            if not self._ended:
                raise ArrayDamage(self._count + 1, cursor.offset()) from None
            damaged = getattr(self._reader, "damaged", False)
            raise TrailingDamage(self._reader.next_offset if damaged else cursor.offset()) from None

    def _tables(self, cursor):
        cursor.take("[")
        more = not cursor.skip("]")
        while more:
            yield from self._table(cursor)
            more = cursor.more("]")

    def _table(self, cursor):
        cursor.take("{")
        names, found = None, False
        more = not cursor.skip("}")
        while more:
            key = cursor.key()
            if key == "columns":
                names = column_names(cursor.value(",}", self._names)) if names is None else None
                if names is None:
                    raise _Unreadable
            elif key == "rows":
                if names is None or found:
                    raise _Unreadable
                found = True
                cursor.take("[")
                rows = not cursor.skip("]")
                while rows:
                    cursor.peek()
                    row = cursor.value(",]")
                    rows = cursor.text[cursor.pos] == ","
                    cursor.pos += 1
                    self._count += 1
                    yield names, row
            else:
                cursor.value(",}", self._names)
            more = cursor.more("}")
