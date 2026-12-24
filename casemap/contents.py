"""Cited row contents: the values of the rows a case map cites, carried in casemap.json. Standard library only.

The viewer can't open the case's files (it fetches nothing), so clicking an edge could only show where its
evidence is. This module reads each cited row from its file (the one discover.py resolves the citation to: under
the case root, its Parsed folder or an evidence folder, one real file and never a guess) and carries it in the map's
`contents`, exactly as the file holds it: a CSV row as its list of values beside the file's header (the
csv module's reading of the record, the same numbering as the citations), a JSON record (an item of a JSON
array, one JSON Lines record, whose row is its line number, or a row of a Log Analytics query response under its
table's column names, format chosen by discover.json_format rather than the suffix) as its fields: each key with its value's
JSON type and text, numbers as their literals (see `fields`). Nothing is trimmed, normalised or reordered. The viewer shows the values escaped, never as HTML. A file
is read only if its real path, links followed, is inside the real case root, outside the output folder, and not
one of the case's own lists.

Bounded for big cases, deterministically. Rows are offered in a fixed order: the Story edges' citations,
then the rows listed on nodes, then the Environment edges', edges in id order and citations in order, and
each edge offers only its first PER_EDGE citations. A row is carried once however many edges cite it. A
row whose compact JSON is over ROW_BYTES isn't carried, nor one that would take the carried rows (and their
files' headers) over TOTAL_BYTES. Each evidence file is scanned once, only through its last cited row.
Candidate values are spooled temporarily under the output folder, so sizes can still be chosen in the same
offer order without holding rejected values in memory or reading the evidence again. Large CSVs keep sparse
byte offsets in that output folder for later builds (rowindex.py). Quote-free, CR-free byte chunks skip
uncited columns in C; other chunks use the original splitter's state machine. A CSV record over its character
cap is not held whole, however long its field or line. JSON arrays use a streaming decoder, holding one item
at a time, and JSON Lines use one line at a time, both only through the last cited record. A row that isn't carried is
counted in `omitted` by reason, and the viewer says so beside its citation, which still names the file and row.
The same inputs always carry the same rows.
"""

import csv
import codecs
import importlib.util
import io
import json
import re
import sys
import tempfile
from pathlib import Path

_spec = importlib.util.spec_from_file_location("contents_discover", Path(__file__).with_name("discover.py"))
discover = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(discover)

_spec = importlib.util.spec_from_file_location("contents_rowindex", Path(__file__).with_name("rowindex.py"))
rowindex = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rowindex)

_spec = importlib.util.spec_from_file_location("contents_jsonstream", Path(__file__).with_name("jsonstream.py"))
jsonstream = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(jsonstream)

PER_EDGE = 20
ROW_BYTES = 16 * 1024
TOTAL_BYTES = 8 * 1024 * 1024

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))


# A JSON record carried as its file holds it. Parsing with these hooks keeps every number as its literal text
# (so 9007199254740993 and 1.0 never pass through a float, here or in the viewer) and every object as its key and
# value pairs in file order (duplicates kept). Each top-level value of a record becomes one field: its key, its
# JSON type, and its text: a string's own text, a number's literal, true/false/null, and an object or array as
# compact JSON with its numbers' literals.
class Literal(str):
    """A JSON number's text as the file writes it."""


class Pairs:
    """A JSON object as its (key, value) pairs, in file order."""
    def __init__(self, pairs):
        self.pairs = pairs


def parse_json(text):
    return json.loads(text, object_pairs_hook=Pairs, parse_int=Literal, parse_float=Literal, parse_constant=Literal)


def json_type(v):
    if isinstance(v, Literal):
        return "number"
    if isinstance(v, str):
        return "string"
    if isinstance(v, bool):
        return "boolean"
    if v is None:
        return "null"
    return "object" if isinstance(v, Pairs) else "array"


def json_text(v, top=True):
    """The value's text: a string as itself at the top, quoted inside an object or array."""
    if isinstance(v, Literal):
        return str(v)
    if isinstance(v, str):
        return v if top else json.dumps(v, ensure_ascii=False)
    if isinstance(v, bool) or v is None:
        return json.dumps(v)
    if isinstance(v, Pairs):
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + json_text(x, False) for k, x in v.pairs) + "}"
    return "[" + ",".join(json_text(x, False) for x in v) + "]"


def fields(record):
    """A parsed JSON record (Pairs) as its carried fields."""
    return [{"key": k, "type": json_type(v), "text": json_text(v)} for k, v in record.pairs]


def size(value):
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def offered(edges, rows):
    """[(file, row)] in the order they're offered, each once, and the set cited only past PER_EDGE."""
    order, seen, past = [], set(), set()

    def offer(citations, limit=None):
        for i, c in enumerate(citations):
            key = (c["file"], c["row"])
            if limit is not None and i >= limit:
                past.add(key)
            elif key not in seen:
                seen.add(key)
                order.append(key)

    for e in edges:
        if e["layer"] == "story" and e["kind"] != "activity":  # an activity line's rows are listed rows, offered next
            offer(e["citations"], PER_EDGE)
    for r in rows:
        offer(r["citations"])
    for e in edges:
        if e["layer"] != "story":
            offer(e["citations"], PER_EDGE)
    return order, past - seen


CHUNK = 64 * 1024  # characters read at a time from a CSV
_UNQUOTED_STOP = re.compile(r'[,"\r\n]')
_SF, _UF, _QF, _QQ = range(4)  # start of a field, in an unquoted field, in a quoted field, a quote in a quoted field


def csv_records(f, first_cap, cap):
    """Each record of a CSV (an open text file, newline=""), split exactly where csv.reader splits it, as its
    raw text without the line end, or None once it is over its cap in characters (first_cap for the header,
    cap after). Reads CHUNK characters at a time and never holds more than one record up to its cap, so one
    huge field or line can't fill memory. A record's compact JSON is never smaller than its raw text, so a
    record over cap characters is over cap bytes as carried."""
    state, parts, n, limit, started, pending_cr = _SF, [], 0, first_cap, False, False

    def end():
        nonlocal state, parts, n, limit, started
        raw = None if parts is None else "".join(parts)
        state, parts, n, limit, started = _SF, [], 0, cap, False
        return raw

    def add(text):
        nonlocal parts, n, started
        started = True
        n += len(text)
        if parts is not None:
            if n > limit:
                parts = None
            else:
                parts.append(text)

    while True:
        chunk = f.read(CHUNK)
        if not chunk:
            break
        i = 0
        if pending_cr:
            pending_cr = False
            if chunk[0] == "\n":
                i = 1
        while i < len(chunk):
            if state == _QF:
                q = chunk.find('"', i)
                if q < 0:
                    add(chunk[i:])
                    break
                add(chunk[i:q + 1])
                i, state = q + 1, _QQ
                continue
            c = chunk[i]
            if c in "\r\n":
                yield end()
                i += 1
                if c == "\r":
                    if i < len(chunk):
                        if chunk[i] == "\n":
                            i += 1
                    else:
                        pending_cr = True
                continue
            if state == _QQ:
                add(c)
                i += 1
                state = _QF if c == '"' else _SF if c == "," else _UF
            elif c == '"':
                add(c)
                i += 1
                state = _QF if state == _SF else _UF
            elif c == ",":
                add(c)
                i += 1
                state = _SF
            else:
                m = _UNQUOTED_STOP.search(chunk, i)
                j = m.start() if m else len(chunk)
                add(chunk[i:j])
                i, state = j, _UF
    if started:
        yield end()


def csv_values(raw):
    """One record's raw text as the csv module reads it."""
    return next(csv.reader(io.StringIO(raw, newline="")), [])


_BYTE_STOP = re.compile(b'[,"\r\n]')


def byte_records(f, first_cap, cap, wanted=None, start_row=0):
    """(record number, byte offset, raw bytes or None), with the original splitter's semantics.

    Quote-free, CR-free chunks outside quoted fields skip columns altogether: bytes.find locates record
    ends in C. For any other chunk, fall back to the original four-state splitter. Unwanted records need
    no text allocation or CSV parsing. Caps are in characters, as in csv_records, even for multibyte UTF-8.
    Validate UTF-8 in chunks, but defer an error until its bytes are consumed. A caller stopping at a record
    boundary must never observe an invalid byte in the buffered tail. Every yielded offset has a valid prefix.
    """
    offset = f.tell()
    if offset == 0:
        if f.read(3) == b"\xef\xbb\xbf":
            offset = 3
        else:
            f.seek(0)
    state, parts, length, row, begin = _SF, [], 0, start_row, offset
    started, pending_cr = False, False
    decoder = codecs.getincrementaldecoder("utf-8")()
    decode_error = None

    def add(text):
        nonlocal parts, length, started
        started = True
        if wanted is not None and row not in wanted:
            return
        length += len(text)
        limit = first_cap if row == 0 else cap
        if length > 4 * limit:
            parts = None
        elif parts is not None:
            parts.append(text)

    def end(stop):
        nonlocal state, parts, length, row, started
        if decode_error is not None and stop > invalid_at:
            raise decode_error
        raw = None if parts is None else b"".join(parts)
        if raw is not None and len(raw.decode("utf-8")) > (first_cap if row == 0 else cap):
            raw = None
        result = row, begin, raw
        state, parts, length, row, started = _SF, [], 0, row + 1, False
        return result

    while True:
        chunk = f.read(CHUNK)
        if not chunk:
            decoder.decode(b"", final=True)
            break
        pending = len(decoder.getstate()[0])
        try:
            decoder.decode(chunk)
        except UnicodeDecodeError as error:
            # The exception's input includes any incomplete sequence from the preceding chunk.
            # Its prefix is valid; rows ending there can be yielded and indexed safely.
            decode_error, invalid_at = error, offset + error.start - pending
        i = 0
        if pending_cr:
            pending_cr = False
            if chunk[0] == 10:
                i = 1
                begin += 1
        simple = b'"' not in chunk and b'\r' not in chunk
        while i < len(chunk):
            if simple and state in (_SF, _UF):
                j = chunk.find(b"\n", i)
                if j < 0:
                    add(chunk[i:])
                    state = _SF if chunk[-1] == 44 else _UF
                    break
                add(chunk[i:j])
                yield end(offset + j + 1)
                i = j + 1
                begin = offset + i
                continue
            if state == _QF:
                q = chunk.find(b'"', i)
                if q < 0:
                    add(chunk[i:])
                    break
                add(chunk[i:q + 1])
                i, state = q + 1, _QQ
                continue
            c = chunk[i]
            if c in (13, 10):
                result = end(offset + i + 1)
                i += 1
                if c == 13:
                    if i < len(chunk):
                        if chunk[i] == 10:
                            i += 1
                    else:
                        pending_cr = True
                begin = offset + i
                yield result
                continue
            if state == _QQ:
                add(chunk[i:i + 1])
                i += 1
                state = _QF if c == 34 else _SF if c == 44 else _UF
            elif c == 34:
                add(chunk[i:i + 1])
                i += 1
                state = _QF if state == _SF else _UF
            elif c == 44:
                add(chunk[i:i + 1])
                i += 1
                state = _SF
            else:
                match = _BYTE_STOP.search(chunk, i)
                j = match.start() if match else len(chunk)
                add(chunk[i:j])
                i, state = j, _UF
        if decode_error is not None:
            raise decode_error
        offset += len(chunk)
    if started:
        yield end(offset)


TOO_BIG = object()  # a header over TOTAL_BYTES: nothing of its file can be carried


def read_rows(inputs, file_text, wanted, keep=frozenset(), progress=None, store=lambda value: value):
    """Read the wanted rows of one cited file, holding one at a time: ({row: carried size}, {row: reason it can't be
    carried}, header, {row: value}). The file is the one discover.py resolves the citation to (inputs.resolve), or
    every row gets the reason it has none. The header is a CSV file's (None for a JSON file, TOO_BIG if it is over
    TOTAL_BYTES); a value is a CSV row's values or a JSON record's fields, kept only for the rows in `keep`. A
    CSV row over its character cap is measured as ROW_BYTES + 1 without being held whole.
    `store`, when provided, spools each candidate and returns its address instead of keeping its value.
    A file that isn't UTF-8 is read as discover.stray_byte decides: again from its start when it is Windows-1252."""
    try:
        return _read_rows(inputs, file_text, wanted, keep, progress, store)
    except discover.OtherEncoding:
        pass
    return _read_rows(inputs, file_text, wanted, keep, progress, store)


def _read_rows(inputs, file_text, wanted, keep, progress, store):
    sizes, missing, kept = {}, {}, {}
    path, reason = inputs.resolve(file_text)
    if path is None:
        return sizes, {r: reason for r in wanted}, None, kept
    real, why = inputs.usable(path)
    if real is None:
        return sizes, {r: why for r in wanted}, None, kept
    header = None
    try:
        source_key = rowindex.identity(path)
        if path.suffix.lower() in (".json", ".jsonl"):
            # The walk already stored this decision. Reuse it; do not classify the file again.
            format = discover.file_format(path)
            if format is None:
                return {}, {r: "not readable" for r in wanted}, None, {}
            last = max(wanted)
            with discover.access.open(path, "carry", "rb", progress=progress) as f:
                decoder = json.JSONDecoder(object_pairs_hook=Pairs, parse_int=Literal,
                                           parse_float=Literal, parse_constant=Literal)
                text = None if format == "lines" else jsonstream.text_reader(f)
                if format == "array":
                    records = enumerate(jsonstream.array_items(text, decoder), 1)
                elif format == "tables":
                    records = enumerate(jsonstream.TableRows(text, decoder), 1)
                else:
                    records = enumerate(f, 1)
                broken = False
                try:
                    for n, value in records:
                        if n in wanted:
                            if format == "lines":
                                try:
                                    value = parse_json(value.removeprefix(b"\xef\xbb\xbf" if n == 1 else b"")
                                                       .decode("utf-8"))
                                except UnicodeDecodeError:
                                    discover.stray_byte(path, "carry")
                                    value = None
                                except (ValueError, RecursionError):
                                    value = None
                            elif format == "tables":
                                names, row = value
                                fits = isinstance(row, list) and len(row) == len(names)
                                value = Pairs(list(zip(names, row))) if fits else None
                            if not isinstance(value, Pairs):
                                missing[n] = "not a record"
                            else:
                                value = fields(value)
                                sizes[n] = size(value)
                                if n in keep and sizes[n] <= ROW_BYTES:
                                    kept[n] = store(value)
                        if progress and (n in wanted or n % 256 == 0):
                            progress.tick(rows=f"{len(sizes)}/{len(wanted)}")
                        if n >= last:
                            break
                except discover.OtherEncoding:
                    raise
                except (ValueError, RecursionError):
                    # The cited row, or a record before it, could not be decoded. Rows already read stay.
                    if text is not None and text.damaged:
                        discover.stray_byte(path, "carry")
                    broken = True
            for r in wanted:
                if r not in sizes and r not in missing:
                    missing[r] = "not readable" if broken else "no such row"
        else:
            index = rowindex.Index(path, inputs.out, discover.access)
            with discover.access.open(path, "carry", "rb", progress=progress) as f:
                if discover.access.encoding_name(path):
                    index.disable()  # its offsets are a UTF-8 file's: this one is read from its start
                for start, offset, last in index.groups(wanted):
                    f.seek(offset)
                    for n, begin, raw in byte_records(f, TOTAL_BYTES, ROW_BYTES, wanted | {0}, start):
                        index.note(n, begin)
                        if n == 0:
                            header = TOO_BIG if raw is None else csv_values(raw.decode("utf-8"))
                        elif n in wanted:
                            if raw is None:
                                sizes[n] = ROW_BYTES + 1
                            else:
                                value = csv_values(raw.decode("utf-8"))
                                sizes[n] = size(value)
                                if n in keep and sizes[n] <= ROW_BYTES:
                                    kept[n] = store(value)
                        if progress and (n in wanted or n % 256 == 0):
                            progress.tick(rows=f"{len(sizes)}/{len(wanted)}")
                        if n >= last:
                            break
            index.save()
            for r in wanted:
                if r not in sizes:
                    missing[r] = "no such row"
        if rowindex.identity(path) != source_key:
            return {}, {r: "not readable" for r in wanted}, None, {}
    except discover.OtherEncoding:
        raise
    except UnicodeDecodeError:
        discover.stray_byte(path, "carry")
        return {}, {r: "not readable" for r in wanted}, None, {}
    except (OSError, ValueError, RecursionError, csv.Error):
        return {}, {r: "not readable" for r in wanted}, None, {}
    if progress:
        progress.tick(rows=f"{len(sizes)}/{len(wanted)}")
    return sizes, missing, header, kept


def carry(inputs, edges, rows, progress=None, disabled=False):
    """The map's contents, preserving the offer order and both size limits in one evidence pass."""
    if disabled:
        order, past = offered(edges, rows)
        for file in sorted({f for f, _ in order} | {f for f, _ in past}):
            inputs.resolve(file)  # retain citation diagnostics and evidence bases, without opening any file
        n = len(order) + len(past)
        return {"limits": {"per_edge": PER_EDGE, "row_bytes": ROW_BYTES, "total_bytes": TOTAL_BYTES},
                "disabled": True, "files": [],
                "omitted": {"total": n, "by_reason": {"--no-contents": n} if n else {}}}
    # Offer order can cross files and run backwards within one. Spool bounded candidate values to disk,
    # then make the same global size decision without a second evidence read or keeping rejected rows.
    inputs.out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".carry-", dir=inputs.out) as scratch:
        spool_path = Path(scratch) / "values.jsonl"
        with spool_path.open("wb") as spool:
            return _carry(inputs, edges, rows, spool_path, spool, progress)


def _carry(inputs, edges, rows, spool_path, spool, progress):
    """The map's `contents`: the cited rows carried within the limits, and a count of the rest by reason."""
    order, past = offered(edges, rows)
    # Every cited file is located first, whatever the budget carries: the map records each evidence folder (and
    # each ambiguous citation) its citations use, so the checks look where the builder looked, for all of them.
    for file in sorted({f for f, _ in order} | {f for f, _ in past}):
        inputs.resolve(file)
    by_file = {}
    for file, row in order:
        by_file.setdefault(file, set()).add(row)
    reads = {}
    for file in sorted(by_file):
        path = inputs.resolve(file)[0]
        key = path.resolve() if path is not None else file
        group = reads.setdefault(key, {"file": file, "rows": set(), "names": []})
        group["rows"].update(by_file[file])
        group["names"].append(file)
    if progress:
        first = next(iter(reads.values()), None)
        file = first["file"] if first else None
        progress.start("Carrying cited rows", path=(inputs.resolve(file)[0] or file.replace("\\", "/"))
                       if first else inputs.root, file=f"{1 if first else 0}/{len(reads)}",
                       rows=f"0/{len(first['rows']) if first else 0}")
    # Scan once: keep sizes/reasons and addresses in the temporary spool, never rejected values in RAM.
    measured = {}  # file -> (sizes, missing, header size, header address, row addresses)

    def store(value):
        offset = spool.tell()
        spool.write(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n")
        return offset

    for i, group in enumerate(reads.values(), 1):
        file, wanted = group["file"], group["rows"]
        if progress:
            progress.tick(path=inputs.resolve(file)[0] or file.replace("\\", "/"),
                          file=f"{i}/{len(reads)}", rows=f"0/{len(wanted)}", bytes=(0, 0))
        sizes, missing, header, kept = read_rows(inputs, file, wanted, keep=wanted, progress=progress, store=store)
        hsize = None if header is None else TOTAL_BYTES + 1 if header is TOO_BIG else size(header)
        header_offset = store(header) if header is not None and header is not TOO_BIG else None
        for name in group["names"]:
            measured[name] = (sizes, missing, hsize, header_offset, kept)
        del header
    omitted = {}

    def omit(reason):
        omitted[reason] = omitted.get(reason, 0) + 1

    for _ in past:
        omit("past the rows carried per edge")
    # Then the choice, in the offer order, from the sizes alone.
    total, chosen = 0, {}  # file -> rows to carry
    for file, row in order:
        sizes, missing, hsize, _, _ = measured[file]
        if row in missing:
            omit(missing[row])
            continue
        cost = sizes[row] + (hsize if hsize is not None and file not in chosen else 0)
        if sizes[row] > ROW_BYTES:
            omit("row too large")
        elif total + cost > TOTAL_BYTES:
            omit("over the map's size limit")
        else:
            total += cost
            chosen.setdefault(file, set()).add(row)
    out = []
    spool.flush()
    with discover.access.open(spool_path, "carry", "rb") as saved:
        def restore(offset):
            saved.seek(offset)
            return json.loads(saved.readline())

        for file in sorted(chosen):
            _, _, hsize, header_offset, kept = measured[file]
            entry = {"file": file}
            encoding = discover.access.encoding_name(inputs.resolve(file)[0])
            if encoding:
                entry["encoding"] = encoding
            if hsize is not None:
                entry["header"] = restore(header_offset)
            key = "values" if hsize is not None else "fields"
            entry["rows"] = [{"row": r, key: restore(kept[r])} for r in sorted(chosen[file])]
            out.append(entry)
    return {"limits": {"per_edge": PER_EDGE, "row_bytes": ROW_BYTES, "total_bytes": TOTAL_BYTES},
            "files": out,
            "omitted": {"total": sum(omitted.values()), "by_reason": dict(sorted(omitted.items()))}}
