"""Cited row contents: the values of the rows a case map cites, carried in casemap.json. Standard library only.

The viewer can't open the case's files (it fetches nothing), so clicking an edge could only show where its
evidence is. This module reads each cited row from its file (the one discover.py resolves the citation to: under
the case root, its Parsed folder or an evidence folder, one real file and never a guess) and carries it in the map's
`contents`, exactly as the file holds it: a CSV row as its list of values beside the file's header (the
csv module's reading of the record, the same numbering as the citations), a JSON record (an item of a JSON
array, or one JSON Lines record, whose row is its line number, format chosen by discover.json_format rather than
the suffix) as its fields: each key with its value's
JSON type and text, numbers as their literals (see `fields`). Nothing is trimmed, normalised or reordered. The viewer shows the values escaped, never as HTML. A file
is read only if its real path, links followed, is inside the real case root, outside the output folder, and not
one of the case's own lists.

Bounded for big cases, deterministically. Rows are offered in a fixed order: the Story edges' citations,
then the rows listed on nodes, then the Environment edges', edges in id order and citations in order, and
each edge offers only its first PER_EDGE citations. A row is carried once however many edges cite it. A
row whose compact JSON is over ROW_BYTES isn't carried, nor one that would take the carried rows (and their
files' headers) over TOTAL_BYTES. The limits hold while reading, not after: a first pass streams each file
once and keeps only each cited row's size, the rows to carry are chosen from the sizes in the offer order,
and a second pass reads and keeps just those, so the memory held is about TOTAL_BYTES plus the record (or
the JSON file) being read. A CSV is read in chunks and a record over its limit is never held whole, however
long its field or line (`csv_records`). A JSON file is parsed whole, as the Entra adapter already parses it
to draw the map; a JSON Lines file a line at a time, up to its last cited line. A row that isn't carried is
counted in `omitted` by reason, and the viewer says so beside its citation, which still names the file and row.
The same inputs always carry the same rows.
"""

import csv
import importlib.util
import io
import json
import re
import sys
from pathlib import Path

_spec = importlib.util.spec_from_file_location("contents_discover", Path(__file__).with_name("discover.py"))
discover = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(discover)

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
        if e["layer"] == "story":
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


TOO_BIG = object()  # a header over TOTAL_BYTES: nothing of its file can be carried


def read_rows(inputs, file_text, wanted, keep=frozenset()):
    """Read the wanted rows of one cited file, holding one at a time: ({row: carried size}, {row: reason it can't be
    carried}, header, {row: value}). The file is the one discover.py resolves the citation to (inputs.resolve), or
    every row gets the reason it has none. The header is a CSV file's (None for a JSON file, TOO_BIG if it is over
    TOTAL_BYTES); a value is a CSV row's values or a JSON record's fields, kept only for the rows in `keep`. A
    row over ROW_BYTES is measured as ROW_BYTES + 1 without being held whole."""
    sizes, missing, kept = {}, {}, {}
    path, reason = inputs.resolve(file_text)
    if path is None:
        return sizes, {r: reason for r in wanted}, None, kept
    real, why = inputs.usable(path)
    if real is None:
        return sizes, {r: why for r in wanted}, None, kept
    header = None
    try:
        format = discover.json_format(path) if path.suffix.lower() in (".json", ".jsonl") else None
        if path.suffix.lower() in (".json", ".jsonl") and format is None:
            return {}, {r: "not readable" for r in wanted}, None, {}
        if format == "array":
            data = parse_json(path.read_text(encoding="utf-8-sig"))
            if not isinstance(data, list):
                return {}, {r: "not readable" for r in wanted}, None, {}
            for r in sorted(wanted):
                if r > len(data):
                    missing[r] = "no such row"
                elif not isinstance(data[r - 1], Pairs):
                    missing[r] = "not a record"
                else:
                    value = fields(data[r - 1])
                    sizes[r] = size(value)
                    if r in keep:
                        kept[r] = value
            del data
        elif format == "lines":
            # JSON Lines: row is the line number (entra.py's citations), each line parsed alone; a line that isn't a
            # JSON object is not a record, and the rest of the file is still read
            last = max(wanted)
            with open(path, "rb") as f:
                for n, raw in enumerate(f, 1):
                    if n in wanted:
                        try:
                            value = parse_json(raw.removeprefix(b"\xef\xbb\xbf" if n == 1 else b"").decode("utf-8"))
                        except (ValueError, UnicodeDecodeError):
                            value = None
                        if not isinstance(value, Pairs):
                            missing[n] = "not a record"
                        else:
                            value = fields(value)
                            sizes[n] = size(value)
                            if n in keep:
                                kept[n] = value
                    if n >= last:
                        break
            for r in wanted:
                if r not in sizes and r not in missing:
                    missing[r] = "no such row"
        else:
            last = max(wanted)
            with open(path, "r", encoding="utf-8-sig", newline="") as f:
                for n, raw in enumerate(csv_records(f, TOTAL_BYTES, ROW_BYTES)):
                    if n == 0:
                        header = TOO_BIG if raw is None else csv_values(raw)
                    elif n in wanted:
                        if raw is None:
                            sizes[n] = ROW_BYTES + 1
                        else:
                            value = csv_values(raw)
                            sizes[n] = size(value)
                            if n in keep:
                                kept[n] = value
                    if n >= last:
                        break
            for r in wanted:
                if r not in sizes:
                    missing[r] = "no such row"
    except (OSError, UnicodeDecodeError, ValueError, csv.Error):
        return {}, {r: "not readable" for r in wanted}, None, {}
    return sizes, missing, header, kept


def carry(inputs, edges, rows):
    """The map's `contents`: the cited rows carried within the limits, and a count of the rest by reason."""
    order, past = offered(edges, rows)
    # Every cited file is located first, whatever the budget carries: the map records each evidence folder (and
    # each ambiguous citation) its citations use, so the checks look where the builder looked, for all of them.
    for file in sorted({f for f, _ in order} | {f for f, _ in past}):
        inputs.resolve(file)
    by_file = {}
    for file, row in order:
        by_file.setdefault(file, set()).add(row)
    # First pass: each file streamed once, keeping only each wanted row's size (or why it can't be carried) and
    # its header's size. Nothing read is held past its own measurement.
    measured = {}  # file -> ({row: size}, {row: reason}, header size or None)
    for file in sorted(by_file):
        sizes, missing, header, _ = read_rows(inputs, file, by_file[file])
        hsize = None if header is None else TOTAL_BYTES + 1 if header is TOO_BIG else size(header)
        measured[file] = (sizes, missing, hsize)
        del header
    omitted = {}

    def omit(reason):
        omitted[reason] = omitted.get(reason, 0) + 1

    for _ in past:
        omit("past the rows carried per edge")
    # Then the choice, in the offer order, from the sizes alone.
    total, chosen = 0, {}  # file -> rows to carry
    for file, row in order:
        sizes, missing, hsize = measured[file]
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
    # Second pass: only the chosen rows are read again and kept, so what is held is at most TOTAL_BYTES, plus
    # one record (or one JSON file) being read. A row that reads differently now is dropped, never kept over.
    out = []
    for file in sorted(chosen):
        rows_ = chosen[file]
        sizes, _, header, kept = read_rows(inputs, file, rows_, keep=rows_)
        same_header = (header is None) == (measured[file][2] is None) and header is not TOO_BIG
        good = sorted(r for r in rows_ if same_header and r in kept and sizes.get(r) == measured[file][0][r])
        for _ in rows_.difference(good):
            omit("not readable")
        if not good:
            continue
        entry = {"file": file}
        if header is not None:
            entry["header"] = header
        entry["rows"] = [{"row": r, "values": kept[r]} if header is not None else {"row": r, "fields": kept[r]}
                         for r in good]
        out.append(entry)
    return {"limits": {"per_edge": PER_EDGE, "row_bytes": ROW_BYTES, "total_bytes": TOTAL_BYTES},
            "files": out,
            "omitted": {"total": sum(omitted.values()), "by_reason": dict(sorted(omitted.items()))}}
