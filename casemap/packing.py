"""The map as it is written: casemap/2, a casemap/1 map with its lines' citations and occurrences packed (#98).

A map's size used to follow its sign-ins: every citation wrote its file's whole path and its tool's name again, and
every occurrence its time and its key names. A casemap/2 file writes each of those texts once, in four shared tables,
and each citation and occurrence as a few numbers. Nothing is left out and nothing is summed up: `expand(pack(m))` is
`m`, every value, every order and every position, so a reference to "occurrence 7 of edge e12" (a connection's, a
story step's, a hop's `folds`, a saved link's) means the same row in both.

Only the writer packs (casemap.py write_outputs). The builder's own modules, and build_map's result, stay casemap/1.

    "format": "casemap/2",
    "tables": {"files": [...], "tools": [...], "times": [...], "phases": [...]},
    an edge or a hop:
      "citations":   [[tool, file, row, row, [first, last], ...], ...]
      "occurrences": [[time, input, cite, [first, last], ..., -phase-1], ...]     an edge's
                     [[time, [fold, fold], cite, ..., -phase-1], ...]             a hop's

Tables. `files` and `tools`: each citation file and tool text, as written, in order of first use (edges, then hops).
`times`: each occurrence time, sorted. `phases`: each phase an occurrence names, in order of first use. Every number
that stands for a text is its 0-based place in its table.

Citations are blocks, in the citations' own order: a block is its tool's place, its file's place, then its rows. A new
block starts whenever the tool or the file changes, so citation k is the k-th row counted through the blocks. Three or
more rows that each follow the one before by exactly one are written [first, last]; any other rows are written out,
so gaps, falling rows and repeats come back as they were.

Occurrences are one record each, in order: the time's place, the `input` number (a hop's record: its `folds`, as they
were), then its citation indexes in their order, three or more in a row as [first, last]. A last number below zero is
the phase: -1 is phases[0], -2 phases[1]. A record with none has no `phase` key.

The packer refuses what it could not write back exactly (PackError): it never drops or guesses a value.
"""

import json

FORMAT = "casemap/2"
EXPANDED = "casemap/1"
TABLES = ("files", "tools", "times", "phases")
CITATION_KEYS = {"tool", "file", "row"}
OCCURRENCE_KEYS = {"time", "cites", "input", "phase"}
HOP_OCCURRENCE_KEYS = {"time", "cites", "folds", "phase"}


class PackError(ValueError):
    """A map that can't be packed, or a packing that can't be expanded, exactly."""


class Raw:
    """JSON text already encoded: a line's packed citations or occurrences, held as text until both files are
    written, so a big case never holds the packed lists as Python objects too."""

    __slots__ = ("text",)

    def __init__(self, text):
        self.text = text


def _whole(value):
    return type(value) is int  # not a bool, not a float


def runs(values, out):
    """Append values to out, three or more that each follow the last by one as [first, last]."""
    n = len(values)
    i = 0
    while i < n:
        first = values[i]
        j = i + 1
        while j < n and values[j] == first + (j - i):
            j += 1
        if j - i >= 3:
            out.append([first, values[j - 1]])
        else:
            out.extend(values[i:j])
        i = j
    return out


def unrun(items, out, where):
    """The reverse of runs."""
    for item in items:
        if _whole(item):
            out.append(item)
        elif (type(item) is list and len(item) == 2 and _whole(item[0]) and _whole(item[1])
              and item[1] - item[0] >= 2):
            out.extend(range(item[0], item[1] + 1))
        else:
            raise PackError(f"{where}: {item!r} is neither a number nor [first, last]")
    return out


class Tables:
    """The four shared tables being filled: each text's place, given on first use."""

    def __init__(self, casemap):
        self.files, self.tools, self.phases = {}, {}, {}
        seen = set()
        for line in _lines(casemap):
            for o in line["occurrences"]:
                seen.add(o["time"])
        if not all(type(t) is str for t in seen):
            raise PackError("an occurrence's time is not text")
        self.times = {t: i for i, t in enumerate(sorted(seen))}

    def json(self):
        return {"files": list(self.files), "tools": list(self.tools), "times": list(self.times),
                "phases": list(self.phases)}


def _lines(casemap):
    yield from casemap["edges"]
    yield from casemap.get("hops", ())


def pack_citations(citations, tables, where):
    blocks, rows, last_tool, last_file = [], None, None, None
    files, tools = tables.files, tables.tools
    for c in citations:
        if c.keys() != CITATION_KEYS:
            raise PackError(f"{where}: a citation with keys {sorted(c)}")
        tool, file, row = c["tool"], c["file"], c["row"]
        if type(tool) is not str or type(file) is not str or not _whole(row):
            raise PackError(f"{where}: a citation that isn't text, text and a whole number")
        if rows is None or tool != last_tool or file != last_file:
            if rows is not None:
                runs(rows, blocks[-1])
            blocks.append([tools.setdefault(tool, len(tools)), files.setdefault(file, len(files))])
            rows, last_tool, last_file = [], tool, file
        rows.append(row)
    if rows is not None:
        runs(rows, blocks[-1])
    return blocks


def pack_occurrences(occurrences, hop, tables, where):
    records = []
    times, phases = tables.times, tables.phases
    allowed, second = (HOP_OCCURRENCE_KEYS, "folds") if hop else (OCCURRENCE_KEYS, "input")
    for i, o in enumerate(occurrences):
        keys = o.keys()
        if not (keys <= allowed and "time" in keys and "cites" in keys and second in keys):
            raise PackError(f"{where}: occurrence {i} has keys {sorted(keys)}")
        cites = o["cites"]
        if not all(_whole(c) and c >= 0 for c in cites):
            raise PackError(f"{where}: occurrence {i} cites something that is no index")
        if hop:
            folds = o["folds"]
            if type(folds) is not list or not all(_whole(f) for f in folds):
                raise PackError(f"{where}: occurrence {i} has folds that are not a list of whole numbers")
            record = [times[o["time"]], list(folds)]
        else:
            if not _whole(o["input"]):
                raise PackError(f"{where}: occurrence {i} has an input that is no whole number")
            record = [times[o["time"]], o["input"]]
        if len(cites) < 3:
            record.extend(cites)
        else:
            runs(cites, record)
        if "phase" in keys:
            phase = o["phase"]
            if type(phase) is not str:
                raise PackError(f"{where}: occurrence {i} has a phase that is not text")
            record.append(-1 - phases.setdefault(phase, len(phases)))
        records.append(record)
    return records


def _packed(casemap, wrap):
    """The casemap/1 map as casemap/2. wrap: what a line's packed value is given as (the lists, or their JSON)."""
    if casemap.get("format") != EXPANDED:
        raise PackError(f"only a {EXPANDED} map can be packed, not {casemap.get('format')!r}")
    if "tables" in casemap:
        raise PackError("the map already has tables")
    tables = Tables(casemap)

    def line(item, hop):
        where = f"{'hop' if hop else 'edge'} {item.get('id')}"
        out = dict(item)
        out["citations"] = wrap(pack_citations(item["citations"], tables, where))
        out["occurrences"] = wrap(pack_occurrences(item["occurrences"], hop, tables, where))
        return out

    edges = [line(e, False) for e in casemap["edges"]]
    hops = [line(h, True) for h in casemap["hops"]] if "hops" in casemap else None
    out = {}
    for key, value in casemap.items():
        if key == "format":
            out["format"] = FORMAT
            out["tables"] = tables.json()
        elif key == "edges":
            out[key] = edges
        elif key == "hops":
            out[key] = hops
        else:
            out[key] = value
    return out


def pack(casemap):
    """A casemap/1 map as a casemap/2 one, as plain lists. The map given is not changed, and what isn't packed is
    shared with it, not copied."""
    return _packed(casemap, lambda value: value)


def pack_for_writing(casemap):
    """The same, each line's packed citations and occurrences already JSON text (Raw), for casemap.py's writers."""
    return _packed(casemap, lambda value: Raw(json.dumps(value, separators=(",", ":"))))


def _table(tables, name):
    table = tables.get(name) if type(tables) is dict else None
    if type(table) is not list or not all(type(v) is str for v in table):
        raise PackError(f"tables.{name} is not a list of text")
    return table


def _at(table, place, what, where):
    if not _whole(place) or not 0 <= place < len(table):
        raise PackError(f"{where}: {place!r} is no place in tables.{what}")
    return table[place]


def expand_citations(blocks, files, tools, where):
    out = []
    for block in blocks:
        if type(block) is not list or len(block) < 3:
            raise PackError(f"{where}: a citation block needs a tool, a file and a row")
        tool, file = _at(tools, block[0], "tools", where), _at(files, block[1], "files", where)
        for row in unrun(block[2:], [], where):
            out.append({"tool": tool, "file": file, "row": row})
    return out


def expand_occurrences(records, hop, times, phases, where):
    out = []
    for i, record in enumerate(records):
        at = f"{where}: occurrence {i}"
        if type(record) is not list or len(record) < 2:
            raise PackError(f"{at} needs a time and {'folds' if hop else 'an input'}")
        occ = {"time": _at(times, record[0], "times", at)}
        rest, phase = record[2:], None
        if rest and _whole(rest[-1]) and rest[-1] < 0:
            phase = _at(phases, -1 - rest.pop(), "phases", at)
        cites = unrun(rest, [], at)
        if any(c < 0 for c in cites):
            raise PackError(f"{at} has a number below zero that is not its last")
        occ["cites"] = cites
        if hop:
            if type(record[1]) is not list or not all(_whole(f) for f in record[1]):
                raise PackError(f"{at} has folds that are not a list of whole numbers")
            occ["folds"] = list(record[1])
        else:
            if not _whole(record[1]):
                raise PackError(f"{at} has an input that is no whole number")
            occ["input"] = record[1]
        if phase is not None:
            occ["phase"] = phase
        out.append(occ)
    return out


def expand(packed):
    """A casemap/2 map as the casemap/1 map it was packed from. A casemap/1 map is returned as it is."""
    if packed.get("format") == EXPANDED:
        return packed
    if packed.get("format") != FORMAT:
        raise PackError(f"not a {FORMAT} map: {packed.get('format')!r}")
    tables = packed.get("tables")
    files, tools, times, phases = (_table(tables, name) for name in TABLES)

    def line(item, hop):
        where = f"{'hop' if hop else 'edge'} {item.get('id')}"
        out = dict(item)
        out["citations"] = expand_citations(item["citations"], files, tools, where)
        out["occurrences"] = expand_occurrences(item["occurrences"], hop, times, phases, where)
        return out

    out = {}
    for key, value in packed.items():
        if key == "format":
            out[key] = EXPANDED
        elif key == "edges":
            out[key] = [line(e, False) for e in value]
        elif key == "hops":
            out[key] = [line(h, True) for h in value]
        elif key != "tables":
            out[key] = value
    return out
