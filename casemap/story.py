"""The story walk-through: the case's Findings Tracker as steps on the case map (casemap/1 `story`).

Standard library only. casemap.py loads this module by path and calls `read` after the edges are built.

Reads the case's Findings Tracker (the standard format, UTF-8 with or without BOM; discover.py finds it) when the
case has one. Each finding becomes one step, ordered by First Seen, then Finding ID, then tracker row.

The matching rule. A finding's Supporting Events name Master Timeline rows, each as
`yyyy-MM-dd HH:mm:ss <Host>`: the row's Date/Time (UTC) and its Host, `;`-separated. An event matches every
timeline row whose Date/Time and Host are exactly that text (surrounding spaces ignored). Several rows can
share a key; all of them match. The step then points at the edge occurrences those rows produced: a timeline
row with a source makes two edges (Source -> Account, Account -> Host) and one occurrence on each, so the
step names both; one with no source is on its Account's activity edge to the Host. Nothing else is matched: no time window, no fuzzy host.

Each event is reported with what it matched, as one of:
- "on the map":            timeline rows matched, and at least one of them is drawn as edges.
- "row not drawn":         timeline rows matched, but none made an edge (a row that names neither account nor source, say,
                           or a row the timeline adapter skipped).
- "no timeline row":       no timeline row has that time and host.
- "host differs in case":  a row has that time and the host spelt with other capitals (WS01 / ws01). It is
                           not matched: CaseMAP keeps values as written and doesn't decide that two
                           spellings are one host. The analyst fixes the tracker or the timeline.
- "malformed":             the text isn't `yyyy-MM-dd HH:mm:ss <Host>`.

A finding whose events reach no edge is still a step, with on_map false ("not on the map").

Findings rows that can't be a step are counted in story.skipped by reason, never guessed: "no finding id",
"duplicate finding id", "no finding text", "bad first seen" (not yyyy-MM-dd HH:mm:ss), "no supporting events",
and "withdrawn" (Status withdrawn: the finding was found wrong, so it isn't part of the story). Every such row but a
withdrawn one is also kept in story.excluded, in tracker order, as written (its ID, Finding and First Seen) with the
reason, and the timeline rows its Supporting Events match (`rows`, by the rule above): it is no step of the
walk-through, but the Activity list's Findings tags those rows with it, or lists it on its own when it matches
none, so no finding is hidden. A row with every cell empty is counted, not kept.
"""

import csv
import importlib.util
import re
from pathlib import Path

_spec = importlib.util.spec_from_file_location("story_report", Path(__file__).with_name("report.py"))
report = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(report)
_spec = importlib.util.spec_from_file_location("story_spans", Path(__file__).with_name("spans.py"))
spans = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(spans)

COL_ID = "Finding ID"
COL_TEXT = "Finding"
COL_FIRST = "First Seen (UTC)"
COL_LAST = "Last Seen (UTC)"
COL_EVENTS = "Supporting Events"
COL_STATUS = "Status"
REQUIRED_COLUMNS = (COL_ID, COL_TEXT, COL_FIRST, COL_EVENTS)

# The timeline's columns this module keys on (the same headers casemap.py reads).
TL_TIME = "Date/Time (UTC)"
TL_HOST = "Host"

TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
EVENT_RE = re.compile(r"^(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) +(?P<host>\S(?:.*\S)?)$")

ON_MAP = "on the map"
NOT_DRAWN = "row not drawn"
NO_ROW = "no timeline row"
CASE_DIFFERS = "host differs in case"
MALFORMED = "malformed"


class FindingsError(Exception):
    """The Findings Tracker can't be read as one (its header is missing a column the story needs)."""


def timeline_index(timeline_rows):
    """(time, host) -> [0-based row indexes], exactly as written, and (time, host casefolded) -> same."""
    exact, folded = {}, {}
    for i, row in enumerate(timeline_rows):
        time = (row.get(TL_TIME) or "").strip()
        host = (row.get(TL_HOST) or "").strip()
        exact.setdefault((time, host), []).append(i)
        folded.setdefault((time, host.casefold()), []).append(i)
    return exact, folded


def refs_json(refs, edge_order):
    """Occurrence refs as casemap/1 writes them: each once, in map order, then by index."""
    return [{"edge": e, "index": i} for e, i in sorted(set(refs), key=lambda r: (edge_order[r[0]], r[1]))]


def match_event(text, exact, folded, refs_by_row, edge_order):
    """One Supporting Events entry -> (its report, the occurrence refs it reaches). The report carries
    its own occurrences, so the viewer can say how many edges each event drew and whether they show."""
    m = EVENT_RE.match(text)
    if not m:
        return {"event": text, "match": MALFORMED, "rows": [], "occurrences": []}, []
    key = (m.group("time"), m.group("host"))
    rows = exact.get(key)
    if not rows:
        match = CASE_DIFFERS if folded.get((key[0], key[1].casefold())) else NO_ROW
        return {"event": text, "match": match, "rows": [], "occurrences": []}, []
    refs = [ref for i in rows for ref in refs_by_row[i]]
    return {"event": text, "match": ON_MAP if refs else NOT_DRAWN, "rows": [i + 1 for i in rows],
            "occurrences": refs_json(refs, edge_order)}, refs


def matched_rows(events, exact):
    """The timeline rows (1-based, sorted, each once) a finding's Supporting Events match by the rule above, whether
    or not it is a step: the Activity list tags them with the finding all the same."""
    found = set()
    for text in events:
        m = EVENT_RE.match(text)
        if m:
            found.update(i + 1 for i in exact.get((m.group("time"), m.group("host")), []))
    return sorted(found)


def read(findings, timeline_rows, refs_by_row, edge_order, window=None):
    """The `story` section, or None when the case has no Findings Tracker (findings: discover.py's Pick, or None).

    timeline_rows: the Master Timeline's rows as read (dicts). refs_by_row: for each of them, the
    occurrences it produced, as (edge id, index into that edge's occurrences). edge_order: edge id -> its
    position in the map, so a step lists its edges in map order. window: the case window, (first, last) or None.
    """
    if findings is None:
        return None
    path = findings.path
    header, reader = findings.dictionaries()
    missing = [c for c in REQUIRED_COLUMNS if c not in header]
    if missing:
        raise FindingsError(f"{path} is missing columns: {', '.join(missing)}")
    rows = list(reader)

    exact, folded = timeline_index(timeline_rows)
    skipped, seen, steps = {}, set(), []

    span, outside = spans.Span(), []  # every row's First Seen; the findings outside the case window
    excluded = []  # findings rows that can't be steps and aren't withdrawn, as written, for the Activity list

    def skip(reason):
        skipped[reason] = skipped.get(reason, 0) + 1

    for n, row in enumerate(rows):
        get = lambda col: (row.get(col) or "").strip()  # noqa: E731
        fid, text, first = get(COL_ID), row.get(COL_TEXT) or "", get(COL_FIRST)
        events = [p.strip() for p in (row.get(COL_EVENTS) or "").split(";") if p.strip()]
        span.add_text(first)
        far = spans.finding_outside(first, get(COL_LAST), window)
        if far and get(COL_STATUS).lower() != "withdrawn":
            outside.append({"row": n + 1, "finding": fid, **far})

        def exclude(reason, n=n, row=row, get=get, fid=fid, text=text, first=first, events=events):
            skip(reason)
            blank = not any(v.strip() for v in row.values() if isinstance(v, str))
            if get(COL_STATUS).lower() != "withdrawn" and not blank:
                excluded.append({"row": n + 1, "finding": fid, "text": text, "first_seen": first, "reason": reason,
                                 "rows": matched_rows(events, exact)})

        if not fid:
            exclude("no finding id")
        elif fid in seen:
            exclude("duplicate finding id")
        elif not text.strip():
            exclude("no finding text")
        elif get(COL_STATUS).lower() == "withdrawn":
            seen.add(fid)
            skip("withdrawn")
        elif not TIME_RE.match(first):
            seen.add(fid)
            exclude("bad first seen")
        elif not events:
            seen.add(fid)
            exclude("no supporting events")
        else:
            seen.add(fid)
            reports, refs = [], set()
            for ev in events:
                report, reached = match_event(ev, exact, folded, refs_by_row, edge_order)
                reports.append(report)
                refs.update(reached)
            edges = sorted({r[0] for r in refs}, key=edge_order.get)
            step = {"finding": fid, "text": text, "first_seen": first}
            if TIME_RE.match(get(COL_LAST)):
                step["last_seen"] = get(COL_LAST)
            step.update({"on_map": bool(refs), "events": reports, "edges": edges,
                         "occurrences": refs_json(refs, edge_order)})
            steps.append((first, fid, n, step))

    steps.sort(key=lambda s: s[:3])
    return {
        "file": findings.rel,
        "rows": len(rows),
        **span.record(len(rows)),
        **({"outside": outside} if outside else {}),
        "steps": [s[3] for s in steps],
        "skipped": {"total": sum(skipped.values()), "by_reason": dict(sorted(skipped.items()))},
        "excluded": excluded,
    }


# Why a finding is no step, as the report says it, in the order it lists them.
LEFT_OUT = (("no finding id", "no Finding ID"), ("duplicate finding id", "a Finding ID an earlier row has"),
            ("no finding text", "no Finding text"), ("blank first seen", "First Seen is blank"),
            ("bad first seen", "First Seen isn't a time written yyyy-MM-dd HH:mm:ss"),
            ("no supporting events", "no Supporting Events"))


def why_left_out(finding):
    """The reason for the report: a blank First Seen (the map's reason is `bad first seen` for both) is said as one."""
    blank = finding["reason"] == "bad first seen" and not finding["first_seen"]
    return "blank first seen" if blank else finding["reason"]


def summary(section):
    """The report's story lines."""
    if section is None:
        return []
    steps, excluded = section["steps"], section["excluded"]
    off = [s["finding"] for s in steps if not s["on_map"]]
    lines = [f"story: {len(steps)} findings from {section['rows']} Findings Tracker rows, "
             f"{len(steps) - len(off)} on the map, {len(off)} not on the map"
             + (f": {report.some(off, where='casemap.json, story.steps')}" if off else "")]
    if excluded:
        lines.append(f"{report.PROBLEM}{report.plural(len(excluded), 'finding')} left out of the walk-through:")
        for reason, text in LEFT_OUT:
            found = [f for f in excluded if why_left_out(f) == reason]
            if found:
                named = (f"{f['finding']} (row {f['row']})" if f["finding"] else f"row {f['row']}" for f in found)
                lines.append(f"{report.PROBLEM}  {text}: {report.some(named, where='casemap.json, story.excluded')}")
    withdrawn = section["skipped"]["by_reason"].get("withdrawn", 0)
    blank = section["skipped"]["total"] - withdrawn - len(excluded)
    for n, what in ((withdrawn, "withdrawn"), (blank, "blank")):
        if n:
            lines.append(f"story: {report.plural(n, f'{what} Findings Tracker row')} left out")
    return lines
