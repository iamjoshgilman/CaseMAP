"""What time each source covers, the case window, and what falls outside it (#132). Standard library only.

docs/reference.md ("What time each source covers") has the rules. In short:

- A source's times are its rows': every row read, whether or not the map draws it. A row whose time can't be read is
  left out of the first and last, and counted. They say what the file holds, never what was asked of the export.
- A sign-in file with exactly EXPORT_CAP records may have been cut off by the Entra portal's download limit. The count is
  the file's own, before copies are joined or rows skipped. It is a hint: a file can hold that many by chance.
- The case window is the timeline's span, or what the inputs manifest sets (`case_window`). Coverage is judged against it,
  so a sign-in or a finding outside it never stretches it. They are counted, and the findings named.
- A few timeline rows far from the rest are pointed out (`apart`), and the page opens on the rest. No row is dropped.

Times are UTC text, `yyyy-MM-dd HH:mm:ss`, which sorts in time order.
"""

import importlib.util
import re
from datetime import datetime, timedelta
from pathlib import Path

_spec = importlib.util.spec_from_file_location("spans_report", Path(__file__).with_name("report.py"))
report = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(report)

TIME_RE = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")
# "You can download up to 100,000 sign-in or provisioning records per file":
# https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-download-logs
EXPORT_CAP = 100_000
APART_GAP = timedelta(days=30)  # an empty stretch at least this long can set rows apart
APART_ROWS = 5                  # at most this many rows are "a few"
APART_TIMES = 5                 # and the rest are at least this many times as many


class Span:
    """The first and last of the times added, how many there were, and how many fall outside the window (or None)."""

    __slots__ = ("first", "last", "count", "before", "after", "window")

    def __init__(self, window=None):
        self.first = self.last = None
        self.count = self.before = self.after = 0
        self.window = window

    def add(self, time):
        """time: UTC text in the map's form, or None for a row that has none."""
        if time is None or len(time) != 19:  # a year before 1000 isn't written with four digits
            return
        self.count += 1
        if self.first is None:
            self.first = self.last = time
        elif time < self.first:
            self.first = time
        elif time > self.last:
            self.last = time
        if self.window:
            if time < self.window[0]:
                self.before += 1
            elif time > self.window[1]:
                self.after += 1

    def add_text(self, text):
        """A list's own cell: counted when it is written as a time."""
        text = (text or "").strip()
        self.add(text if TIME_RE.fullmatch(text) else None)

    def record(self, rows):
        """casemap.json's `times`, and `outside` when a time is outside the window. rows: how many were read."""
        times = {"first": self.first, "last": self.last} if self.count else {}
        if rows > self.count:
            times["no_time"] = rows - self.count
        outside = {k: n for k, n in (("before", self.before), ("after", self.after)) if n}
        return {"times": times, **({"outside": outside} if outside else {})}


def moment(text):
    """The time as a datetime, or None: the form can hold a day no calendar has."""
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def length(first, last):
    """How long it is from one time to another, in words: '23 hours', '17 months'. '' when it can't be told."""
    a, b = moment(first), moment(last)
    if a is None or b is None:
        return ""
    seconds = int((b - a).total_seconds())
    for limit, size, word in ((120, 1, "second"), (7200, 60, "minute"), (172800, 3600, "hour"), (5184000, 86400, "day")):
        if seconds < limit:
            return report.plural(seconds // size, word)
    return report.plural(int(seconds / 2629800 + 0.5), "month")  # the average month, 30.4375 days


def words(rows, times):
    """'2,027 rows, 2026-11-01 08:00:00 to 2026-11-09 12:00:00 UTC (8 days); 3 with no readable time'."""
    text = report.plural(rows, "row")
    missing = times.get("no_time", 0)
    if "first" not in times:
        return text + (", none with a readable time" if rows else "")
    text += f", {between(times)}"
    return text + (f"; {missing:,} with no readable time" if missing else "")


def between(times):
    first, last = times["first"], times["last"]
    if first == last:
        return f"all at {first} UTC"
    lasting = length(first, last)
    return f"{first} to {last} UTC" + (f" ({lasting})" if lasting else "")


def together(sources):
    """Several files in one line: their rows, the times they cover between them, and the shortest and longest (a file
    whose times are all one says nothing about where an export stopped)."""
    timed = [s["times"] for s in sources if "first" in s["times"]]
    text = report.plural(sum(s["rows"] for s in sources), "row")
    if not timed:
        return text
    text += ", " + between({"first": min(t["first"] for t in timed), "last": max(t["last"] for t in timed)})
    each = sorted((b - a, length(t["first"], t["last"])) for t in timed
                  if t["first"] != t["last"] and (a := moment(t["first"])) and (b := moment(t["last"])))
    if len(each) > 1 and each[0][1] != each[-1][1]:
        text += f"; one file spans {each[0][1]}, another {each[-1][1]}"
    return text


def apart(times):
    """The few timeline rows far from the rest, or None: {"first", "last", "rows"} of the rest, and `before` {"rows",
    "last"} or `after` {"rows", "first"}, or both. times: every row's that is a time.

    The rows are split at every empty stretch of APART_GAP or more, and the largest group is the rest (the later of two
    as large). The others are a few when they are at most APART_ROWS and the rest are APART_TIMES as many. They are worth
    pointing out when the whole is at least twice as long as the rest: it is mostly empty.
    """
    times = sorted(times)
    if not times:
        return None
    ends = moment(times[0]), moment(times[-1])
    if None not in ends and ends[1] - ends[0] < APART_GAP:
        return None  # the usual case, without a look at every row
    dated = [(at, t) for t in times if (at := moment(t)) is not None]
    if not dated:
        return None
    starts = [0] + [i for i in range(1, len(dated)) if dated[i][0] - dated[i - 1][0] >= APART_GAP] + [len(dated)]
    size, start = max((end - start, start) for start, end in zip(starts, starts[1:]))
    end = start + size
    others = len(dated) - size
    if not others or others > APART_ROWS or size < others * APART_TIMES:
        return None
    if dated[-1][0] - dated[0][0] < 2 * (dated[end - 1][0] - dated[start][0]):
        return None
    out = {"first": dated[start][1], "last": dated[end - 1][1], "rows": size}
    if start:
        out["before"] = {"rows": start, "last": dated[start - 1][1]}
    if end < len(dated):
        out["after"] = {"rows": len(dated) - end, "first": dated[end][1]}
    return out


def case_window(window, by_manifest, times):
    """casemap.json's `case_window`. window: (first, last) or None; times: the timeline's, for `apart`."""
    out = {"by": "manifest" if by_manifest else "timeline"}
    if window:
        out.update(first=window[0], last=window[1])
    found = apart(times)
    if found:
        out["apart"] = found
    return out


def finding_outside(first_seen, last_seen, window):
    """How a finding falls outside the window: {"seen": first or last, "time", "side"}, or None. Its First Seen speaks
    first, and its Last Seen when that is inside or isn't a time."""
    for seen, text in (("first", first_seen), ("last", last_seen)):
        if window and TIME_RE.fullmatch(text) and not window[0] <= text <= window[1]:
            return {"seen": seen, "time": text, "side": "before" if text < window[0] else "after"}
    return None


# ---- the report ---------------------------------------------------------------------------------------------------

def capped_lines(sources):
    """The files that may stop at an export limit, for `check first`."""
    capped = [s for s in sources if "export_cap" in s]
    if not capped:
        return []
    one = len(capped) == 1
    lines = [f"{report.PROBLEM}{report.plural(len(capped), 'sign-in file')} {'holds' if one else 'hold'} exactly "
             f"{EXPORT_CAP:,} records, the most the Entra portal puts in one download. "
             f"{'It' if one else 'They'} may have been cut off there. This is a hint, not a fact:"]
    lines += [f"{report.PROBLEM}  {s['file']}: {between(s['times']) if 'first' in s['times'] else 'no readable time'}"
              for s in capped[:report.SHOWN]]
    if capped[report.SHOWN:]:
        lines.append(f"{report.PROBLEM}  and {len(capped) - report.SHOWN} more (casemap.json, sources.export_cap)")
    return lines


def sides(before, after):
    return " and ".join(f"{n:,} {side}" for n, side in ((before, "before it"), (after, "after it")) if n)


def report_lines(casemap):
    """The case window, and what falls outside it."""
    window = casemap["case_window"]
    timeline = next(s for s in casemap["sources"] if s["adapter"] == "timeline")
    lines = apart_lines(window)
    if "first" not in window:
        return lines + ["no case window: the timeline has no time to compare"]
    why = "the timeline's span"
    if window["by"] == "manifest":
        times = timeline["times"]
        why = (f"set in {casemap['inputs']['manifest']}, and coverage is judged against it; the timeline "
               + (f"runs {times['first']} to {times['last']}" if "first" in times else "has no time"))
    lines.append(f"case window {window['first']} to {window['last']} ({why})")
    for what, sources in (("timeline rows", [timeline]),
                          ("sign-ins", [s for s in casemap["sources"] if s["adapter"] == "entra"])):
        out = [s for s in sources if "outside" in s]
        if out:
            line = f"{what} outside the case window: " + sides(*(sum(s["outside"].get(k, 0) for s in out)
                                                                 for k in ("before", "after")))
            if what == "sign-ins":
                line += f", in {out[0]['file'] if len(out) == 1 else report.plural(len(out), 'file')}"
            lines.append(line)
    out = (casemap.get("story") or {}).get("outside", [])
    if out:
        lines.append(f"{report.PROBLEM}{report.plural(len(out), 'finding')} {'is' if len(out) == 1 else 'are'} outside the "
                     "case window, which stays as it is:")
        lines += [f"{report.PROBLEM}  {f['finding'] + ' (row ' + str(f['row']) + ')' if f['finding'] else 'row ' + str(f['row'])}: "
                  f"{f['seen']} seen {f['time']}, {f['side']} it" for f in out[:report.SHOWN]]
        if out[report.SHOWN:]:
            lines.append(f"{report.PROBLEM}  and {len(out) - report.SHOWN} more (casemap.json, story.outside)")
    return lines


def apart_lines(window):
    found = window.get("apart")
    if not found:
        return []
    said = []
    for side, a, b in (("before", found.get("before", {}).get("last"), found["first"]),
                       ("after", found["last"], found.get("after", {}).get("first"))):
        if side in found:
            n = found[side]["rows"]
            said.append(f"{report.plural(n, 'timeline row')} {'is' if n == 1 else 'are at least'} {length(a, b)} {side} "
                        "the rest")
    line = (f"{report.PROBLEM}{', and '.join(said)} ({found['first']} to {found['last']}). The page opens on the rest, and "
            "its Full span button shows everything")
    if window["by"] == "timeline":
        line += (". The case window takes in the empty stretch, so coverage can look worse than it is: check the time, or "
                 "set case_window in casemap.inputs.json")
    return [line]
