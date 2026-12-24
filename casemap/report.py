"""The build report's shape: what comes first, how long a list may get, and how copies of a list compare.

Standard library only. casemap.py and the modules that write report lines load this one by path. The words of each line
stay with the module that knows the fact. docs/reference.md ("The build report") says what the report holds.

Problems first. A module marks a line that says the map shows less, or other, than the case's files hold by starting it
with PROBLEM. `arrange` moves those under one heading, right after the inputs, and takes the mark off.

Short lists. A line names the first few and counts the rest (`some`), and says where the rest are: `--list-candidates`,
or a field of casemap.json. Nothing is only counted.
"""

import csv
from pathlib import PurePosixPath

PROBLEM = "! "
SHOWN = 10       # items a list in the report names before it counts the rest
ROWS_SHOWN = 5   # row numbers a line names before it counts the rest
FOLDERS_SHOWN = 3
COMPARE_BYTES = 256 * 1024 * 1024  # copies of the case's lists read to compare them, in one build

CHECK_FIRST = "check first (each of these changes what the map shows):"
WHAT_WAS_READ = "what was read:"
WHAT_IT_SHOWS = "what the map shows:"


def plural(n, one, many=None):
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def some(items, shown=SHOWN, where="", sep=", "):
    """The first few of a list, then how many more there are and where to find them."""
    items = list(items)
    rest = len(items) - shown
    if rest <= 0:
        return sep.join(items)
    return sep.join(items[:shown]) + f" and {rest:,} more" + (f" ({where})" if where else "")


def rows_text(rows, count=None, shown=ROWS_SHOWN):
    """'row 4' or 'rows 4, 9 and 12 more'. count: how many there are, when rows holds only the first of them."""
    rows = list(rows)
    count = len(rows) if count is None else count
    text = ", ".join(str(r) for r in rows[:shown])
    rest = count - len(rows[:shown])
    return ("row " if count == 1 else "rows ") + text + (f" and {rest:,} more" if rest else "")


def folders_text(rels):
    """The folders some files are in, the one with most first: 'Backup (12), Notes and 4 more folders'."""
    count = {}
    for rel in rels:
        folder = PurePosixPath(rel).parent.as_posix()
        folder = "the case root" if folder == "." else folder
        count[folder] = count.get(folder, 0) + 1
    ranked = sorted(count.items(), key=lambda x: (-x[1], x[0]))
    named = [f"{folder} ({n:,})" if n > 1 else folder for folder, n in ranked[:FOLDERS_SHOWN]]
    rest = len(ranked) - len(named)
    if rest:
        named.append(plural(rest, "more folder"))
    return named[0] if len(named) == 1 else ", ".join(named[:-1]) + " and " + named[-1]


def arrange(read, shows):
    """The report after its head: the problems, then what was read, then what the map shows. read, shows: lines."""
    shows = [line if line.startswith(PROBLEM) else "  " + line for line in shows]
    lines = [*read, *shows]
    problems = ["  " + line[len(PROBLEM):] for line in lines if line.startswith(PROBLEM)]
    out = ["", CHECK_FIRST, *problems] if problems else []
    for heading, part in ((WHAT_WAS_READ, read), (WHAT_IT_SHOWS, shows)):
        part = [line for line in part if not line.startswith(PROBLEM)]
        if part:
            out += ["", heading, *part]
    return out


# ---- copies of one list -----------------------------------------------------------------------------------------

def count_rows(path, access):
    """Data rows in a CSV (blank lines aren't rows, as the builder counts them), or None when it can't be read."""
    try:
        with access.open(path, "compare", "r", encoding="utf-8", errors="replace", newline="") as f:
            return max(0, sum(1 for record in csv.reader(f) if record) - 1)
    except (OSError, ValueError, csv.Error):
        return None


def same_bytes(a, b, access):
    try:
        with access.open(a, "compare", "rb", codec=access.UTF_8) as x, \
                access.open(b, "compare", "rb", codec=access.UTF_8) as y:
            while True:
                left, right = x.read(access.BUFFER), y.read(access.BUFFER)
                if left != right:
                    return False
                if not left:
                    return True
    except (OSError, ValueError):
        return False


class Copy:
    """How another file that reads as a list compares with the one used. age: 'older', 'newer' or 'the same date', by
    the files' modified times. rows: how many more it has (negative: fewer), or None when that wasn't counted."""

    def __init__(self, same=False, age=None, rows=None):
        self.same, self.age, self.rows = same, age, rows

    @property
    def ahead(self):
        """Newer and longer than the file used, so the one used may be the stale one."""
        return not self.same and self.age == "newer" and (self.rows or 0) > 0

    def kind(self):
        """What it is counted under when there are many."""
        if self.same:
            return "same contents"
        if self.age is None:
            return "not compared"
        rows = ("rows not counted" if self.rows is None else "as many rows but other contents" if not self.rows else
                "more rows" if self.rows > 0 else "fewer rows")
        return f"{self.age}, {rows}"

    def text(self):
        if self.same or not self.rows:
            return self.kind()
        return f"{self.age}, {plural(abs(self.rows), 'row')} {'more' if self.rows > 0 else 'fewer'}"


KIND_ORDER = ("same contents", "newer", "the same date", "older", "not compared")


def compare(used, others, access, budget=COMPARE_BYTES):
    """([a Copy for each of others], the bytes of budget left). used, others: paths. The dates always compare; the
    contents only while the budget lasts."""
    try:
        base = used.stat()
    except OSError:
        return [Copy() for _ in others], budget
    used_rows, out = None, []
    for path in others:
        try:
            st = path.stat()
        except OSError:
            out.append(Copy())
            continue
        now, then = int(st.st_mtime), int(base.st_mtime)
        copy = Copy(age="newer" if now > then else "older" if now < then else "the same date")
        out.append(copy)
        cost = st.st_size + (base.st_size if used_rows is None or st.st_size == base.st_size else 0)
        if cost > budget:
            continue
        budget -= cost
        if st.st_size == base.st_size and same_bytes(used, path, access):
            copy.same = True
            continue
        if used_rows is None:
            used_rows = count_rows(used, access)
        rows = count_rows(path, access)
        if rows is not None and used_rows is not None:
            copy.rows = rows - used_rows
    return out, budget


def copies_text(copies):
    """Many copies in one line: '3 same contents; 1 newer, more rows; 20 older, fewer rows'."""
    count = {}
    for copy in copies:
        count[copy.kind()] = count.get(copy.kind(), 0) + 1
    rank = lambda kind: next(i for i, k in enumerate(KIND_ORDER) if kind.startswith(k))  # noqa: E731
    return "; ".join(f"{n:,} {kind}" for kind, n in sorted(count.items(), key=lambda x: (rank(x[0]), x[0])))
