"""Find a case's inputs by what they are, not where they are (ADR 0008, docs/inputs.md). Standard library only.

casemap.py calls `find` once, with the case root, before anything is read. Every other module takes its file
from the `Inputs` this returns. The conventional paths (Work/deliverables/Master_Timeline.csv and the rest) live
here and nowhere else, and only as a tie-breaker.

Roles. A single-file role is one of the case's own lists: the Master Timeline, Host Scope, IOC List, Findings
Tracker and the analyst's aliases file. A CSV is a candidate for a role when its header row holds every field the
role's module requires (FIELDS: each field has a canonical name and the names it is also known by). Header names
are compared case-folded, with whitespace, `_` and `-` ignored, so `EventID`, `event_id` and `Event ID` are one
name. A field takes the first of its names the header has, in FIELDS' order, and a column serves one field only.
The aliases file is the analyst's own format, so it has no other names and no other columns. Entra sign-in logs
are many files: `.json` and `.jsonl` files use json_format's content test, never their suffix, to choose an array
or JSON Lines. That test reads at most SNIFF_BYTES once and keeps the answer with the file (file_format), so a
later check, including the carry pass, does not read it again. Every array is offered to entra.py. An array
whose first 100 complete values in that prefix are not sign-ins is other JSON and is not read further. Recognition
never reads past that cap. When the first record is cut off, the complete top-level keys already in the prefix
decide it: if they are a sign-in, the normal input read takes the file; if they are not, the file is named and
not read, and the report says the manifest can name it as sign-ins. A key inside a nested value, or text inside
a string, does not count. A later record cut off the same way is named and not read. A discovered file is read
as an input only when its decision is sign-ins. Every other decision, including a broken array and any decision
added later, stops at the prefix and the report says why. A file the manifest names is the only other read.
JSON Lines are offered when their first JSONL_SNIFF_LINES non-blank lines, within SNIFF_BYTES, are each a JSON
object with the sign-in shape, and they follow the same rule. Decoding a value catches ValueError (which covers
JSONDecodeError and UnicodeDecodeError) and RecursionError, and that failure is a decision: an array that cannot
be decoded is unreadable, a JSON Lines record that cannot be decoded is not a sign-in line, and a cut-off key that
cannot be decoded is not a key. MemoryError is not a decision. None of these failures stops the build. Unreadable
formats are named in the build report; other JSON files are counted together.

Picking one. When several files qualify for a single-file role, the first rule that tells them apart picks:
  1. the conventional location (CONVENTIONAL, relative to the root; the aliases file's is in the output folder),
  2. the conventional name (that location's file name, letters case-folded),
  3. the shallowest path,
  4. the newest (modified time),
and last, the path's text, so a tie never depends on the disk. When none qualifies, a file at the conventional
location or with the conventional name is taken anyway, so its module names the columns it lacks (the old error);
otherwise the role is absent. For a role left without a file, the files that hold at least two thirds (and at least
two) of its required fields are reported as near misses, the closest NEAR_SHOWN first: what an inputs manifest
would name. Nothing is picked silently: the report names each pick and why, then counts the other files that
read as that role. A close call (discovery picked, and not because a file sat at the conventional location) also
names the closest RUNNERS_SHOWN. `--list-candidates` names every other file. The map's `inputs` record keeps
every candidate either way.

What beats discovery: a flag (`--timeline` and so on), then the inputs manifest (`casemap.inputs.json` at the root
or in the output folder, or `--inputs`), then discovery. The manifest is
checked strictly: every problem is reported, and none is guessed past.

The walk. The root is walked once with os.scandir. Only `.csv`, `.json` and `.jsonl` files are opened, and only their
first SNIFF_BYTES, once. Nothing else is opened: disk images, memory, archives and other binaries (E01, vmdk, raw, mem,
zip and the like) are never read, only listed by name. A link is never followed out of the root (it is reported), and
a linked folder is never walked (what it holds inside the root is walked where it really is). These folders are
pruned unwalked (PRUNE): version-control and tool caches, names starting with `$` (NTFS system folders such as
$Recycle.Bin, $Extend), System Volume Information, volume shadow copies (HarddiskVolumeShadowCopy*), a folder
named as an upper-case drive letter alone (`C`, `D`: a triage tool's copy of a raw volume) and a folder whose name holds `%3A`
(a URL-encoded drive, as Velociraptor names one), and `.casemap-*` output staging folders. The output folder is
never walked, except that its aliases file and its manifest are inputs.

Citations. A citation's file (as the timeline or entra.py writes it, `\\` or `/`) is looked up relative to each
base: the case root, <root>/Parsed, and every folder under which the walk saw a file at that relative path (the
evidence folders). The bases where a file exists are kept. One real file: it resolves. Several distinct real
files: the citation is ambiguous, and is reported and not read. An absolute path, a `..` or a drive letter is
never looked up; a file whose real path leaves the real root is not read; nothing in the output folder, and no
file the builder took as one of the case's own lists (an input above), is evidence.
"""

import csv
import fnmatch
import importlib.util
import io
import json
import os
import re
import sys
import time
from pathlib import Path, PurePosixPath

# Every real path is resolved here (a test stands a Windows junction in for it): links, and on Windows directory
# junctions and other reparse points, are all followed by os.path.realpath (Python 3.8+).
_realpath = os.path.realpath


def _load_access():
    """The one access module, even when this file is loaded more than once (`python -I` loads it by path)."""
    name = "casemap_access"
    module = sys.modules.get(name)
    if module is not None:
        return module
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name("access.py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


access = _load_access()

SNIFF_BYTES = 64 * 1024
JSONL_SNIFF_LINES = 3  # first non-blank JSON Lines records that must each have the sign-in shape to be offered
DETECT_RECORDS = 100   # complete array values the prefix may read before calling a file other JSON
# Every decision the prefix can return. A discovered file is an input read only when the decision is
# sign-ins. Adding a name fails the allowlist test until that decision has a row.
ARRAY_DECISIONS = ("signins", "other", "more", "broken")
LINE_DECISIONS = ("signins", "other", "unrecognised")
ARRAY_SIGNINS, ARRAY_OTHER, ARRAY_MORE, ARRAY_BROKEN = ARRAY_DECISIONS
LINE_SIGNINS, LINE_OTHER, LINE_UNRECOGNISED = LINE_DECISIONS
MALFORMED_SHOWN = 20   # a JSON Lines file's unreadable lines listed by number (all are counted)
MANIFEST = "casemap.inputs.json"
MANIFEST_FORMAT = "casemap-inputs/1"

# (role, name in the report, conventional location relative to the root; None: in the output folder)
ROLES = (
    ("timeline", "Master Timeline", "Work/deliverables/Master_Timeline.csv"),
    ("host_scope", "Host Scope", "Work/deliverables/Host_Scope.csv"),
    ("ioc_list", "IOC List", "Work/deliverables/IOC_List.csv"),
    ("findings", "Findings Tracker", "Work/deliverables/Findings_Tracker.csv"),
    ("aliases", "aliases", None),
)
SINGLE = tuple(r for r, _, _ in ROLES)
ROLE_NAME = {r: n for r, n, _ in ROLES}
ROLE_NAME["entra"] = "Entra sign-ins"
ROLE_A = {"timeline": "a Master Timeline", "host_scope": "a Host Scope", "ioc_list": "an IOC List",
          "findings": "a Findings Tracker", "aliases": "an aliases file"}
NEAR_SHOWN = 10    # near misses named per role, when it has no file
RUNNERS_SHOWN = 3  # runners-up named when a weaker rule than the conventional location decided
ALIASES_NAME = "aliases.csv"
FLAGS = {"timeline": "--timeline", "host_scope": "--host-scope", "ioc_list": "--ioc-list", "findings": "--findings",
         "aliases": "--aliases"}

# Per role: (canonical name, required, other names). The canonical names are the standard columns the modules
# read; the required ones are those the module can't work without.
FIELDS = {
    "timeline": (
        ("Date/Time (UTC)", True, ("Date/Time", "DateTime (UTC)", "DateTime", "Timestamp (UTC)", "Timestamp",
                                   "Time (UTC)", "UTC Time", "Event Time (UTC)", "Event Time", "Time")),
        ("Host", True, ("Hostname", "Host Name", "Computer", "Computer Name", "System", "Target Host", "Device Name",
                        "Endpoint")),
        ("User", True, ("Username", "User Name", "Account", "Account Name", "Target User", "User Account")),
        ("Source IP", True, ("Source IP Address", "Src IP", "Source Address", "Remote IP", "Client IP")),
        ("Source Host", True, ("Source Hostname", "Src Host", "Source Computer", "Source Workstation",
                               "Workstation Name", "Remote Host", "Client Name")),
        ("Artifact", True, ("Artifact Type", "Source Artifact", "Log Source", "Data Source", "Source")),
        ("Evidence (file : row)", True, ("Evidence", "Evidence File", "Citation", "Citations", "Source File",
                                         "Reference")),
        ("Event ID", True, ("EID", "Event Code")),
        ("Event", False, ("Event Description", "Activity", "Summary")),
        ("Detail", False, ("Details", "Description")),
        ("Confidence", False, ("Confidence Level", "Certainty")),
        ("Phase", False, ("Attack Phase", "Kill Chain Phase", "Stage")),
    ),
    "host_scope": (
        ("Host", True, ("Hostname", "Host Name", "Computer", "Computer Name", "System", "Asset", "Device Name")),
        ("Role", True, ("Host Role", "System Role", "Function", "Purpose")),
        ("IP Address", True, ("IP Addresses", "IP Address(es)", "IP", "IPs", "Address", "IPv4")),
        ("Status", False, ("State", "Host Status", "Compromise Status")),
        ("First Seen (UTC)", False, ("First Seen", "First Observed", "First Activity (UTC)", "First Activity")),
        ("Last Seen (UTC)", False, ("Last Seen", "Last Observed", "Last Activity (UTC)", "Last Activity")),
        ("Collected (UTC)", False, ("Collected", "Collection Time (UTC)", "Collection Time", "Collected At")),
        ("Security Log Covers", False, ("Security Log Coverage", "Security Logs Cover", "Security Log Cover",
                                        "Security Log")),
        ("TS Logs Cover", False, ("TS Log Covers", "TS Logs Coverage", "TS Log Coverage",
                                  "Terminal Services Logs Cover", "RDP Logs Cover")),
        ("Other Coverage", False, ("Other Logs Cover", "Other Log Coverage", "Other Logs")),
        ("Log Cleared", False, ("Logs Cleared", "Log Clear", "Cleared")),
        ("Still In?", False, ("Still In", "Attacker Still In", "Still Present")),
    ),
    "ioc_list": (
        ("Type", True, ("IOC Type", "Indicator Type")),
        ("Indicator", True, ("IOC", "Indicator Value", "Value", "Observable")),
        ("Context", True, ("Description", "Notes", "Comment")),
        ("Confidence", True, ("Confidence Level",)),
        ("Action", False, ("Recommended Action",)),
    ),
    "findings": (
        ("Finding ID", True, ("Finding #", "Finding No", "ID")),
        ("Finding", True, ("Title", "Summary")),
        ("First Seen (UTC)", True, ("First Seen", "First Observed", "Start (UTC)", "Start")),
        ("Supporting Events", True, ("Events", "Timeline Events", "Supporting Evidence")),
        ("Last Seen (UTC)", False, ("Last Seen", "Last Observed", "End (UTC)", "End")),
        ("Status", False, ("State",)),
        ("Accounts", False, ("Account", "Users")),
    ),
    "aliases": (
        ("Group", True, ()),
        ("Name", True, ()),
        ("Note", False, ()),
    ),
}

PRUNE = {".git", ".svn", ".hg", "node_modules", "__pycache__", ".venv", "system volume information"}
# A citation is looked for in other folders only when it names one of these kinds of file (what can be cited by row).
CITABLE = {".csv", ".tsv", ".txt", ".log", ".json", ".jsonl"}


class InputError(Exception):
    """The inputs can't be settled: a flag or the manifest names something wrong, or two manifests."""


def norm(name):
    """A header name as compared: case-folded, whitespace, `_` and `-` dropped."""
    return re.sub(r"[\s_\-]+", "", name).casefold()


def pruned(name):
    low = name.casefold()
    return (low in PRUNE or name.startswith("$") or low.startswith(("harddiskvolumeshadowcopy", ".casemap-"))
            or "%3a" in low or (len(name) == 1 and "A" <= name <= "Z"))


def others_count(role, n):
    """One report line counting files that read as this role and were not used."""
    name = ROLE_A[role]
    if n == 1:
        return (f"    1 other file also reads as {name} and was not used: "
                "--list-candidates shows it")
    return (f"    {n} other files also read as {name} and were not used: "
            "--list-candidates shows them")


def read_header(path):
    """A CSV's header row as written (cells stripped), from its first SNIFF_BYTES, or None when it has none."""
    try:
        with access.open(path, "recognise", "rb") as f:
            head = f.read(SNIFF_BYTES)
    except OSError:
        return None
    head = head.removeprefix(b"\xef\xbb\xbf")
    end = len(head)
    for sep in (b"\n", b"\r"):
        i = head.find(sep)
        if 0 <= i < end:
            end = i
    line = head[:end]
    if not line.strip():
        return None
    try:
        text = line.decode("utf-8")
    except UnicodeDecodeError:
        return None
    try:
        row = next(csv.reader(io.StringIO(text)), None)
    except csv.Error:
        return None
    return [c.strip() for c in row] if row else None


class Format:
    """What one prefix read decided. Kept with the file until its size or mtime changes."""

    __slots__ = ("format", "signin_lines", "any_lines", "array", "first_open", "oversized_rejected")

    def __init__(self, format, signin_lines, any_lines, array, first_open):
        self.format = format            # "array", "lines" or None
        self.signin_lines = signin_lines
        self.any_lines = any_lines
        self.array = array              # one of ARRAY_DECISIONS, or None when the file is not an array
        self.first_open = first_open    # the first array value did not complete in the prefix
        self.oversized_rejected = False # the prefix could not settle the file, and it was not read


def large_record_note(first_open):
    """Why a file the prefix could not settle was not taken. The report names the file with this text."""
    cap = f"{SNIFF_BYTES // 1024} KiB"
    if first_open:
        return f"first record is larger than {cap}; the manifest can name it as sign-ins"
    return f"a later record is larger than {cap}; the manifest can name it as sign-ins"


def json_format(path):
    """Choose the record format by its first non-blank byte, ignoring a leading UTF-8 BOM.

    `array`: a top-level array; `lines`: JSON objects, one per line. The readers validate the records.
    None: neither opening shape within SNIFF_BYTES (also covers empty files). The suffix never decides.
    The answer is read once and reused (file_format) until the file's size or mtime changes.
    """
    return file_format(path)


def file_format(path):
    """``array``, ``lines`` or None. `json_format`'s answer, decided once and kept with the file.

    Carry can call this instead of reading the file again to learn its format.
    """
    return file_decision(path).format


def file_decision(path):
    """The prefix decision for ``path``, from a cache on the shared access module when it is still current."""
    cached = access.cached_format(path)
    if cached is not None:
        return cached
    st = os.stat(path)
    with access.open(path, "recognise", "rb") as handle:
        head = handle.read(SNIFF_BYTES)
    found = _decide(head, st.st_size > len(head))
    access.remember_format(path, st.st_size, st.st_mtime_ns, found)
    return found


def signin_shaped(item):
    """The sign-in shape entra.py's is_signin tests (a test holds the two together): an object with createdDateTime,
    and ipAddress or status."""
    return isinstance(item, dict) and "createdDateTime" in item and ("ipAddress" in item or "status" in item)


def is_json_lines(path, signins=True):
    """Whether JSON Lines hold sign-ins: their first JSONL_SNIFF_LINES non-blank lines within SNIFF_BYTES (fewer
    if the file has fewer, at least one) each parse as a JSON object with the sign-in shape. A line cut off at
    SNIFF_BYTES isn't judged. With signins=False, accept any JSON object for report classification only.

    Uses the one prefix decision, so a second call does not read the file again.
    """
    try:
        found = file_decision(path)
    except OSError:
        return False
    return found.signin_lines if signins else found.any_lines


def input_decision(found):
    """The prefix decision ``load`` allowlists on. Only ``signins`` is an input read.

    ``None`` means the file is neither an array nor JSON Lines. An array value outside
    ``ARRAY_DECISIONS`` is returned as itself, so a decision added in the classifier and not yet
    named here is still not an input read.
    """
    if found.format == "array":
        return found.array
    if found.format == "lines":
        if found.signin_lines:
            return LINE_SIGNINS
        if found.any_lines:
            return LINE_OTHER
        return LINE_UNRECOGNISED
    return None


def refusal(found):
    """Why a discovered file was not taken, as ``(report text, skip reason)``.

    ``(None, None)`` counts the file as other JSON and does not name it. A broken array is named
    ``unreadable JSON file`` and counted under that skip. Any decision this function does not know
    is named, so a decision added later cannot be silent and cannot be counted as other JSON.
    """
    decision = input_decision(found)
    if decision in (ARRAY_SIGNINS, LINE_SIGNINS, ARRAY_OTHER, LINE_OTHER):
        return None, None
    if decision == ARRAY_MORE:
        return large_record_note(found.first_open), None
    if decision == ARRAY_BROKEN:
        return "unreadable JSON file", "entra: unreadable JSON file"
    if decision == LINE_UNRECOGNISED or decision is None:
        return "not a JSON array or recognised sign-in JSON Lines", None
    return f"not a recognised sign-in file ({decision})", None


def _decide(head, continues):
    """A Format from the prefix bytes. ``continues`` is true when the file is larger than what was read."""
    body = head.removeprefix(b"\xef\xbb\xbf")
    signin_lines, any_lines = _lines_verdict(body, continues)
    stripped = body.lstrip()  # ASCII whitespace only; a Unicode space stays and does not open the value
    kind = {b"[": "array", b"{": "lines"}.get(stripped[:1])
    array, first_open = None, False
    if kind == "array":
        try:
            text = _text_prefix(stripped)
        except UnicodeDecodeError:
            array = ARRAY_BROKEN
        else:
            settled, opened = settle_array(text)
            if settled == ARRAY_MORE and continues and opened and _cutoff_is_signin(text):
                # The first record did not finish, but its top-level keys already have the sign-in shape.
                array = ARRAY_SIGNINS
            elif settled == ARRAY_MORE and continues:
                array, first_open = ARRAY_MORE, opened
            elif settled == ARRAY_MORE:
                array = ARRAY_BROKEN
            else:
                array = settled
    return Format(kind, signin_lines, any_lines, array, first_open)


def _text_prefix(data):
    """``data`` as text, through the byte before one that is not UTF-8.

    A sequence cut off at the end is dropped. A bad byte later in the prefix ends the text there, so a
    complete value before it can still be judged. No valid byte at all is an error.
    """
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as err:
        if err.start > 0:
            return data[:err.start].decode("utf-8")
        raise


def _skip_ws(text, index):
    """Index after ASCII whitespace. JSONDecoder.raw_decode does not skip it, and str.lstrip is wider."""
    size = len(text)
    while index < size and text[index] in " \t\n\r\v\f":
        index += 1
    return index


def _decode(text, index=None):
    """One JSON value, or ``(None, why)`` when the decoder cannot return it.

    ``index`` selects raw_decode and a success is ``((value, end), None)``. Without it, json.loads is used
    and a success is ``(value, None)``. Bytes are decoded as UTF-8 first. ValueError covers JSONDecodeError
    and UnicodeDecodeError: ``incomplete`` means the text is not finished JSON, and ``rejected`` means the
    value cannot be decoded (a number the runtime will not convert, or nesting deeper than the decoder can
    walk). MemoryError is not caught.
    """
    try:
        if isinstance(text, (bytes, bytearray)):
            text = text.decode("utf-8")
        if index is None:
            return json.loads(text), None
        return json.JSONDecoder().raw_decode(text, index), None
    except json.JSONDecodeError:
        return None, "incomplete"
    except (ValueError, RecursionError):
        return None, "rejected"


def _json_string(text, index):
    """The JSON string that starts at ``index`` (a quote), and the index after it.

    ``(None, None)`` when the closing quote is not inside ``text``, so a key cut off by the cap is not a key.
    """
    if index >= len(text) or text[index] != '"':
        return None, None
    size = len(text)
    i = index + 1
    while i < size:
        char = text[i]
        if char == '"':
            decoded, why = _decode(text[index:i + 1])
            if why is not None:
                return None, None
            return decoded, i + 1
        if char == "\\":
            if i + 1 >= size:
                return None, None
            if text[i + 1] == "u":
                if i + 6 > size:
                    return None, None
                i += 6
            else:
                i += 2
            continue
        i += 1
    return None, None


def _first_object_keys(text):
    """Complete top-level key names of the first array element, when that element is an object.

    A key counts only in key position at depth 1, and only when its name finishes inside ``text``. A key of a
    nested object or array does not, and neither does text inside a string value.
    """
    index = _skip_ws(text, 0)
    if index >= len(text) or text[index] != "[":
        return set()
    index = _skip_ws(text, index + 1)
    if index >= len(text) or text[index] != "{":
        return set()
    index += 1
    keys = set()
    stack = [("object", "key")]  # container, and whether a key, a colon, a value or a comma comes next
    size = len(text)
    while index < size and stack:
        index = _skip_ws(text, index)
        if index >= size:
            break
        kind, expect = stack[-1]
        char = text[index]
        if kind == "object" and expect == "key":
            if char == "}":
                stack.pop()
                index += 1
                if stack:
                    stack[-1] = (stack[-1][0], "comma")
                continue
            if char != '"':
                break
            key, index = _json_string(text, index)
            if key is None:
                break
            if len(stack) == 1:
                keys.add(key)
            stack[-1] = ("object", "colon")
            continue
        if kind == "object" and expect == "colon":
            if char != ":":
                break
            index += 1
            stack[-1] = ("object", "value")
            continue
        if expect == "value":
            if kind == "array" and char == "]":
                stack.pop()
                index += 1
                if stack:
                    stack[-1] = (stack[-1][0], "comma")
                continue
            if char == '"':
                _value, index = _json_string(text, index)
                if index is None:
                    break
                stack[-1] = (kind, "comma")
                continue
            if char == "{":
                stack.append(("object", "key"))
                index += 1
                continue
            if char == "[":
                stack.append(("array", "value"))
                index += 1
                continue
            end = index
            while end < size and text[end] not in " \t\n\r\v\f,}]":
                end += 1
            if end == index:
                break
            index = end
            if end == size:
                break  # a literal cut off; its key is already counted
            stack[-1] = (kind, "comma")
            continue
        if expect == "comma":
            if char == ",":
                index += 1
                stack[-1] = (kind, "key" if kind == "object" else "value")
                continue
            if (kind == "object" and char == "}") or (kind == "array" and char == "]"):
                stack.pop()
                index += 1
                if stack:
                    stack[-1] = (stack[-1][0], "comma")
                continue
        break
    return keys


def _cutoff_is_signin(text):
    """True when the cut-off first record's complete top-level keys already have the sign-in shape."""
    return signin_shaped({key: True for key in _first_object_keys(text)})


def settle_array(text, limit=None):
    """Walk complete values of a top-level array in ``text``.

    Returns ``(kind, first_open)``. ``kind`` is one of ``ARRAY_DECISIONS``: ``signins`` (one of the first
    ``limit`` values has the sign-in shape), ``other`` (the array ended, or that many values did not),
    ``more`` (the next value is cut off) or ``broken`` (the text is not an array, or a comma is where a
    value should be). ``first_open`` is true only for ``more`` when no value completed.
    """
    limit = DETECT_RECORDS if limit is None else limit
    index = _skip_ws(text, 0)
    if index >= len(text) or text[index] != "[":
        return ARRAY_BROKEN, False
    index += 1
    complete = 0
    expect_value = True
    while complete < limit:
        index = _skip_ws(text, index)
        if index >= len(text):
            return ARRAY_MORE, complete == 0
        char = text[index]
        if char == "]":
            if expect_value and complete > 0:
                return ARRAY_BROKEN, False
            return ARRAY_OTHER, False
        if char == ",":
            if expect_value:
                return ARRAY_BROKEN, False
            index += 1
            expect_value = True
            continue
        decoded, why = _decode(text, index)
        if why == "rejected":
            return ARRAY_BROKEN, False
        if why is not None:
            return ARRAY_MORE, complete == 0
        value, end = decoded
        if signin_shaped(value):
            return ARRAY_SIGNINS, False
        complete += 1
        expect_value = False
        index = end
    return ARRAY_OTHER, False


def _lines_verdict(body, continues):
    """``(signin lines, any JSON object lines)`` from one prefix. A cut-off last line is not judged."""
    lines = body.split(b"\n")
    if continues:
        lines = lines[:-1]
    signin_ok, any_ok = True, True
    signin_seen = any_seen = 0
    for raw in lines:
        if not raw.strip():
            continue
        item, why = _decode(raw)
        if why is not None or not isinstance(item, dict):
            signin_ok = any_ok = False
            break
        if any_ok and any_seen < JSONL_SNIFF_LINES:
            any_seen += 1
        if signin_ok and signin_seen < JSONL_SNIFF_LINES:
            if signin_shaped(item):
                signin_seen += 1
            else:
                signin_ok = False
        if ((not signin_ok or signin_seen == JSONL_SNIFF_LINES)
                and (not any_ok or any_seen == JSONL_SNIFF_LINES)):
            break
    return (signin_ok and signin_seen > 0), (any_ok and any_seen > 0)


def match_columns(role, header, given=None):
    """({canonical: header text}, [required fields not found]) for a header. given: {canonical: header text} from
    the manifest, taken first; the rest by name (FIELDS)."""
    taken, out = set(), {}
    by_norm = {}
    for h in header:
        by_norm.setdefault(norm(h), h)
    for canonical, header_text in (given or {}).items():
        out[canonical] = header_text
        taken.add(norm(header_text))
    for canonical, _req, others in FIELDS[role]:
        if canonical in out:
            continue
        for name in (canonical,) + others:
            k = norm(name)
            if k in by_norm and k not in taken:
                out[canonical] = by_norm[k]
                taken.add(k)
                break
    missing = [c for c, req, _ in FIELDS[role] if req and c not in out]
    if role == "aliases" and not missing:
        known = {norm(c) for c, _, _ in FIELDS[role]}
        if any(norm(h) not in known for h in header if h):
            missing = ["(only Group, Name and Note)"]
    return {c: out[c] for c, _, _ in FIELDS[role] if c in out}, missing


def renamed(header, columns):
    """The header with each mapped column renamed to its canonical name, so a module reads canonical names. A column
    that already bears a canonical name the map gives to another column is renamed out of the way."""
    if not columns:
        return list(header)
    back = {h: c for c, h in columns.items()}
    claimed = set(columns)
    out, used = [], set()
    for h in header:
        key = h.strip()
        if key in back and back[key] not in used:
            out.append(back[key])
            used.add(back[key])
        elif key in claimed:
            out.append(f"{h} (not used)")
        else:
            out.append(h)
    return out


class Pick:
    """One single-file role's file: its path, its path relative to the root (posix), how it was chosen and why, its
    resolved columns ({canonical: header text}) and the other candidates seen [(rel, why)]."""

    def __init__(self, role, path, rel, by, why, columns=None, others=()):
        self.role, self.path, self.rel, self.by, self.why = role, path, rel, by, why
        self.columns = columns or {}
        self.others = list(others)

    def header(self, header):
        return renamed(header, self.columns)

    def held(self, progress=None):
        """This pick with its records read, for one build whose adapters read them more than once or later on. The
        caller lets it go; the Pick itself never keeps a record, so a later build reads the file again."""
        return Held(self, list(self.reader(progress)))

    def reader(self, progress=None):
        """CSV records as written, including the header and blank records, streamed from the file."""
        with access.open(self.path, "read", "r", encoding="utf-8-sig", newline="", progress=progress) as f:
            n = 0
            for n, row in enumerate(csv.reader(f)):
                if progress and n % 256 == 0:
                    progress.tick(rows=n)
                yield row
            if progress:
                progress.tick(rows=max(0, n))

    def dictionaries(self, progress=None):
        """(canonical header, dict rows), with csv.DictReader's blank, missing and extra-cell rules."""
        reader = self.reader(progress)
        header = self.header(next(reader, None) or [])

        def rows():
            for values in reader:
                if not values:
                    continue
                row = dict(zip(header, values))
                if len(values) > len(header):
                    row[None] = values[len(header):]
                elif len(values) < len(header):
                    row.update((h, None) for h in header[len(values):])
                yield row

        return header, rows()


class Held(Pick):
    """A Pick whose records are in memory (Pick.held): the adapters use it as they would the Pick."""

    def __init__(self, pick, records):
        super().__init__(pick.role, pick.path, pick.rel, pick.by, pick.why, pick.columns, pick.others)
        self._records = records

    def reader(self, progress=None):
        return iter(self._records)


def rel_of(root, path):
    return PurePosixPath(*Path(path).relative_to(root).parts).as_posix()


def case_paths(root, parts, listing=None, progress=None, blocked=None):
    """Every path under root whose components are `parts` with case folded, on every OS: citations and manifests
    come from Windows tools and analysts, so `parsed\\EVENTS.CSV` names `Parsed/events.csv` (docs/inputs.md). More
    than one match is for the caller to report as ambiguous, never to choose between. listing: a dict to cache
    each folder's {folded name: [entry paths]} in."""
    listing = {} if listing is None else listing
    paths = [Path(root)]
    for part in parts:
        want, nxt = part.casefold(), []
        for p in paths:
            if blocked and blocked(p):
                continue
            key = str(p)
            if key not in listing:
                names = {}
                if progress:
                    progress.tick(path=p)
                try:
                    with os.scandir(p) as it:
                        for e in it:
                            names.setdefault(e.name.casefold(), []).append(Path(e.path))
                            if progress and progress.due():
                                progress.tick(path=p)
                except OSError:
                    pass
                listing[key] = names
            nxt += sorted(listing[key].get(want, ()))
        paths = nxt
    return paths


def case_path(root, parts, progress=None, blocked=None):
    """The one path under root that `parts` names with case folded: the existing one, or, when none exists, root
    joined with parts as written (for the caller to create, or to say is missing). Two existing ones raise
    InputError: a file or folder named twice with case aside is never chosen between."""
    found = case_paths(root, parts, progress=progress, blocked=blocked)
    if len(found) > 1:
        raise InputError(f"{Path(root, *parts)} names {len(found)} paths with case aside "
                         f"({', '.join(str(f) for f in found)}); keep one")
    return found[0] if found else Path(root, *parts)


def folded_under(real, base):
    """real is base or under it, with case folded: the output folder is excluded whatever case names it."""
    return Path(str(real).casefold()).is_relative_to(Path(str(base).casefold()))


def usable(real_root, real_out, path, allow_out=False, real=None):
    """Whether a case path may be read as an input or as evidence: (its real path, None), or (None, why).

    The one rule, for every candidate, fallback, manifest entry, citation and check (contained before opened): the
    path's real location, every link followed, is a file inside the real case root, and not inside the real output
    folder in use (real_out, compared with case folded; None when there is none to exclude). allow_out admits the output folder's own aliases
    file and inputs manifest. `real` is the real path when the caller already knows it (the walk, which never
    follows a link, knows each file's)."""
    try:
        real = Path(real) if real is not None else Path(_realpath(path))
    except (OSError, ValueError):
        return None, "no such file"
    if not real.is_relative_to(real_root):
        return None, "links outside the case"
    if any(part.casefold().startswith(".casemap-") for part in real.relative_to(real_root).parts[:-1]):
        return None, "in an output staging folder"
    if real_out is not None and not allow_out and folded_under(real, real_out):
        return None, "in the output folder"
    try:
        if not real.is_file():
            return None, "no such file"
    except OSError:
        return None, "no such file"
    return real, None


def incomplete_text(rel, facts):
    """The report line for an array that stopped early. The same facts are stored on the source. Facts that name no
    record are damage after the array's end: every record was read, and the line doesn't suggest otherwise."""
    n = facts["read"]
    word = "record" if n == 1 else "records"
    if "record" not in facts:
        return (f"{rel}: {n:,} {word} read, to the end of the array. The file is damaged after it "
                f"(byte {facts['byte']:,} of {facts['size']:,}), and nothing from there on was read.")
    return (f"{rel}: damaged at record {facts['record']:,} "
            f"(byte {facts['byte']:,} of {facts['size']:,}): "
            f"{n:,} {word} read, the rest of the file was not.")


class Inputs:
    """What `find` found: each role's pick, the Entra candidates, and the lookups for citations."""

    def __init__(self, root, out):
        self.root = root
        self.real_root = Path(_realpath(root))
        self.out = out
        self.real_out = Path(_realpath(out))
        self.picks = {}          # role -> Pick or None
        self.absent = {}         # role -> why it has none
        self.unpicked = {}       # role -> [(rel, why)]: what discovery saw for a role the manifest says is absent
        self.near = {}           # role -> [(rel, missing)]
        self.entra = []          # [(path, rel)] JSON arrays and JSON Lines files, in path order
        self.entra_by = "discovery"
        self.entra_read = None   # [rel] files entra.py read as sign-ins, set by note_entra
        self.malformed = {}      # rel -> {count, lines}: a JSON Lines file's lines that aren't JSON, how many and the
                                 # first MALFORMED_SHOWN, set by note_entra
        self.incomplete = {}     # rel -> {record, byte, size, read}: an array that stopped early (no record: damaged
                                 # after its end), set by note_entra
        self.entra_errors = {}   # rel -> reason it wasn't read; printed in the build report
        self.entra_other = set() # non-sign-in JSON files, counted without naming them in the report
        self.manifest = None     # its rel (or name) when one was used
        self.index = {}          # file name, case folded -> [(folder rel tuple, name as on disk)]
        self._listing = {}       # case_paths' cache of folder listings
        self.lists = set()       # real paths of the lists picked (each single-file role): never evidence
        self.links_out = []      # rel of each link skipped because it leaves the root
        self.stats = {"files": 0, "folders": 0, "pruned": 0, "seconds": 0.0}
        self.evidence = set()    # bases (rel, '' for the root) where a citation resolved
        self.ambiguous = {}      # citation file text -> [rel of each match]
        self._cache = {}
        self.exclusions = []     # ordered analyst rules, with counts at the walk boundary
        self.excluded_citations = {}  # citation text -> why the lookup stayed unresolved because of a rule

    def add_exclusions(self, patterns, by):
        for pattern in patterns:
            if not isinstance(pattern, str) or not pattern.strip():
                raise InputError("exclude must be a list of non-empty glob strings")
            normalized = pattern.replace("\\", "/").rstrip("/")
            if (not normalized or normalized.startswith("/") or ".." in normalized.split("/")
                    or re.match(r"^[A-Za-z]:", normalized)):
                raise InputError(f"exclude {pattern!r} must be relative to the case root, with no '..'")
            self.exclusions.append({"pattern": pattern, "by": by, "folders": 0, "files": 0,
                                    "match": re.compile(fnmatch.translate(normalized.casefold()))})

    def excluded(self, path):
        """First rule matching a case-relative path or one of its parents, on every OS."""
        return next(iter(self.matching_exclusions(path)), None)

    def matching_exclusions(self, path):
        """All matching rules; overlap counts at the walk boundary belong to each rule."""
        if not self.exclusions:
            return []
        try:
            parts = Path(os.path.abspath(path)).relative_to(self.root).parts
        except ValueError:
            return []
        prefixes = ["/".join(parts[:n]).casefold() for n in range(1, len(parts) + 1)]
        return [rule for rule in self.exclusions if any(rule["match"].fullmatch(p) for p in prefixes)]

    def usable(self, path, allow_out=False, real=None):
        """usable() with this case's real root and the output folder in use."""
        why = self.exclusion_reason(path, real)
        if why:
            return None, why
        return usable(self.real_root, self.real_out, path, allow_out, real)

    def exclusion_reason(self, path, real=None):
        if not self.exclusions:
            return None
        rule = self.excluded(path)
        if rule is None:
            # A file or folder link cannot admit an excluded target under another name.
            target = Path(real) if real is not None else Path(_realpath(path))
            if target.is_relative_to(self.real_root):
                rule = self.excluded(self.root / target.relative_to(self.real_root))
        return f"excluded by {rule['pattern']!r} ({rule['by']})" if rule is not None else None

    def get(self, role):
        return self.picks.get(role)

    def near_misses(self, role):
        """[(rel, missing fields)] for a role with no file: the first NEAR_SHOWN files that hold most of what it
        needs, fewest missing first (what to name in a manifest). None for a role that has its file."""
        if self.picks.get(role) is not None:
            return []
        near = sorted(self.near.get(role, []), key=lambda x: (len(x[1]), x[0]))
        return near[:NEAR_SHOWN]

    # ---- citations ----------------------------------------------------------------------------------------------

    def resolve(self, file_text):
        """(path, None) for the one real file a citation names, or (None, reason)."""
        if file_text in self._cache:
            return self._cache[file_text]
        got = self._resolve(file_text)
        self._cache[file_text] = got
        return got

    def _resolve(self, file_text):
        rel = PurePosixPath(file_text.strip().replace("\\", "/"))
        if rel.is_absolute() or ".." in rel.parts or re.match(r"^[A-Za-z]:", str(rel)) or not rel.parts:
            return None, "outside the case"
        # Every name compares with case folded (docs/inputs.md): the root and Parsed are looked in on disk, every
        # other folder where the walk saw the cited path's tail.
        cands = []  # (base parts as on disk, path)
        n = len(rel.parts)
        reason = "no such file"
        for start in ((), ("Parsed",)):
            why = self.exclusion_reason(Path(self.root, *start, *rel.parts))
            if why:
                # A guess can match a rule when no file is there. Record it only if the lookup
                # stays unresolved for that reason (below), so a file found elsewhere is not excluded.
                reason = why
                continue
            for path in case_paths(self.root, start + rel.parts, self._listing, blocked=self.exclusion_reason):
                parts = path.relative_to(self.root).parts
                cands.append((parts[:len(parts) - n], path))
        if rel.suffix.lower() in CITABLE:
            folded = [p.casefold() for p in rel.parts[:-1]]
            for folder, name in self.index.get(rel.name.casefold(), ()):
                if len(folder) >= n - 1 and [p.casefold() for p in folder[len(folder) - (n - 1):]] == folded:
                    cands.append((folder[:len(folder) - (n - 1)], Path(self.root, *folder, name)))
        found = {}
        for base, path in cands:
            if not os.path.lexists(path):
                continue
            real, why = self.usable(path)
            if real is None:
                if why != "no such file":
                    reason = why
                continue
            if real in self.lists:
                reason = "a case list, not evidence"
                continue
            found.setdefault(real, (base, path))
        if not found:
            if reason.startswith("excluded by"):
                self.excluded_citations[file_text] = reason
            return None, reason
        if len(found) > 1:
            self.ambiguous[file_text] = sorted(rel_of(self.root, p) for _, p in found.values())
            return None, "ambiguous citation"
        base, path = next(iter(found.values()))
        self.evidence.add(PurePosixPath(*base).as_posix() if base else "")
        return path, None

    def cite_text(self, path):
        """How a file is cited: relative to <root>/Parsed when it is under it (as before), else to the root; `\\`."""
        rel = Path(path).relative_to(self.root)
        if rel.parts and rel.parts[0].casefold() == "parsed" and len(rel.parts) > 1:
            rel = Path(*rel.parts[1:])
        return "\\".join(rel.parts)

    def note_entra(self, rels, malformed=None, incomplete=None):
        self.entra_read = list(rels)
        self.malformed = dict(malformed or {})
        self.incomplete = {rel: dict(facts) for rel, facts in (incomplete or {}).items() if facts}

    # ---- the record and the report ------------------------------------------------------------------------------

    def record(self):
        """casemap.json's `inputs`: each role's file relative to the root, how it was picked and why, its columns,
        the other candidates; the evidence folders citations resolved in; ambiguous citations; links skipped."""
        roles = {}
        for role in SINGLE:
            p = self.picks.get(role)
            if p is None:
                entry = {"why": self.absent.get(role, "none found")}
            else:
                entry = {"file": p.rel, "by": p.by, "why": p.why}
                if p.columns:
                    entry["columns"] = dict(p.columns)
            others = [{"file": r, "why": w} for r, w in (p.others if p else self.unpicked.get(role, []))]
            others += [{"file": r, "why": "near miss: no " + ", ".join(m)} for r, m in self.near_misses(role)]
            if others:
                entry["others"] = others
            roles[role] = entry
        read = self.entra_read or []
        roles["entra"] = {"files": read, "by": self.entra_by,
                          "why": (f"{len(read)} of {len(self.entra)} JSON files hold Entra sign-in records"
                                  if self.entra_by == "discovery" else f"named in {self.entra_by_text()}")}
        if self.malformed:
            roles["entra"]["malformed"] = [{"file": rel, "count": bad["count"], "lines": list(bad["lines"])}
                                           for rel, bad in sorted(self.malformed.items())]
        out = {"roles": roles, "evidence": sorted(self.evidence)}
        if self.exclusions:
            out["exclude"] = [{k: rule[k] for k in ("pattern", "by", "folders", "files")}
                              for rule in self.exclusions]
        if self.excluded_citations:
            out["excluded_citations"] = [{"file": file, "why": why}
                                         for file, why in sorted(self.excluded_citations.items())]
        if self.real_out.is_relative_to(self.real_root):
            # the output folder the map was built into (real path, relative to the real root): the checks exclude it
            out["output"] = "/".join(self.real_out.relative_to(self.real_root).parts)
        if self.manifest:
            out["manifest"] = self.manifest
        if self.ambiguous:
            out["ambiguous"] = [{"file": f, "matches": m} for f, m in sorted(self.ambiguous.items())]
        if self.links_out:
            out["links_skipped"] = sorted(self.links_out)
        return out

    def entra_by_text(self):
        return "the manifest" if self.entra_by == "manifest" else self.entra_by

    def report(self, list_candidates=False):
        """The discovery report: each role, the file picked and why, then the other files that read as it.

        Those others are one count. A close call names the closest few and counts the rest. list_candidates
        names every one, which is what `--list-candidates` asks the builder to print."""
        return self.report_head(list_candidates) + self.report_tail()

    def close_call(self, role, pick):
        """Discovery chose among several files, and not by one of them sitting at the conventional location."""
        if pick is None or pick.by != "discovery" or not pick.others:
            return False
        conv = conventional(self, role)
        return conv is None or pick.rel.casefold() != conv.casefold()

    def candidate_lines(self, role, pick, others, list_candidates):
        """Lines for the other files that read as this role. Empty when there are none.

        The default is one count. A close call names the first RUNNERS_SHOWN (already the closest, in the
        tie-break's order) and counts whatever is left. list_candidates names every file, as the report used to."""
        if not others:
            return []
        if list_candidates:
            return [f"    also saw {r}: {w}" for r, w in others]
        shown = others[:RUNNERS_SHOWN] if self.close_call(role, pick) else ()
        lines = [f"    also saw {r}: {w}" for r, w in shown]
        rest = len(others) - len(shown)
        if rest:
            lines.append(others_count(role, rest))
        return lines

    def report_head(self, list_candidates=False):
        """What is known before anything is read: the walk, links skipped and each single-file role."""
        lines = [f"inputs: walked {self.stats['files']} files in {self.stats['folders']} folders "
                 f"({self.stats['pruned']} folders pruned, {len(self.links_out)} links out of the case skipped)"]
        if self.manifest:
            lines.append(f"inputs: following the manifest {self.manifest}")
        for rule in self.exclusions:
            line = (f"inputs: exclude {rule['pattern']!r} ({rule['by']}): "
                    f"{rule['folders']} folders, {rule['files']} files")
            if not rule["folders"] and not rule["files"]:
                line += "; matched nothing at the walk boundary"
            lines.append(line)
        for role in SINGLE:
            name = ROLE_NAME[role]
            p = self.picks.get(role)
            if p is None:
                line = f"  {name}: none ({self.absent.get(role, 'none found')})"
                if role == "aliases":
                    line += f"; to join names, write {self.suggest_aliases()}"
                lines.append(line)
            else:
                lines.append(f"  {name}: {p.rel} ({p.by}: {p.why})")
                renames = [f"{c} = {h}" for c, h in p.columns.items() if c != h]
                if renames:
                    lines.append(f"    columns read as: {'; '.join(renames)}")
            others = p.others if p else self.unpicked.get(role, [])
            lines.extend(self.candidate_lines(role, p, others, list_candidates))
            for r, m in self.near_misses(role):
                lines.append(f"    near miss {r}: no {', '.join(m)}")
        for r in sorted(self.links_out):
            lines.append(f"  skipped link out of the case: {r}")
        return lines

    def report_tail(self):
        """What reading found: the Entra files read, the evidence folders citations resolved in, ambiguities."""
        lines = []
        read = self.entra_read or []
        files = lambda n, what="files": f"{n} {what[:-1] if n == 1 else what}"
        if self.entra_by == "discovery":
            lines.append(f"  {ROLE_NAME['entra']}: {files(len(read))} ({files(len(self.entra), 'JSON files')} looked at)")
        else:
            lines.append(f"  {ROLE_NAME['entra']}: {files(len(read))} (named in {self.entra_by_text()})")
        for r in read:
            lines.append(f"    {r}")
            damage = self.incomplete.get(r)
            if damage:
                lines.append(f"    {incomplete_text(r, damage)}")
            bad = self.malformed.get(r)
            if bad:
                shown = ", ".join(str(n) for n in bad["lines"])
                rest = bad["count"] - len(bad["lines"])
                more = f" and {rest} more" if rest else ""
                lines.append(f"      {'line' if bad['count'] == 1 else 'lines'} {shown}{more} not JSON: skipped")
        for rel, why in sorted(self.entra_errors.items()):
            lines.append(f"    {rel}: {why}; not read")
        if self.entra_other:
            lines.append(f"    {files(len(self.entra_other), 'other JSON files')}, not sign-ins")
        if self.evidence:
            lines.append("  evidence folders: " + ", ".join(e or "(the case root)" for e in sorted(self.evidence)))
        for f, m in sorted(self.ambiguous.items()):
            lines.append(f"  ambiguous citation {f}: {len(m)} files match ({', '.join(m)}); not read")
        for file, why in sorted(self.excluded_citations.items()):
            lines.append(f"  citation {file}: {why}; excluded path not read; citation kept")
        return lines

    def suggest_aliases(self):
        path = case_path(self.out, (ALIASES_NAME,), blocked=self.exclusion_reason)
        try:
            return rel_of(self.root, path)
        except ValueError:
            return str(path)


def default_out(root, progress=None, blocked=None):
    """<root>/Work/casemap when the case has a Work folder, otherwise <root>/casemap; each name with case folded, so
    an existing WORK/CASEMAP is the one used (two folders that differ only in case raise InputError)."""
    work = case_path(root, ("Work",), progress=progress, blocked=blocked)
    return (case_path(work, ("casemap",), progress=progress, blocked=blocked) if work.is_dir()
            else case_path(root, ("casemap",), progress=progress, blocked=blocked))


def walk(inputs, progress=None):
    """One pass over the root: [(rel, path, header)] for each CSV, the Entra JSON candidates, the citation index.

    Nothing is trusted to be what its name says. Before a folder is walked its real path is resolved
    (_realpath follows symlinks, and on Windows directory junctions and other reparse points, which is_symlink()
    doesn't report). A folder whose real path isn't its parent's real path joined with its name is a redirect: one
    leading out of the root is skipped and reported, one inside it is walked where it really is. The real output
    folder in use is never walked. A file is opened only once usable() has said yes to the real path it resolved."""
    root, real_root, real_out = inputs.root, inputs.real_root, inputs.real_out
    due = progress.due if progress else None
    csvs = []
    stack = [(root, (), real_root)]
    while stack:
        folder, parts, real_folder = stack.pop()
        inputs.stats["folders"] += 1
        if progress:
            progress.tick(path=folder, folders=inputs.stats["folders"], files=inputs.stats["files"])
        try:
            entries = []
            with os.scandir(folder) as listing:
                for e in listing:
                    try:
                        is_dir = e.is_dir()
                    except OSError:
                        continue
                    if not is_dir:
                        inputs.stats["files"] += 1
                    entries.append((e, is_dir))
                    if due and due():
                        progress.tick(folders=inputs.stats["folders"], files=inputs.stats["files"])
            entries.sort(key=lambda pair: pair[0].name)
        except OSError:
            continue
        for e, is_dir in entries:
            rel = PurePosixPath(*parts, e.name).as_posix()
            rules = inputs.matching_exclusions(e.path)
            if rules:
                for rule in rules:
                    rule["folders" if is_dir else "files"] += 1
                continue
            # is_dir followed links: a link or junction to a folder is a folder here.
            if is_dir:
                if pruned(e.name):
                    inputs.stats["pruned"] += 1
                    continue
                try:
                    real = Path(_realpath(e.path))
                except (OSError, ValueError):
                    continue
                if not real.is_relative_to(real_root):
                    inputs.links_out.append(rel)
                    continue
                if folded_under(real, real_out):
                    continue  # the output folder in use: only its aliases file and manifest are inputs (find)
                if real != real_folder / e.name:
                    continue  # a link or junction inside the root: walked where it really is
                stack.append((e.path, parts + (e.name,), real))
                continue
            name = e.name
            suffix = os.path.splitext(name)[1].lower()
            if suffix in CITABLE:
                inputs.index.setdefault(name.casefold(), []).append((parts, name))
            if suffix not in (".csv", ".json", ".jsonl"):
                continue
            if progress and progress.due():
                progress.tick(folders=inputs.stats["folders"], files=inputs.stats["files"])
            # contained before opened: the file's own real path, resolved (a link inside the root may still lead out
            # of it, or into the output folder)
            real, why = inputs.usable(e.path)
            if real is None:
                if why == "links outside the case":
                    inputs.links_out.append(rel)
                continue
            if suffix == ".csv":
                csvs.append((rel, Path(e.path), read_header(e.path)))
            elif name.casefold() != MANIFEST.casefold():
                try:
                    format = json_format(e.path)
                except OSError:
                    inputs.entra_errors[rel] = "not readable"
                    continue
                if format == "array" or (format == "lines" and is_json_lines(e.path)):
                    inputs.entra.append((Path(e.path), rel))
                elif format == "lines" and is_json_lines(e.path, signins=False):
                    inputs.entra_other.add(rel)
                else:
                    inputs.entra_errors[rel] = "not a JSON array or recognised sign-in JSON Lines"
        if progress:
            progress.tick(folders=inputs.stats["folders"], files=inputs.stats["files"])
    return csvs


def conventional(inputs, role):
    """The role's conventional path relative to the root (posix), or None (an output folder outside the root)."""
    for r, _, rel in ROLES:
        if r == role and rel:
            return rel
    try:
        return rel_of(inputs.root, case_path(inputs.out, (ALIASES_NAME,), blocked=inputs.exclusion_reason))
    except ValueError:
        return None


def tie_key(inputs, role, rel, path):
    conv = conventional(inputs, role)
    conv_name = PurePosixPath(conv).name.casefold() if conv else ALIASES_NAME
    try:
        mtime = path.stat().st_mtime
    except OSError:
        mtime = 0.0
    return (rel.casefold() != (conv or "").casefold(), PurePosixPath(rel).name.casefold() != conv_name,
            len(PurePosixPath(rel).parts), -mtime, rel)


TIE_WHY = ("not at the conventional location", "not the conventional name", "deeper", "older", "later by path")
TIE_WIN = ("the conventional location", "the conventional name", "the shallowest path", "the newest", "first by path")


def choose(inputs, role, found):
    """Pick one of [(rel, path, columns)] that qualify, by the tie-breaks; the Pick with every other candidate."""
    name = ROLE_A[role]
    keyed = sorted((tie_key(inputs, role, rel, path), rel, path, cols) for rel, path, cols in found)
    best, others, rules = keyed[0], [], set()
    for k, rel, _path, _cols in keyed[1:]:
        step = next(i for i in range(5) if k[i] != best[0][i])
        rules.add(step)
        others.append((rel, f"also reads as {name}; lost the tie-break ({TIE_WHY[step]})"))
    if len(keyed) == 1:
        why = f"the only file whose header reads as {name}"
    else:
        why = (f"{len(keyed)} files read as {name}; picked by "
               + ", then ".join(TIE_WIN[i] for i in sorted(rules)))
    return Pick(role, best[2], best[1], "discovery", why, best[3], others)


def find(root, out=None, flags=None, manifest=None, progress=None, exclude=None):
    """Discover the case's inputs under `root`. flags: {role: path} from the command line; manifest: a path given
    with --inputs. Raises InputError for a flag or manifest that names something wrong."""
    t0 = time.monotonic()
    root = Path(os.path.abspath(root))
    if progress:
        progress.root = root
        progress.start("Walking", path=root, folders=0, files=0)
    inputs = Inputs(root, Path(os.path.abspath(out)) if out else root)
    inputs.add_exclusions(exclude or [], "flag")
    out = Path(os.path.abspath(out)) if out else default_out(root, progress=progress, blocked=inputs.exclusion_reason)
    inputs.out, inputs.real_out = out, Path(_realpath(out))
    flags = {k: v for k, v in (flags or {}).items() if v}

    # The manifest: given, or at the root, or in the output folder.
    spec = {}
    mpath = Path(manifest) if manifest else None
    if mpath is None:
        found = [p for folder in (root, out)
                 for p in case_paths(folder, (MANIFEST,), blocked=inputs.exclusion_reason) if p.is_file()]
        if len({_realpath(f) for f in found}) > 1:
            raise InputError(f"{len(found)} inputs manifests: {', '.join(map(str, found))}; keep one, or name one "
                             "with --inputs")
        mpath = found[0] if found else None
    if mpath is not None:
        # contained before opened: the manifest, however it was found, is a file in the case root (it may sit in
        # the output folder there)
        real, why = inputs.usable(mpath, allow_out=True)
        if real is None:
            detail = "links outside the case root" if why == "links outside the case" else f"is {why}"
            raise InputError(f"the inputs manifest {mpath} {detail}; it is not read")
        spec = read_manifest(inputs, mpath, progress=progress)
        try:
            inputs.manifest = rel_of(root, Path(os.path.abspath(mpath)))
        except ValueError:
            inputs.manifest = mpath.name

    if progress:
        progress.start("Walking", path=root, folders=0, files=0)
    csvs = walk(inputs, progress)

    # Every CSV's fit to each role, once.
    fits = {role: [] for role in SINGLE}
    for rel, path, header in csvs:
        if header is None:
            continue
        for role in SINGLE:
            cols, missing = match_columns(role, header)
            if not missing:
                fits[role].append((rel, path, cols))
            elif role != "aliases":
                required = sum(1 for _, req, _ in FIELDS[role] if req)
                if required - len(missing) >= max(2, -(-2 * required // 3)):  # two thirds of what it needs
                    inputs.near.setdefault(role, []).append((rel, missing))
    # The output folder's aliases file is an input like any other.
    for out_aliases in case_paths(out, (ALIASES_NAME,), blocked=inputs.exclusion_reason):
        usable_aliases, why = inputs.usable(out_aliases, allow_out=True)  # contained before opened
        if usable_aliases is None and why == "links outside the case" and out_aliases.is_symlink():
            try:
                inputs.links_out.append(rel_of(root, out_aliases))
            except ValueError:
                pass
        elif usable_aliases is not None:
            header = read_header(out_aliases)
            if header is not None:
                cols, missing = match_columns("aliases", header)
                if not missing:
                    fits["aliases"].append((rel_of(root, out_aliases), out_aliases, cols))

    problems = []
    for role in SINGLE:
        # discovery always runs: what it saw is reported beside an override, which says it took precedence
        def passed(by, rel=None):
            return [(r, f"also reads as {ROLE_A[role]}; the {by} took precedence")
                    for r, _path, _cols in sorted(fits[role]) if r != rel]
        if role in flags:
            pick = given_pick(inputs, role, flags[role], "flag", f"given with {FLAGS[role]}", None, problems)
            if pick is not None:
                pick.others = passed("flag", pick.rel)
        elif role in spec:
            entry = spec[role]
            if entry is None:
                inputs.picks[role] = None
                inputs.absent[role] = "the manifest says the case has none"
                inputs.unpicked[role] = passed("manifest")
                continue
            pick = given_pick(inputs, role, entry["file"], "manifest", f"named in {inputs.manifest}",
                              entry.get("columns"), problems, from_root=True)
            if pick is not None:
                pick.others = passed("manifest", pick.rel)
        elif fits[role]:
            pick = choose(inputs, role, fits[role])
        else:
            pick = fallback(inputs, role, csvs)
        inputs.picks[role] = pick
        if pick is not None:
            inputs.near[role] = [(r, m) for r, m in inputs.near.get(role, []) if r != pick.rel]
            inputs.lists.add(inputs.usable(pick.path, allow_out=True)[0])
    if "entra" in spec:
        inputs.entra_by = "manifest"
        inputs.entra = []
        inputs.entra_errors.clear()
        inputs.entra_other.clear()
        for f in (spec["entra"] or {}).get("files", []):
            path = given_path(inputs, f, "entra", problems, from_root=True)
            if path is not None:
                inputs.entra.append((path, rel_of(root, path)))
    inputs.entra.sort(key=lambda x: x[1])
    if problems:
        raise InputError("; ".join(problems))
    inputs.stats["seconds"] = time.monotonic() - t0
    if progress:
        progress.finish()
    return inputs


def fallback(inputs, role, csvs):
    """No file qualifies: the one at the conventional location, else the shallowest with the conventional name, so
    its module says what it lacks; None otherwise."""
    conv = conventional(inputs, role)
    if conv is None:
        return None
    if role == "aliases":
        named = [(rel_of(inputs.root, p), p)
                 for p in case_paths(inputs.out, (ALIASES_NAME,), blocked=inputs.exclusion_reason)]
    else:
        named = [(rel, path) for rel, path, _ in csvs if PurePosixPath(rel).name.casefold() ==
                 PurePosixPath(conv).name.casefold()]
    # contained before selected or opened: a candidate whose real path leaves the root is never taken
    named = [(rel, path) for rel, path in named if inputs.usable(path, allow_out=role == "aliases")[0] is not None]
    if not named:
        inputs.absent[role] = "no file reads as one"
        return None
    rel, path = min(named, key=lambda x: (x[0].casefold() != conv.casefold(), len(PurePosixPath(x[0]).parts), x[0]))
    where = "at the conventional location" if rel.casefold() == conv.casefold() else "the conventional name"
    header = read_header(path) or []
    cols, missing = match_columns(role, header)
    inputs.near[role] = [(r, m) for r, m in inputs.near.get(role, []) if r != rel]
    return Pick(role, path, rel, "discovery", f"{where}, though its header lacks {', '.join(missing) or 'nothing'}",
                cols)


def given_path(inputs, text, role, problems, from_root=False):
    """A path a flag or the manifest names: a file inside the root. Problems are appended, never guessed past."""
    raw = str(text)
    if from_root:
        rel = PurePosixPath(raw.replace("\\", "/"))
        if rel.is_absolute() or ".." in rel.parts or re.match(r"^[A-Za-z]:", raw):
            problems.append(f"{role}: {raw!r} must be a path relative to the case root, with no '..'")
            return None
        why = inputs.exclusion_reason(Path(inputs.root, *rel.parts))
        if why:
            problems.append(f"{role}: {raw!r} is {why}")
            return None
        matches = case_paths(inputs.root, rel.parts, inputs._listing,
                             blocked=inputs.exclusion_reason)  # with case folded, as a citation
        if len(matches) > 1:
            problems.append(f"{role}: {raw!r} names {len(matches)} files with case aside ("
                            + ", ".join(rel_of(inputs.root, m) for m in matches) + "); keep one, or give it with a flag")
            return None
        path = matches[0] if matches else Path(inputs.root, *rel.parts)
    else:
        path = Path(os.path.abspath(raw))
    if not path.is_file():
        problems.append(f"{role}: no such file {raw!r}")
        return None
    if not Path(os.path.abspath(path)).is_relative_to(inputs.root):
        problems.append(f"{role}: {raw!r} is outside the case root")
        return None
    real, why = inputs.usable(path, allow_out=role == "aliases")  # contained before opened
    if real is None:
        problems.append(f"{role}: {raw!r} is outside the case root" if why == "links outside the case"
                        else f"{role}: {raw!r} is {why}")
        return None
    return path


def given_pick(inputs, role, text, by, why, columns, problems, from_root=False):
    path = given_path(inputs, text, role, problems, from_root)
    if path is None:
        return None
    header = read_header(path) or []
    if columns:
        stripped = set(header)
        for field, h in columns.items():
            if h not in stripped:
                problems.append(f"{role}: column {h!r} (for {field}) is not in the header of {text}")
        if len({*columns.values()}) != len(columns):
            problems.append(f"{role}: one column is given for two fields")
    cols, _missing = match_columns(role, header, columns)
    return Pick(role, path, rel_of(inputs.root, path), by, why, cols)


def read_manifest(inputs, path, progress=None):
    """The manifest, checked strictly: {role: {"file", "columns"} or None, "entra": {"files"} or None}. Every problem
    is collected and raised together."""
    problems = []
    try:
        if progress:
            progress.start("Reading inputs manifest", path=path, file="1/1")
        with access.open(path, "read", "r", encoding="utf-8-sig", progress=progress) as f:
            spec = json.load(f)
    except (OSError, UnicodeDecodeError, ValueError) as e:
        raise InputError(f"the inputs manifest {path} can't be read: {e}") from None
    if not isinstance(spec, dict):
        raise InputError(f"the inputs manifest {path} must be a JSON object")
    known = {"format", "note", "entra", "exclude", *SINGLE}
    for k in spec:
        if k not in known:
            problems.append(f"unknown key {k!r} (the keys are {', '.join(sorted(known))})")
    if spec.get("format") != MANIFEST_FORMAT:
        problems.append(f"format must be {MANIFEST_FORMAT!r}")
    if "note" in spec and not isinstance(spec["note"], str):
        problems.append("note must be a string")
    patterns = spec.get("exclude", [])
    if not isinstance(patterns, list):
        problems.append("exclude must be a list of non-empty glob strings")
    else:
        try:
            inputs.add_exclusions(patterns, "manifest")
        except InputError as e:
            problems.append(str(e))
        why = inputs.exclusion_reason(path)
        if why:
            problems.append(f"exclude excludes its own control document ({why}); the manifest was already read "
                            "to learn these rules; keep it outside the excluded paths")
    out = {}
    for role in SINGLE:
        if role not in spec:
            continue
        entry = spec[role]
        if entry is None:
            out[role] = None
            continue
        if not isinstance(entry, dict):
            problems.append(f"{role} must be an object with a file, or null")
            continue
        for k in entry:
            if k not in ("file", "columns"):
                problems.append(f"{role}: unknown key {k!r} (the keys are file, columns)")
        if not isinstance(entry.get("file"), str) or not entry.get("file"):
            problems.append(f"{role}: file must be a path relative to the case root")
            continue
        cols = entry.get("columns")
        if cols is not None:
            fields = {c for c, _, _ in FIELDS[role]}
            if not isinstance(cols, dict) or not all(isinstance(v, str) for v in cols.values()):
                problems.append(f"{role}: columns must map a field to the file's header text")
                cols = None
            else:
                for k in cols:
                    if k not in fields:
                        problems.append(f"{role}: unknown field {k!r} (the fields are {', '.join(sorted(fields))})")
        out[role] = {"file": entry["file"], "columns": cols}
    if "entra" in spec:
        entry = spec["entra"]
        if entry is None:
            out["entra"] = None
        elif not isinstance(entry, dict) or set(entry) - {"files"} or not isinstance(entry.get("files"), list) \
                or not all(isinstance(f, str) for f in entry["files"]):
            problems.append("entra must be an object with files, a list of paths relative to the case root, or null")
        else:
            out["entra"] = {"files": entry["files"]}
    # Paths and columns are checked here too, so every problem is reported at once.
    for role in SINGLE:
        if out.get(role):
            given_pick(inputs, role, out[role]["file"], "manifest", "", out[role]["columns"], problems, True)
    for f in (out.get("entra") or {}).get("files", []):
        given_path(inputs, f, "entra", problems, True)
    if problems:
        raise InputError(f"the inputs manifest {path}: " + "; ".join(problems))
    return out
