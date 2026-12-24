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
are many files. A CSV is one when its header has the columns of the Entra portal's sign-in download (signin_header), or
of a Log Analytics sign-in table saved as CSV (workspace_header), and
reads as no case list. `.json` and `.jsonl` files use json_format's content test, never their suffix, to choose an array
or JSON Lines. That test reads at most SNIFF_BYTES once and keeps the answer with the file (file_format), so a
later check, including the carry pass, does not read it again. Every array is offered to entra.py. An array
whose first 100 complete values in that prefix are not sign-ins is other JSON and is not read further. Recognition
never reads past that cap. When the first record is cut off, the complete top-level keys already in the prefix
decide it: if they are a sign-in, the normal input read takes the file; if they are not, the file is not read. A
key inside a nested value, or text inside a string, does not count. A later record cut off the same way isn't
read either. A discovered file is read as an input only when its decision is sign-ins. Every other decision,
including a broken array and any decision added later, stops at the prefix. The report counts the files not read
(`--list-candidates` names them and says why), and names those that may be sign-ins all the same
(may_be_signins), which the manifest can name. A file the manifest names is the only other read.
An array of Azure VMs (`az vm list`, vm_shaped) is told apart in the same prefix and goes to azure.py instead; the
manifest's azure_vms names one the prefix can't settle.
A Log Analytics query response (`{"tables": [{"name", "columns", "rows"}]}`) is a third format, `tables`: it is
sign-ins when the prefix holds a table whose columns have the sign-in shape, and other JSON otherwise.
JSON Lines are offered when their first JSONL_SNIFF_LINES non-blank lines, within SNIFF_BYTES, are each a JSON
object with the sign-in shape, and they follow the same rule. Decoding a value catches ValueError (which covers
JSONDecodeError and UnicodeDecodeError) and RecursionError, and that failure is a decision: an array that cannot
be decoded is unreadable, a JSON Lines record that cannot be decoded is not a sign-in line, and a cut-off key that
cannot be decoded is not a key. MemoryError is not a decision. None of these failures stops the build.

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
read as that role, says which folders they're in and how they compare with the pick (report.py). A close call (discovery picked, and not because a file sat at the conventional location) also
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

Citations. A citation's file (as the timeline or entra.py writes it, `\\` or `/`) is looked up relative to the
case root and <root>/Parsed. Each base and path is worked out as text first: `..` cancels one folder; a base
that climbs above the root at any step is refused, even if it would come back in. Cancelled folders (including
links) are never traversed on disk. Only paths without `..` also search every folder where the walk saw that
relative path. One real file: it resolves, and the folder it was found under is an evidence folder: the base, or
for a path with `..`, which names its own folders, the folder the file is in.
Several distinct real files: the citation is ambiguous, and is reported and not read. An absolute path or a
drive letter is never looked up. The worked-out path still passes the real-path and exclusion checks: no file
outside the real root, in the output folder, or taken as a case list is evidence. Citation text stays as written.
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
from collections import namedtuple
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
_spec = importlib.util.spec_from_file_location("discover_jsonstream", Path(__file__).with_name("jsonstream.py"))
jsonstream = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(jsonstream)
_spec = importlib.util.spec_from_file_location("discover_report", Path(__file__).with_name("report.py"))
report = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(report)
_spec = importlib.util.spec_from_file_location("discover_spans", Path(__file__).with_name("spans.py"))
spans = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(spans)

SNIFF_BYTES = 64 * 1024
JSONL_SNIFF_LINES = 3  # first non-blank JSON Lines records that must each have the sign-in shape to be offered
DETECT_RECORDS = 100   # complete array values the prefix may read before calling a file other JSON
# Every decision the prefix can return. A discovered file is an input read only when the decision is
# sign-ins (entra.py) or vms (azure.py). Adding a name fails the allowlist test until that decision has a row.
ARRAY_DECISIONS = ("signins", "vms", "other", "more", "broken")
LINE_DECISIONS = ("signins", "other", "unrecognised")
TABLE_DECISIONS = ("signins", "other")
CSV_DECISIONS = ("signins",)  # any other CSV has no format here: it is a case list, evidence or neither
ARRAY_SIGNINS, ARRAY_VMS, ARRAY_OTHER, ARRAY_MORE, ARRAY_BROKEN = ARRAY_DECISIONS
LINE_SIGNINS, LINE_OTHER, LINE_UNRECOGNISED = LINE_DECISIONS
TABLE_SIGNINS, TABLE_OTHER = TABLE_DECISIONS
(CSV_SIGNINS,) = CSV_DECISIONS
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
ROLE_NAME["azure_vms"] = "Azure VM list"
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
        ("Hosts", False, ("Host", "Hostnames", "Host Names")),
    ),
    "aliases": (
        ("Group", True, ()),
        ("Name", True, ()),
        ("Note", False, ()),
    ),
}

# The Entra portal's sign-in CSV: (the Graph field a column states, the column's name). Names compare as every CSV's do
# (norm), which also covers the stray spaces the portal's own names are reported to have. docs/entra-signins.md says
# where each name comes from. No other name is taken for one: a renamed or translated column is reported, never guessed.
SIGNIN_NEEDED = (("createdDateTime", "Date (UTC)"), ("id", "Request ID"), ("ipAddress", "IP address"),
                 ("status", "Status"), ("resourceDisplayName", "Resource"))
SIGNIN_ACCOUNT = (("userPrincipalName", "Username"), ("servicePrincipalName", "Service principal name"))  # one, or both
SIGNIN_DETAIL = (("errorCode", "Sign-in error code"), ("location", "Location"), ("resourceTenantId", "Resource tenant ID"),
                 ("autonomousSystemNumber", "Autonomous system number"))
SIGNIN_USER_DETAIL = (("userId", "User ID"), ("deviceId", "Device ID"), ("homeTenantId", "Home tenant ID"))
SIGNIN_FALLBACK = (("resourceId", "Resource ID"),)  # read only for a row whose Resource is blank, so never reported missing
# Why a cited file has no file here: nothing by that name, or a path (absolute, or a link) that leaves the case.
NOT_FOUND = ("no such file", "outside the case", "links outside the case")
SIGNIN_NEAR = 4  # of the six things needed: a CSV with this many looks like a sign-in download, so the report names it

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


class OtherEncoding(ValueError):
    """The file being read as UTF-8 turned out to be Windows-1252. Drop what was read and read it again from the start:
    access.open now gives it recoded."""


def stray_byte(path, purpose="read"):
    """What a reader calls when it meets a byte that isn't UTF-8 (or damage that may hide one), before it reports any.
    Raises OtherEncoding when the file is to be read again; returns when it is damaged there."""
    if is_other_encoding(path, purpose):
        raise OtherEncoding(f"{path} is Windows-1252")


def is_other_encoding(path, purpose="read"):
    """Whether a file read as UTF-8 so far is Windows-1252, all of it (docs/inputs.md, "Text encodings"). Decided once a
    file, by a read of the whole file that one in UTF-8 never costs; after that the answer is no, as it is read right."""
    if access.decided_encoding(path) is not None:
        return False
    found = _is_1252(path, purpose)
    access.remember_encoding(path, access.WINDOWS_1252 if found else access.UTF_8)
    return found


def _is_1252(path, purpose):
    with access.open(path, purpose, "rb", codec=access.UTF_8) as f:
        if not access.reads_as_1252(iter(lambda: f.read(SNIFF_BYTES), b"")):
            return False
    # Nearly any bytes read as Windows-1252, so JSON must parse as well: all of an array or a response, and each JSON
    # line that isn't ASCII (one that is reads the same either way, and costs only itself when it's bad).
    format = file_decision(path).format
    try:
        with access.open(path, purpose, "rb", codec=access.WINDOWS_1252) as f:
            if format == "lines":
                for raw in f:
                    if not raw.isascii():
                        json.loads(raw.decode("utf-8"))
            elif format in ("array", "tables"):
                read = jsonstream.array_items if format == "array" else jsonstream.TableRows
                for _ in read(jsonstream.text_reader(f)):
                    pass
    except (ValueError, RecursionError):
        return False
    return True


def file_byte(path, at):
    """The file's own offset of the byte at ``at`` as it was read. A file that isn't UTF-8 is read again up to there."""
    codec = access.decided_encoding(path)
    if codec not in access.ENCODING_NAMES:
        return at
    with access.open(path, "read", "rb", codec=access.UTF_8) as f:
        return access.file_offset(f, codec, at)


def read_header(path):
    """A CSV's header row as written (cells stripped), from its first SNIFF_BYTES, or None when it has none."""
    try:
        with access.open(path, "recognise", "rb") as f:
            return header_in(access.head_as_utf8(f.read(SNIFF_BYTES)))
    except OSError:
        return None


def header_in(head):
    """The header row in a CSV's first bytes (as UTF-8), as read_header gives it."""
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


class SigninHeader(namedtuple("SigninHeader", "columns width missing repeated absent")):
    """How a CSV's header reads as the Entra portal's sign-in download. columns: {Graph field: its place}; width: how many
    columns; missing: what it needs and lacks; repeated: names it holds more than once, so which one is meant can't be
    known; absent: optional columns it lacks (a download of service principals or managed identities has no user's)."""
    __slots__ = ()
    table = False  # the portal's own download, not a Log Analytics table (WorkspaceHeader)

    @property
    def time(self):
        """The place of the column that holds the sign-in's time."""
        return self.columns["createdDateTime"]

    @property
    def fits(self):
        return not self.missing and not self.repeated

    @property
    def near(self):
        return not self.fits and len(SIGNIN_NEEDED) + 1 - len(self.missing) >= SIGNIN_NEAR

    @property
    def problem(self):
        """What keeps it from being read, for the report."""
        return ", and ".join([f"no {', '.join(self.missing)} column"] * bool(self.missing)
                             + [f"more than one {', '.join(self.repeated)} column"] * bool(self.repeated))


def signin_header(header):
    """The SigninHeader of a CSV's header row."""
    places = {}
    for i, name in enumerate(header):
        places.setdefault(norm(name), []).append(i)
    known = SIGNIN_NEEDED + SIGNIN_ACCOUNT + SIGNIN_DETAIL + SIGNIN_USER_DETAIL + SIGNIN_FALLBACK
    found = {field: places[norm(name)] for field, name in known if norm(name) in places}
    missing = [name for field, name in SIGNIN_NEEDED if field not in found]
    if not any(field in found for field, _ in SIGNIN_ACCOUNT):
        missing.append(" or ".join(name for _, name in SIGNIN_ACCOUNT))
    optional = SIGNIN_DETAIL + (SIGNIN_USER_DETAIL if "userPrincipalName" in found else ())
    return SigninHeader({field: at[0] for field, at in found.items()}, len(header), missing,
                        [name for field, name in known if len(found.get(field, ())) > 1],
                        [name for field, name in optional if field not in found])


def is_json_name(path):
    """Whether a file is read as JSON by its suffix, as a citation of it is: every other cited file is a CSV."""
    return os.path.splitext(path)[1].lower() in (".json", ".jsonl")


class Format:
    """What one prefix read decided. Kept with the file until its size or mtime changes."""

    __slots__ = ("format", "signin_lines", "any_lines", "array", "first_open", "oversized_rejected",
                 "table", "unmarked", "signin_keys", "no_items", "vm_doubt")

    def __init__(self, format, signin_lines, any_lines, array, first_open, table=None):
        self.format = format            # "array", "lines", "tables", "csv" (the Entra portal's sign-ins) or None
        self.signin_lines = signin_lines
        self.any_lines = any_lines
        self.array = array              # one of ARRAY_DECISIONS, or None when the file is not an array
        self.first_open = first_open    # the first array value did not complete in the prefix
        self.oversized_rejected = False # the prefix could not settle the file, and it was not read
        self.table = table              # one of TABLE_DECISIONS, or None when the file is not a query response
        self.unmarked = False           # it opens as JSON in UTF-16 does, but has no byte order mark to say so
        self.signin_keys = False        # the prefix didn't settle it, but holds a key that sign-in records have
        self.no_items = False           # list responses that say they list sign-ins, and hold none: read, with no rows
        self.vm_doubt = None            # why it looks like a VM list and isn't read as one (vm_doubt), or None


# `[` or `{` after ASCII whitespace, each character two bytes, in either byte order.
_UNMARKED_UTF_16 = re.compile(rb"(?:[ \t\r\n]\0)*[\[{]\0|(?:\0[ \t\r\n])*\0[\[{]")
UNMARKED = "it looks like UTF-16 without a byte order mark"
# Why a file is named that holds a sign-in's keys and is none of the shapes read (docs/entra-signins.md lists them).
OTHER_SHAPE = "it holds the fields of a sign-in, but not in a shape that is read"
# A Log Analytics sign-in table saved as CSV (the portal's Export to CSV): the table's own column names. Microsoft
# documents neither the header's text nor how a value is written (docs/entra-signins.md says what is assumed).
# The columns entra.py reads of a row, as norm() compares them (a test holds this to entra.LOG_COLUMNS):
WORKSPACE_READ = ("CreatedDateTime", "Id", "UserPrincipalName", "ServicePrincipalName", "UserId", "IPAddress",
                  "ResourceDisplayName", "HomeTenantId", "ResourceTenantId", "ResourceIdentity", "ResourceId", "Type",
                  "Status", "ResultType", "ResultSignature", "DeviceDetail", "LocationDetails", "Location",
                  "AutonomousSystemNumber")
WORKSPACE_TIME = "CreatedDateTime"
WORKSPACE_RESULT = ("IPAddress", "ResultType")  # one of them beside the time: the shape a row as JSON is known by
# What makes a header that can't be read look like the table's all the same: a time column of the tables, and
# WORKSPACE_NEAR of these four things a sign-in row states (its address, its account, its app, its result).
WORKSPACE_TIMES = ("TimeGenerated", WORKSPACE_TIME)
WORKSPACE_STATES = (("IPAddress",), ("UserPrincipalName", "ServicePrincipalName"), ("ResourceDisplayName",),
                    ("ResultType",))
WORKSPACE_NEAR = 2
# What the export puts after a time column's name to say how its times are shown: ` [UTC]`, or the zone chosen.
_SHOWN_IN = re.compile(r"\s*\[([^\[\]]*)\]\s*\Z")


class WorkspaceHeader(namedtuple("WorkspaceHeader", "names width missing repeated time utc looks time_name")):
    """How a CSV's header reads as a Log Analytics sign-in table. names: each column's name without what follows it in
    brackets, by place, a column that is read under the table's own name for it (WORKSPACE_READ) however the file spells
    it; width: how many columns; missing: what it needs and lacks; repeated: columns read that it holds
    more than once; time: the place of CreatedDateTime, or None; utc: whether that column's name says its times are UTC;
    looks: whether it holds enough of the table's columns to be taken for it; time_name: the time column's name as the
    file writes it."""
    __slots__ = ()
    table, absent = True, ()

    @property
    def fits(self):
        return not self.missing and not self.repeated

    @property
    def near(self):
        return not self.fits and self.looks

    @property
    def problem(self):
        return SigninHeader.problem.fget(self)


def workspace_header(header):
    """The WorkspaceHeader of a CSV's header row."""
    names, shown = [], []
    for name in header:
        said = _SHOWN_IN.search(name)
        names.append(name[:said.start()].strip() if said else name.strip())
        shown.append(norm(said.group(1)) if said else None)
    # One rule says which column is which: a name norm() takes for a column read becomes that column's own name here,
    # so a row is read under the names this header was accepted by, however the file spells them.
    own = {norm(name): name for name in WORKSPACE_READ}
    names = [own.get(norm(name), name) for name in names]
    places = {}
    for i, name in enumerate(names):
        places.setdefault(norm(name), []).append(i)
    time = places.get(norm(WORKSPACE_TIME), [None])[0]
    missing = [] if time is not None else [WORKSPACE_TIME]
    if not any(norm(name) in places for name in WORKSPACE_RESULT):
        missing.append(" or ".join(WORKSPACE_RESULT))
    looks = (any(norm(name) in places for name in WORKSPACE_TIMES)
             and sum(any(norm(name) in places for name in group) for group in WORKSPACE_STATES) >= WORKSPACE_NEAR)
    return WorkspaceHeader(names, len(header), missing,
                           [name for name in WORKSPACE_READ if len(places.get(norm(name), ())) > 1],
                           time, time is not None and shown[time] == "utc", looks,
                           header[time].strip() if time is not None else "")


def not_json(found):
    """Why a file that opens as no JSON the builder reads was not read."""
    return UNMARKED if found.unmarked else "not a JSON array or recognised sign-in JSON Lines"


def portal_format():
    """The decision for a CSV whose header fits the Entra portal's sign-in download."""
    return Format("csv", False, False, None, False)


def large_record_note(first_open, maybe):
    """Why a file the prefix could not settle was not taken. maybe: it may be sign-ins (may_be_signins), so the analyst
    can say it is; of any other file, a list of virtual machines say, the report doesn't suggest it."""
    note = f"{'first' if first_open else 'a later'} record is larger than {SNIFF_BYTES // 1024} KiB"
    if maybe:
        return note + "; if it holds sign-ins, the manifest can name it as sign-ins"
    return note + ", and nothing in the part read looks like a sign-in"


# Keys that Microsoft Graph's sign-in records have and its other objects don't, lower case. createdDateTime and
# ipAddress are on others too, so those two count only together (ResultType: Log Analytics' sign-in tables).
SIGNIN_ONLY_KEYS = frozenset({"appliedconditionalaccesspolicies", "authenticationprocessingdetails",
                              "authenticationrequirement", "clientappused", "conditionalaccessstatus", "isinteractive",
                              "signineventtypes", "signinidentifier"})
_JSON_KEY = re.compile(rb'(?<!\\)"([A-Za-z]+)"[ \t\r\n]*:')


def has_signin_keys(head):
    """Whether JSON text holds, at any depth, a key that says it may be a sign-in log. A name inside a string is no
    key: its quotes are escaped there. It only ever makes the report name a file, never read one."""
    keys = {key.decode("ascii").lower() for key in _JSON_KEY.findall(head)}
    return bool(keys & SIGNIN_ONLY_KEYS) or ("createddatetime" in keys and bool(keys & {"ipaddress", "resulttype"}))


def may_be_signins(found, rel):
    """Whether a file that wasn't taken may be sign-ins all the same: by a key it holds, or by its name."""
    return found.signin_keys or "signin" in norm(PurePosixPath(rel).name)


def json_format(path):
    """Choose the record format by its first non-blank byte, ignoring a leading UTF-8 BOM.

    `array`: a top-level array; `tables`: a Log Analytics query response; `lines`: JSON objects, one per line.
    The readers validate the records.
    None: neither opening shape within SNIFF_BYTES (also covers empty files). The suffix never decides.
    The answer is read once and reused (file_format) until the file's size or mtime changes.
    """
    return file_format(path)


def file_format(path):
    """``array``, ``lines``, ``tables``, ``csv`` or None. `json_format`'s answer, decided once and kept with the file.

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
        raw = handle.read(SNIFF_BYTES)
    head = access.head_as_utf8(raw)
    header = None if is_json_name(path) else header_in(head)
    if header and (signin_header(header).fits or workspace_header(header).fits):
        found = portal_format()
    else:
        found = _decide(head, st.st_size > len(raw))
        found.unmarked = _UNMARKED_UTF_16.match(raw) is not None and access.plainly_utf16(raw) is None
        if input_decision(found) not in (ARRAY_SIGNINS, LINE_SIGNINS, TABLE_SIGNINS, ARRAY_VMS):
            found.signin_keys = has_signin_keys(head.replace(b"\0", b"") if found.unmarked else head)
            found.vm_doubt = vm_doubt(head.replace(b"\0", b"") if found.unmarked else head)
    access.remember_format(path, st.st_size, st.st_mtime_ns, found)
    return found


def signin_shaped(item):
    """The sign-in shape entra.py's is_signin tests (a test holds the two together): an object with createdDateTime,
    and ipAddress or status (Microsoft Graph's names), or with CreatedDateTime, and IPAddress or ResultType (the
    columns of Log Analytics' sign-in tables)."""
    if not isinstance(item, dict):
        return False
    if (("createdDateTime" in item and ("ipAddress" in item or "status" in item))
            or ("CreatedDateTime" in item and ("IPAddress" in item or "ResultType" in item))):
        return True
    # Any other letter case (a Graph record saved by PowerShell starts each name with a capital): the same names.
    names = {name.lower() for name in item}
    return "createddatetime" in names and not names.isdisjoint(("ipaddress", "resulttype", "status"))


def vm_shaped(item):
    """A record of a virtual machine: an object whose type is Microsoft.Compute/virtualMachines (ASCII case aside), with
    a name, a resource id and the vmId only a VM has (`az resource list` gives the type without it)."""
    return vm_fields(item) is not None


VM_TYPE = "microsoft.compute/virtualmachines"
_RESOURCE_GROUP = re.compile(r"/resourceGroups/([^/]+)/", re.IGNORECASE)


def _folded(value):
    """An object's members under their names in lower case; none for anything else."""
    return {k.lower(): v for k, v in value.items()} if isinstance(value, dict) else {}


def vm_fields(item):
    """What a record states of a virtual machine, under the names `az vm list` gives: id, name, vmId, computerName and
    resourceGroup, each as trimmed text, '' for one it doesn't state. None when it isn't a VM's record.

    The three shapes Microsoft's tools write are read (docs/inputs.md): `az vm list`'s, with everything at the top; the
    REST API's, with vmId and osProfile under `properties` and the resource group only inside the id; and Azure
    PowerShell's, whose names start with a capital, so every name here compares with letter case aside."""
    top = _folded(item)

    def text(value):
        return value.strip() if isinstance(value, str) else ""

    if text(top.get("type")).lower() != VM_TYPE:
        return None
    inner = _folded(top.get("properties"))
    found = {"id": text(top.get("id")), "name": text(top.get("name")),
             "vmId": text(top.get("vmid")) or text(inner.get("vmid"))}
    if not all(found.values()):
        return None
    profile = _folded(top["osprofile"] if "osprofile" in top else inner.get("osprofile"))
    found["computerName"] = text(profile.get("computername"))
    inside = _RESOURCE_GROUP.search(found["id"])
    found["resourceGroup"] = (text(top.get("resourcegroup")) or text(top.get("resourcegroupname"))
                              or (inside.group(1) if inside else ""))
    return found


# A record that says it is a VM, wherever it is in the text: its `type`, written as JSON writes a member. A name inside
# a string has its quotes escaped there, so it is no match.
_VM_TYPED = re.compile(rb'(?<!\\)"type"[ \t\r\n]*:[ \t\r\n]*"microsoft\.compute/virtualmachines"', re.IGNORECASE)
VM_HOLDS = "it holds Azure virtual machines (type Microsoft.Compute/virtualMachines), but "


def vm_doubt(head):
    """Why a file that isn't read as a VM list looks like one all the same, for the report: the field its records lack,
    or the shape that isn't expected. None when nothing in the prefix says it holds VMs. It only ever names a file."""
    if not _VM_TYPED.search(head):
        return None
    try:
        text = _text_prefix(head.removeprefix(b"\xef\xbb\xbf"))
    except UnicodeDecodeError:
        text = ""
    return VM_HOLDS + (_vm_problem(text, _skip_ws(text, 0)) or "not in a shape that is read")


def _vm_typed(item):
    kind = _folded(item).get("type")
    return isinstance(kind, str) and kind.strip().lower() == VM_TYPE


def _vm_lacks(item):
    """What a record that says it is a VM lacks of what a VM list's records have, as a sentence's end, or None."""
    top = _folded(item)
    held = {"name": top.get("name"), "id": top.get("id"),
            "vmId": top.get("vmid") or _folded(top.get("properties")).get("vmid")}
    lacks = [name for name, value in held.items() if not (isinstance(value, str) and value.strip())]
    return f"its records have no {', '.join(lacks)}" if lacks else None


def _vm_problem(text, start):
    """What is wrong with the VM records at the top of ``text``, or None when the prefix doesn't show it."""
    if text[start:start + 1] == "[":
        at, left = _enter(text, start, "["), DETECT_RECORDS
        while at is not None and left:
            decoded, why = _decode(text, at)
            if why is not None:
                return None
            if _vm_typed(decoded[0]):
                return _vm_lacks(decoded[0])
            if isinstance(decoded[0], dict) and isinstance(decoded[0].get(jsonstream.PAGE_ITEMS), list):
                return "it is an array of list responses, which are read one after another"
            at, left = _next(text, at), left - 1
        return None
    decoded, why = _decode(text, start) if text[start:start + 1] == "{" else (None, "no object")
    if why is not None:
        return None
    if _vm_typed(decoded[0]):
        return _vm_lacks(decoded[0]) or "its record is not in an array, or in a list response's `value`"
    for name, value in decoded[0].items():
        typed = [item for item in value[:DETECT_RECORDS] if _vm_typed(item)] if isinstance(value, list) else []
        if typed and name != jsonstream.PAGE_ITEMS:
            return f"its list is under `{name}`, where a list response holds it under `value`"
        if typed:
            return _vm_lacks(typed[0])
    return None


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

    ``None`` means the file is not an array, JSON Lines, a query response or the portal's CSV. An array value outside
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
    if found.format == "tables":
        return found.table
    if found.format == "csv":
        return CSV_SIGNINS
    return None


def refusal(found, rel):
    """Why a discovered file was not taken, as ``(report text, skip reason)``.

    ``(None, None)`` counts the file as other JSON and does not name it. A broken array is named
    ``unreadable JSON file`` and counted under that skip. Any decision this function does not know
    is named, so a decision added later cannot be silent and cannot be counted as other JSON.
    """
    decision = input_decision(found)
    if decision in (ARRAY_OTHER, LINE_OTHER, TABLE_OTHER) and found.signin_keys:
        return OTHER_SHAPE, None  # sign-ins by their fields, in a shape that isn't read: said, never only counted
    if decision in (ARRAY_SIGNINS, LINE_SIGNINS, TABLE_SIGNINS, ARRAY_OTHER, LINE_OTHER, TABLE_OTHER):
        return None, None
    if decision == ARRAY_MORE:
        return large_record_note(found.first_open, may_be_signins(found, rel)), None
    if decision == ARRAY_BROKEN:
        why = "unreadable JSON file"
        return why + (f": {UNMARKED}" if found.unmarked else ""), f"entra: {why}"
    if decision == LINE_UNRECOGNISED or decision is None:
        return not_json(found), None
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
            array, first_open = _array_decision(_text_prefix(stripped), continues)
        except UnicodeDecodeError:
            array = ARRAY_BROKEN
    table = None
    if kind == "lines" and b'"tables"' in stripped:
        tables = _response_tables(stripped)
        if tables:
            kind = "tables"
            signin = any(signin_shaped(dict.fromkeys(names)) for names in tables)
            table = TABLE_SIGNINS if signin else TABLE_OTHER
    found_none = False
    if kind == "lines" and not signin_lines and b'"value"' in stripped:
        # A list response is the array its `value` holds (jsonstream.array_items), when that is sign-ins or VMs.
        # One that holds anything else stays what it was, so nothing that cites it changes.
        listed, found_none = _pages_decision(stripped, continues)
        if listed in (ARRAY_SIGNINS, ARRAY_VMS):
            kind, array = "array", listed
    found = Format(kind, signin_lines, any_lines, array, first_open, table)
    found.no_items = found_none
    return found


def _array_decision(text, continues):
    """(one of ARRAY_DECISIONS, whether its first value did not complete) for the prefix of an array."""
    settled, opened = settle_array(text)
    if settled != ARRAY_MORE:
        return settled, False
    if not continues:
        return ARRAY_BROKEN, False
    if opened and _cutoff_is_signin(text):
        return ARRAY_SIGNINS, False  # the first record did not finish, but its top-level keys already have the sign-in shape
    return ARRAY_MORE, opened


def _pages_decision(data, continues):
    """(ARRAY_SIGNINS, ARRAY_VMS or None; whether it is sign-ins that hold none) for the prefix of list responses, one
    page after another.

    The pages are judged as the one array they are read as (jsonstream.array_items): the first of their items, up to
    DETECT_RECORDS of them through all the pages, that is a sign-in or a VM decides it. So a page with no items, or
    with none that can be read, doesn't hide the pages after it. None leaves the file what it was: other JSON.

    Pages that all hold nothing say what they list only in Graph's `@odata.context`. When the first page's names
    signIns and the prefix holds the whole file, it is a sign-in export with no sign-ins: read, with no rows."""
    try:
        text = _text_prefix(data)
    except UnicodeDecodeError:
        return None, False
    start, left, pages, items, says = 0, DETECT_RECORDS, 0, 0, False
    while left > 0:
        start = _skip_ws(text, start)
        if start >= len(text):
            break
        listed = _page_items(text, start)
        if listed is None:
            # An error response where a page would be (a request that failed) is passed over, as the read passes it.
            decoded, why = _decode(text, start)
            if why is None and isinstance(decoded[0], dict) and "error" in decoded[0] and jsonstream.PAGE_ITEMS not in decoded[0]:
                start = decoded[1]
                continue
            return None, False
        settled, opened = settle_array(text[listed:], left)
        if settled == ARRAY_MORE and continues and opened and _cutoff_is_signin(text[listed:]):
            settled = ARRAY_SIGNINS  # as for an array whose first record is cut off
        if settled in (ARRAY_SIGNINS, ARRAY_VMS):
            return settled, False
        decoded, why = _decode(text, start) if settled == ARRAY_OTHER else (None, "undecided")
        if why is not None or not isinstance(decoded[0].get(jsonstream.PAGE_ITEMS), list):
            return None, False
        page, start = decoded
        if not pages:
            context = page.get("@odata.context")
            says = isinstance(context, str) and "signins" in context.lower()
        pages += 1
        items += len(page[jsonstream.PAGE_ITEMS])
        left -= len(page[jsonstream.PAGE_ITEMS])
    else:
        return None, False  # that many items, none a sign-in or a VM
    if pages and not items and says and not continues:
        return ARRAY_SIGNINS, True
    return None, False


def _page_items(text, start):
    """Where the items of the list response at ``start`` begin: the `[` of that object's `value`. None when the prefix
    doesn't reach it, or it isn't one."""
    at = _enter(text, start, "{")
    while at is not None:
        key, at = _member(text, at)
        if key == jsonstream.PAGE_ITEMS:
            return at if text[at:at + 1] == "[" else None
        at = _next(text, at)
    return None


def _response_tables(data):
    """The column names of each table the prefix of a Log Analytics query response shows, in file order.

    Empty when it is anything else: a top-level object whose ``tables`` is an array of tables, each stating its
    ``columns``. Only columns that end inside the prefix count, so a table after rows that run past it is not seen.
    """
    try:
        text = _text_prefix(data)
    except UnicodeDecodeError:
        return []
    found = []
    at = _enter(text, 0, "{")
    while at is not None:
        key, at = _member(text, at)
        if key == "tables":
            at = _enter(text, at, "[")
            while at is not None:
                inside = _enter(text, at, "{")
                while inside is not None:
                    key, inside = _member(text, inside)
                    if key == "columns":
                        decoded, why = _decode(text, inside)
                        names = jsonstream.column_names(decoded[0]) if why is None else None
                        if names:
                            found.append(names)
                        break
                    inside = _next(text, inside)
                at = _next(text, at)
            break
        at = _next(text, at)
    return found


def _enter(text, index, opening):
    """The index of the first member or item of the container at ``index``, or None when it isn't one or is empty."""
    index = _skip_ws(text, index)
    if text[index:index + 1] != opening:
        return None
    index = _skip_ws(text, index + 1)
    return None if index >= len(text) or text[index] in "]}" else index


def _member(text, index):
    """An object member's key and the index of its value; ``(None, None)`` when the prefix doesn't hold both."""
    key, index = _json_string(text, index)
    if key is None:
        return None, None
    index = _skip_ws(text, index)
    if text[index:index + 1] != ":":
        return None, None
    return key, _skip_ws(text, index + 1)


def _next(text, index):
    """The index of the member or item after the value at ``index``; None when there is none in the prefix."""
    if index is None:
        return None
    decoded, why = _decode(text, index)
    if why is not None:
        return None
    index = _skip_ws(text, decoded[1])
    if text[index:index + 1] != ",":
        return None
    index = _skip_ws(text, index + 1)
    return index if index < len(text) else None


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
    ``limit`` values has the sign-in shape), ``vms`` (one has the Azure VM shape, and none before it a sign-in's), ``other`` (the array ended, or that many values did not),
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
        if vm_shaped(value):
            return ARRAY_VMS, False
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
        given = 0
        try:
            for row in self._records_from(0, progress):
                given += 1
                yield row
        except UnicodeDecodeError:
            if not is_other_encoding(self.path):
                raise
            # The rows given so far are ASCII, the same in Windows-1252 (access.reads_as_1252): go on after them.
            yield from self._records_from(given, progress)

    def _records_from(self, start, progress):
        with access.open(self.path, "read", "r", encoding="utf-8-sig", newline="", progress=progress) as f:
            n = 0
            for n, row in enumerate(csv.reader(f)):
                if progress and n % 256 == 0:
                    progress.tick(rows=n)
                if n >= start:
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


def error_pages_text(count, what):
    """What the report says of a list response with error responses where pages would be. what: `sign-ins` or `VMs`."""
    return ((f"{count:,} of its pages is an error response, not a page of the list" if count == 1 else
             f"{count:,} of its pages are error responses, not pages of the list")
            + f": the {what} they would hold are missing")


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
        self.entra = []          # [(path, rel)] JSON arrays, JSON Lines files, query responses and the portal's
                                 # CSV downloads, in path order
        self.entra_by = "discovery"
        self.entra_read = None   # [rel] files entra.py read as sign-ins, set by note_entra
        self.malformed = {}      # rel -> {count, lines}: a JSON Lines file's lines that aren't JSON, how many and the
                                 # first MALFORMED_SHOWN, set by note_entra
        self.incomplete = {}     # rel -> {record, byte, size, read}: an array that stopped early (no record: damaged
                                 # after its end), set by note_entra
        self.entra_errors = {}   # rel -> reason it wasn't read; counted in the build report, named on request
        self.entra_doubts = set()  # of those, the ones the report names: they may be sign-ins, or the analyst said so
        self.entra_other = set() # non-sign-in JSON files, counted the same way
        self.azure_vms = []      # [(path, rel)] JSON arrays of Azure VMs, in path order (azure.py)
        self.azure_by = "discovery"
        self.azure_read = []     # [rel] the ones azure.py read, set by azure.match
        self.azure_errors = {}   # rel -> why one wasn't read, or isn't whole (a line each); printed in the build report
        self.manifest = None     # its rel (or name) when one was used
        self.case_window = None  # (first, last) when the manifest sets it
        self.times = {}          # role -> what the report says of its rows and times; "entra": {rel: the same}
        self.capped = []         # `check first` lines about sign-in files exactly as long as an export can be
        self.index = {}          # file name, case folded -> [(folder rel tuple, name as on disk)]
        self._listing = {}       # case_paths' cache of folder listings
        self.lists = set()       # real paths of the lists picked (each single-file role): never evidence
        self.links_out = []      # rel of each link skipped because it leaves the root
        self.stats = {"files": 0, "folders": 0, "pruned": 0, "seconds": 0.0}
        self.evidence = set()    # folders (rel, '' for the root) a cited file was found under
        self.timeline_citations = None  # what became of the files the timeline cites, set by cited_files
        self._copies = {}        # role -> [report.Copy], for each of its others
        self._compare_left = report.COMPARE_BYTES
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
        if rel.is_absolute() or re.match(r"^[A-Za-z]:", str(rel)) or not rel.parts:
            return None, "outside the case"
        # Every name compares with case folded (docs/inputs.md): the root and Parsed are looked in on disk, every
        # other folder where the walk saw the cited path's tail.
        cands = []  # (base parts as on disk, path)
        n = len(rel.parts)
        dotted = ".." in rel.parts
        reason = "outside the case"
        for start in ((), ("Parsed",)):
            parts = list(start)
            for part in rel.parts:
                if part == "..":
                    if not parts:
                        break  # this base leaves the root, even if later components would re-enter it
                    parts.pop()
                else:
                    parts.append(part)
            else:
                parts = tuple(parts)
                if reason == "outside the case":
                    reason = "no such file"
                why = self.exclusion_reason(Path(self.root, *parts))
                if why:
                    # A guess can match a rule when no file is there. Record it only if the lookup
                    # stays unresolved for that reason (below), so a file found elsewhere is not excluded.
                    reason = why
                    continue
                for path in case_paths(self.root, parts, self._listing, blocked=self.exclusion_reason):
                    actual = path.relative_to(self.root).parts
                    base = start if dotted else actual[:len(actual) - n]
                    cands.append((base, path))
        if not dotted and rel.suffix.lower() in CITABLE:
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
        if dotted:  # the lookup started from the root or Parsed, and `..` left it: say where the file is
            base = path.relative_to(self.root).parts[:-1]
        self.evidence.add(PurePosixPath(*base).as_posix() if base else "")
        return path, None

    def cited_files(self, files):
        """Look up every file the timeline cites, and keep what became of them for the map and its report."""
        failed = [(file, self.resolve(file)[1]) for file in sorted(files)]
        self.timeline_citations = {"files": len(failed),
                                   "not_opened": [{"file": file, "why": why} for file, why in failed if why]}
        if failed and all(why in NOT_FOUND for _file, why in failed):
            state = self.parsed_state()
            if state:
                self.timeline_citations["parsed"] = state

    def parsed_state(self):
        """'missing' or 'empty' (no file anywhere in it) for the case's Parsed folder, else None. One the analyst
        excluded is neither: the report says so where it says what each rule matched."""
        folders = [p for p in case_paths(self.root, ("Parsed",), self._listing) if p.is_dir()]
        for folder in folders:
            if self.exclusion_reason(folder):
                return None
            for _path, _folders, files in os.walk(folder):
                if files:
                    return None
        return "empty" if folders else "missing"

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

    def note_times(self, sources, findings):
        """Keep what the report says of each source's rows and times (spans.py). findings: the map's story, or None."""
        logs = [s for s in sources if s["adapter"] == "entra"]
        self.times = {"timeline": spans.words(sources[0]["rows"], sources[0]["times"]),
                      "entra": {s["file"]: spans.words(s["rows"], s["times"]) for s in logs}}
        if findings:
            self.times["findings"] = spans.words(findings["rows"], findings["times"])
        if len(logs) > 1:
            self.times["together"] = spans.together(logs)
        self.capped = spans.capped_lines(logs)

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
                if access.encoding_name(p.path):
                    entry["encoding"] = access.encoding_name(p.path)
                if p.columns:
                    entry["columns"] = dict(p.columns)
            others = [{"file": r, "why": w} for r, w in (p.others if p else self.unpicked.get(role, []))]
            others += [{"file": r, "why": "near miss: no " + ", ".join(m)} for r, m in self.near_misses(role)]
            if others:
                entry["others"] = others
            roles[role] = entry
        read = self.entra_read or []
        roles["entra"] = {"files": read, "by": self.entra_by,
                          "why": (f"{len(read)} of {len(self.entra)} {self.entra_kinds()} hold Entra sign-in records"
                                  if self.entra_by == "discovery" else f"named in {self.entra_by_text()}")}
        if self.malformed:
            roles["entra"]["malformed"] = [{"file": rel, "count": bad["count"], "lines": list(bad["lines"])}
                                           for rel, bad in sorted(self.malformed.items())]
        roles["azure_vms"] = {"files": list(self.azure_read), "by": self.azure_by,
                              "why": ("JSON arrays of Azure VMs, found by their content" if self.azure_read else
                                      "no JSON array reads as one") if self.azure_by == "discovery"
                              else f"named in {self.manifest}"}
        out = {"roles": roles, "evidence": sorted(self.evidence)}
        if self.timeline_citations:
            out["timeline_citations"] = self.timeline_citations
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

    def entra_kinds(self):
        """What the files looked at for sign-ins are, for the report."""
        return "JSON files" if all(is_json_name(rel) for _, rel in self.entra) else "JSON and CSV files"

    def entra_by_text(self):
        return "the manifest" if self.entra_by == "manifest" else self.entra_by

    def report(self, list_candidates=False):
        """The discovery report: each role, the file picked and why, then the other files that read as it.

        Those others are one count. A close call names the closest few and counts the rest. list_candidates
        names every one, and every file not read, which is what `--list-candidates` asks the builder to print."""
        return self.report_head(list_candidates) + self.report_tail(list_candidates)

    def copies(self, role):
        """[report.Copy] for each other file that reads as this role; none when no file was used for it."""
        pick = self.picks.get(role)
        if pick is None or not pick.others:
            return []
        if role not in self._copies:
            self._copies[role], self._compare_left = report.compare(
                pick.path, [Path(self.root, *PurePosixPath(r).parts) for r, _why in pick.others], access,
                self._compare_left)
        return self._copies[role]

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
        copies = self.copies(role)
        named = others if list_candidates else others[:RUNNERS_SHOWN] if self.close_call(role, pick) else ()
        lines = [f"    also saw {r}: {w}" + (f"; {copies[i].text()}" if copies else "") for i, (r, w) in enumerate(named)]
        rest = others[len(named):]
        if rest:
            lines.append(others_count(role, len(rest)))
            lines.append(f"      in {report.folders_text(r for r, _why in rest)}")
            if copies:
                lines.append(f"      compared with the one used: {report.copies_text(copies[len(named):])}")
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
        links = sorted(self.links_out)
        lines += [f"  skipped link out of the case: {r}" for r in links[:report.SHOWN]]
        if links[report.SHOWN:]:
            lines.append(f"  skipped links out of the case: {len(links) - report.SHOWN} more (casemap.json, inputs.links_skipped)")
        return lines

    def problems(self, list_candidates=False):
        """The lines about files that report.arrange puts first."""
        lines = []
        limit = None if list_candidates else report.SHOWN

        def listed(items, more):
            lines.extend(f"{report.PROBLEM}  {item}" for item in items[:limit])
            if limit and items[limit:]:
                lines.append(f"{report.PROBLEM}  and {len(items) - limit} more ({more})")
        for role in SINGLE:
            pick = self.picks.get(role)
            ahead = [f"{r}: {copy.text()}" for (r, _why), copy in zip(pick.others if pick else (), self.copies(role))
                     if copy.ahead]
            if ahead:
                lines.append(f"{report.PROBLEM}{ROLE_NAME[role]}: {report.plural(len(ahead), 'file')} not used "
                             f"{'is' if len(ahead) == 1 else 'are'} newer and longer than {pick.rel}. If the wrong one "
                             f"was used, name the right one with {FLAGS[role]}")
                listed(ahead, "--list-candidates names them")
        doubts = sorted(self.entra_doubts & self.entra_errors.keys())
        if doubts:
            lines.append(f"{report.PROBLEM}{report.plural(len(doubts), 'file')} that may hold Entra sign-ins "
                         f"{'was' if len(doubts) == 1 else 'were'} not read:")
            listed([f"{rel}: {self.entra_errors[rel]}; not read" for rel in doubts], "--list-candidates names them")
        cut = [incomplete_text(rel, facts) for rel, facts in sorted(self.incomplete.items()) if "record" in facts]
        if cut:
            lines.append(f"{report.PROBLEM}{report.plural(len(cut), 'sign-in file')} read only in part:")
            listed(cut, "casemap.json, sources, incomplete")
        lines += self.capped
        if self.azure_errors:
            lines.append(f"{report.PROBLEM}Azure VM lists not read, or not to the end:")
            listed([line for _rel, why in sorted(self.azure_errors.items()) for line in why.split("\n")],
                   "--list-candidates names them")
        return lines + self.citation_problems()

    def citation_problems(self):
        """The citations that open nothing, but for what the analyst excluded: plainly, when it is all of them."""
        cited, lines = self.timeline_citations or {"files": 0, "not_opened": []}, []
        by_why = {}
        for f in cited["not_opened"]:
            if f["why"] != "ambiguous citation" and not f["why"].startswith("excluded by"):
                by_why.setdefault(f["why"], []).append(f["file"])
        total, failed = cited["files"], sum(map(len, by_why.values()))
        if failed and failed == total and set(by_why) <= set(NOT_FOUND):
            parsed = {"missing": " The case has no Parsed folder.", "empty": " The case's Parsed folder is empty."}
            lines.append(report.PROBLEM + ("The one file the timeline cites was not found" if total == 1 else
                                           f"None of the {total:,} files the timeline cites was found")
                         + ", so no timeline row's evidence can be opened from this map."
                         + parsed.get(cited.get("parsed"), ""))
        elif failed:
            lines.append(f"{report.PROBLEM}{failed:,} of the {report.plural(total, 'file')} the timeline cites can't be "
                         "opened from this map:")
        for why, files in sorted(by_why.items()):
            lines.append(f"{report.PROBLEM}  {why}: " + report.some(files, 5, "casemap.json, inputs.timeline_citations"))
        double = sorted(self.ambiguous.items())
        if double:
            lines.append(f"{report.PROBLEM}{report.plural(len(double), 'cited file')} could be more than one file in the "
                         "case, so the rows can't be opened:")
            lines += [f"{report.PROBLEM}  ambiguous citation {file}: {len(matches)} files match "
                      f"({report.some(matches, 3)}); not read" for file, matches in double[:report.SHOWN]]
            if double[report.SHOWN:]:
                lines.append(f"{report.PROBLEM}  and {len(double) - report.SHOWN} more (casemap.json, inputs.ambiguous)")
        return lines

    def report_tail(self, list_candidates=False):
        """What reading found: the Entra files read, the evidence folders citations resolved in, ambiguities. The lines
        marked as problems come first here, and in the build's report (report.arrange)."""
        lines = self.problems(list_candidates)
        read = self.entra_read or []
        files = lambda n, what="files": f"{n} {what[:-1] if n == 1 else what}"
        for role, what in (("timeline", ""), ("findings", ", by First Seen")):
            if role in self.times:
                lines.append(f"  {ROLE_NAME[role]}{what}: {self.times[role]}")
        for role in SINGLE:
            name = access.encoding_name(self.picks[role].path) if self.picks.get(role) else None
            if name:
                lines.append(f"  {ROLE_NAME[role]}: read as {name}")
        paths = {rel: path for path, rel in self.entra + self.azure_vms}

        def read_as(rel, indent):
            name = access.encoding_name(paths[rel])
            return [f"{indent}read as {name}"] if name else []
        named = "" if self.entra_by == "discovery" else f" (named in {self.entra_by_text()})"
        together = f"; {self.times['together']}" if "together" in self.times else ""
        lines.append(f"  {ROLE_NAME['entra']}: {files(len(read))}{named}{together}")
        said = self.times.get("entra", {})
        # Many files are named only up to a count, those with something to say about them first.
        noted = [r for r in read if r in self.malformed or r in self.incomplete or read_as(r, "")]
        ranked = noted + sorted(set(read) - set(noted))
        named_files = set(ranked if list_candidates else ranked[:report.SHOWN])
        for r in read:
            if r not in named_files:
                continue
            lines.append(f"    {r}" + (f": {said[r]}" if r in said else ""))
            lines += read_as(r, "      ")
            damage = self.incomplete.get(r)
            if damage and "record" not in damage:  # else it lost records: report.PROBLEM, above
                lines.append(f"    {incomplete_text(r, damage)}")
            bad = self.malformed.get(r)
            if bad:
                line_numbers = ", ".join(str(n) for n in bad["lines"])
                uncounted = bad["count"] - len(bad["lines"])
                more_lines = f" and {uncounted} more" if uncounted else ""
                lines.append(f"      {'line' if bad['count'] == 1 else 'lines'} {line_numbers}{more_lines} not JSON: skipped")
        if len(read) > len(named_files):
            unsaid = len(set(noted) - named_files)
            lines.append(f"    and {len(read) - len(named_files)} more"
                         + (f", {unsaid} with lines skipped, damage or another encoding" if unsaid else "")
                         + ": --list-candidates names them")
        unread = {rel: f"{why}; not read" for rel, why in self.entra_errors.items() if rel not in self.entra_doubts}
        unread.update(dict.fromkeys(self.entra_other, "not sign-ins"))
        if unread and list_candidates:
            lines += [f"    {rel}: {why}" for rel, why in sorted(unread.items())]
        elif unread:
            lines.append(f"    {files(len(unread), 'other JSON files')} not read as sign-ins: --list-candidates names "
                         f"{'it and says why' if len(unread) == 1 else 'them and says why'}")
        if self.azure_read or self.azure_errors:
            how = "" if self.azure_by == "discovery" else " (named in the manifest)"
            lines.append(f"  {ROLE_NAME['azure_vms']}: {files(len(self.azure_read))}{how}")
            for r in self.azure_read:
                lines += [f"    {r}"] + read_as(r, "      ")
        if self.evidence:
            lines.append("  evidence folders: " + report.some((e or "(the case root)" for e in sorted(self.evidence)),
                                                              where="casemap.json, inputs.evidence"))
        excluded = sorted(self.excluded_citations.items())
        for file, why in excluded[:report.SHOWN]:
            lines.append(f"  citation {file}: {why}; excluded path not read; citation kept")
        if excluded[report.SHOWN:]:
            lines.append(f"  and {len(excluded) - report.SHOWN} more citations of excluded paths (casemap.json, "
                         "inputs.excluded_citations)")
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
    """One pass over the root: [(rel, path, header)] for each CSV but the Entra portal's sign-in downloads, the Entra
    candidates, the citation index.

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
                try:
                    st = os.stat(e.path)
                except OSError:
                    continue
                header = read_header(e.path)
                if not signin_csv(inputs, rel, Path(e.path), header, st):
                    csvs.append((rel, Path(e.path), header))
            elif name.casefold() != MANIFEST.casefold():
                try:
                    format = json_format(e.path)
                except OSError:
                    inputs.entra_errors[rel] = "not readable"
                    inputs.entra_doubts.add(rel)
                    continue
                if format == "array" and file_decision(e.path).array == ARRAY_VMS:
                    inputs.azure_vms.append((Path(e.path), rel))
                elif format in ("array", "tables") or (format == "lines" and is_json_lines(e.path)):
                    inputs.entra.append((Path(e.path), rel))
                elif format == "lines" and is_json_lines(e.path, signins=False):
                    if file_decision(e.path).signin_keys:
                        inputs.entra_errors[rel] = OTHER_SHAPE
                        inputs.entra_doubts.add(rel)
                    else:
                        inputs.entra_other.add(rel)
                else:
                    found = file_decision(e.path)
                    inputs.entra_errors[rel] = not_json(found)
                    if may_be_signins(found, rel):
                        inputs.entra_doubts.add(rel)
                doubt = file_decision(e.path).vm_doubt
                if doubt:  # it says it holds VMs, and isn't a list that is read: named, never only counted
                    inputs.azure_errors[rel] = f"{rel}: {doubt}; not read"
        if progress:
            progress.tick(folders=inputs.stats["folders"], files=inputs.stats["files"])
    return csvs


def signin_csv(inputs, rel, path, header, st):
    """Whether a CSV is the Entra portal's sign-in download, which is then an Entra candidate and never a case list.
    st: the file's os.stat from before its header was read.
    One that only looks like it, by most of its columns or by its name (a translated header), is named in the report. A
    name never makes a file sign-ins. A header that reads as a case list is that list."""
    if header is None:
        return False
    found, table = signin_header(header), workspace_header(header)
    named = "signin" in norm(path.name)
    if (not (found.fits or found.near or table.fits or table.near or named)
            or any(not match_columns(role, header)[1] for role in SINGLE)):
        return False
    if found.fits or table.fits:
        inputs.entra.append((path, rel))
        access.remember_format(path, st.st_size, st.st_mtime_ns, portal_format())  # so the prefix is read once
        return True
    inputs.entra_doubts.add(rel)
    if table.near and not found.near:
        inputs.entra_errors[rel] = f"looks like a Log Analytics sign-in table saved as CSV, but it has {table.problem}"
    else:
        inputs.entra_errors[rel] = f"{'looks' if found.near else 'named'} like an Entra sign-in CSV, but it has {found.problem}"
    return False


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
        inputs.case_window = spec.pop("case_window", None)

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
    # A CSV a flag or the manifest names as a case list is that list, so its rows are no evidence.
    inputs.entra = [(path, rel) for path, rel in inputs.entra
                    if is_json_name(rel) or inputs.usable(path)[0] not in inputs.lists]
    if "entra" in spec:
        inputs.entra_by = "manifest"
        inputs.entra = []
        inputs.entra_errors.clear()
        inputs.entra_doubts.clear()
        inputs.entra_other.clear()
        for f in (spec["entra"] or {}).get("files", []):
            path = given_path(inputs, f, "entra", problems, from_root=True)
            if path is not None:
                inputs.entra.append((path, rel_of(root, path)))
    inputs.entra.sort(key=lambda x: x[1])
    if "azure_vms" in spec:
        inputs.azure_by = "manifest"
        inputs.azure_errors.clear()  # the analyst has said which files are VM lists: none is guessed at beside them
        given = [(given_path(inputs, f, "azure_vms", problems, from_root=True))
                 for f in (spec["azure_vms"] or {}).get("files", [])]
        inputs.azure_vms = [(path, rel_of(root, path)) for path in dict.fromkeys(given) if path is not None]
    inputs.azure_vms.sort(key=lambda x: x[1])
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


def given_window(value):
    """The manifest's case_window as (first, last), or None when it isn't one."""
    if not isinstance(value, dict) or set(value) != {"first", "last"}:
        return None
    ends = value["first"], value["last"]
    if not all(isinstance(t, str) and spans.TIME_RE.fullmatch(t) and spans.moment(t) for t in ends) or ends[0] > ends[1]:
        return None
    return ends


def read_manifest(inputs, path, progress=None):
    """The manifest, checked strictly: {role: {"file", "columns"} or None, "entra": {"files"} or None}. Every problem
    is collected and raised together. "azure_vms" has entra's shape. "case_window", when it is set, is (first, last)."""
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
    known = {"format", "note", "entra", "azure_vms", "exclude", "case_window", *SINGLE}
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
    if "case_window" in spec:
        out["case_window"] = given_window(spec["case_window"])
        if out["case_window"] is None:
            problems.append("case_window must be an object with first and last, each a UTC time written "
                            "'yyyy-MM-dd HH:mm:ss', first no later than last")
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
    for many in ("entra", "azure_vms"):
        if many not in spec:
            continue
        entry = spec[many]
        if entry is None:
            out[many] = None
        elif not isinstance(entry, dict) or set(entry) - {"files"} or not isinstance(entry.get("files"), list) \
                or not all(isinstance(f, str) for f in entry["files"]):
            problems.append(f"{many} must be an object with files, a list of paths relative to the case root, or null")
        else:
            out[many] = {"files": entry["files"]}
    # Paths and columns are checked here too, so every problem is reported at once.
    for role in SINGLE:
        if out.get(role):
            given_pick(inputs, role, out[role]["file"], "manifest", "", out[role]["columns"], problems, True)
    for many in ("entra", "azure_vms"):
        for f in (out.get(many) or {}).get("files", []):
            given_path(inputs, f, many, problems, True)
    if problems:
        raise InputError(f"the inputs manifest {path}: " + "; ".join(problems))
    return out
