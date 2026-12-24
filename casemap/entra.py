"""Entra adapter: the Environment layer from Entra sign-in log downloads. Standard library only.

The analyst downloads each sign-in tab from the Entra admin center (Sign-in logs > Download > JSON):
interactive, non-interactive, service principal and managed identity sign-ins. The same sign-ins exported from
a Log Analytics workspace (SigninLogs and its non-interactive, service principal and managed identity tables) are
read too, and so are the portal's CSV downloads: graph_shape and portal_shape turn such a row into the Graph record it
states, and everything after them is shared. What this reads, and where each field was confirmed: docs/entra-signins.md.

Finding the files: discover.py looks at `*.json` and `*.jsonl` anywhere under the case root and chooses
their format by content (json_format), ignoring a leading BOM and whitespace, from one prefix of at most
SNIFF_BYTES: `[` starts an array, `{` starts JSON Lines (one record per line, as Graph exports,
`az ... | jq -c '.[]'` and Sentinel exports write them). A top-level object is JSON Lines, not a wrapper
around an array, except a Log Analytics query response (`tables`, each with `columns` and `rows`). Arrays
and JSON Lines whose first lines are sign-in records are offered here (or the files the inputs manifest names).
This module reads an array as sign-ins when at least one of the first DETECT_RECORDS complete values is an object
with `createdDateTime` and `ipAddress` or `status`, or Log Analytics' columns for them (is_signin; so a
Graph list of users or apps, which also has `createdDateTime`, isn't taken for sign-ins). Values that fit
in the prefix decide it, and recognition never reads past that cap. When the first record is cut off, the
complete top-level keys already in the prefix decide it, by the same test as a whole record. If they are a
sign-in, the normal input read takes the file. If they are not, the file is not read; the report names it
when something in it says it may be sign-ins (discover.may_be_signins). A key inside a nested value, or text inside a string, does
not count. A discovered file is read as an input only when that decision is sign-ins. Every other decision,
including a broken array and any decision added later, stops at the prefix, and `--list-candidates` says why. JSON
Lines follow the same rule. A file the manifest names is the only other read, whatever the prefix says.
JSON Lines that are read go line by line, the same test on the first DETECT_RECORDS records; a blank line
is no record, and a line that isn't JSON is skipped and reported by its line number (inputs.note_entra),
never a crash. Both are read once, one record at a time, and only what the map keeps of each record is held
(SignIn), so memory follows the records drawn and not the file. A file's records are drawn after its last one is
read: a file that can't be read as a whole draws nothing. A value the decoder cannot return
(invalid JSON, a number it will not convert, nesting it cannot walk, or a byte that is not text in the file's encoding: docs/inputs.md)
stops that file: the records before it are kept, and the report and the source name the file as
incomplete, with the record, the byte and how many were read. The rest of the file is not read, and
it is not counted as one skipped row. A byte that isn't UTF-8 after the array has ended is reported the same way,
naming no record, since every one was read. File names
are not used (the portal's default names aren't documented). Files are read in order of their path from
the root, so the map doesn't depend on the disk. A file whose real path, links followed, is outside the
real case root is skipped unread.

The portal's CSV is found by its header (discover.signin_header), and a Log Analytics table saved as CSV by its
(discover.workspace_header: its rows go through graph_shape). A date with the day and the month first is read only
when the file settles their order, and a time with no zone only when its column says UTC (Dates).
It is read a line at a time and drawn after its last
row, like the others; a row is cited by its number as in every CSV (1 the first after the header, a record with line
breaks one row, blank ones counted). A byte that isn't UTF-8, a quote never closed or a record over CSV_RECORD_CHARS
stops the file there, as damage stops an array.

Each distinct sign-in becomes the following. Core lines cite every copy; optional lines cite only copies
stating their value (file relative to <root>/Parsed when it is under it, else to
the case root; row = 1-based position in the array, or in JSON Lines the record's line number, 1 the
first line, blank lines counted, or in a query response the row's place counted through all its tables):
- `IP -> Account` and `Account -> App`, kind `signin`;
- `Device -> Account`, kind `signin`, when `deviceDetail.deviceId` is set;
- `Account -> Tenant`, kind `home-tenant`, when the record has a user and `homeTenantId`;
- `App -> Tenant`, kind `resource-tenant`, when `resourceTenantId` is set.
Every edge from a sign-in carries its result, so hiding failures hides all of a failed sign-in's edges.
Matching IDs and core fields share one occurrence; conflicting variants stay separate. Every copy's optional
facts survive, each citing only the rows that state it (docs/entra-signins.md), independently of read order.
A record missing what it needs is skipped and counted, never drawn with a guess. Two things it can lack and still be
drawn (docs/entra-signins.md, "Empty fields"): an address, and then it has no IP and no `IP -> Account` line; and its
app's name, and then the App is the resource's ID or UNNAMED_APP.
"""

import csv
import importlib.util
import io
import json
import re
from collections import Counter, namedtuple
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

# Load by path for isolated Python, which keeps this folder off sys.path.
_spec = importlib.util.spec_from_file_location("entra_discover", Path(__file__).with_name("discover.py"))
discover = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(discover)
_spec = importlib.util.spec_from_file_location("entra_jsonstream", Path(__file__).with_name("jsonstream.py"))
jsonstream = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(jsonstream)
_spec = importlib.util.spec_from_file_location("entra_network", Path(__file__).with_name("network.py"))
networks = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(networks)
_spec = importlib.util.spec_from_file_location("entra_merges", Path(__file__).with_name("merge.py"))
merges = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(merges)
_spec = importlib.util.spec_from_file_location("entra_addresses", Path(__file__).with_name("addresses.py"))
addresses = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(addresses)
_spec = importlib.util.spec_from_file_location("entra_spans", Path(__file__).with_name("spans.py"))
spans = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(spans)

ADAPTER = "entra"
TOOL = "Entra sign-in log (JSON)"
TOOL_LINES = "Entra sign-in log (JSON Lines)"  # row is the line number, regardless of suffix
TOOL_TABLES = "Entra sign-in log (query response)"  # row counts through the response's tables, 1 the first
TOOL_CSV = "Entra sign-in log (CSV)"  # row counts the records after the header, 1 the first, as in every CSV
TOOLS = {"array": TOOL, "lines": TOOL_LINES, "tables": TOOL_TABLES, "csv": TOOL_CSV}
CSV_RECORD_CHARS = 1024 * 1024  # a longer record is damage (a quote never closed, usually): it is never held whole
MALFORMED = object()  # a JSON Lines line the decoder could not return. An array that stops is incomplete, not one of these.
UNNAMED_APP = "(unnamed app)"  # the App of a sign-in whose record gives the resource neither a name nor an ID



# The drawn time uses whole seconds; keep the exact error code as well as the displayed result for comparison. code is
# None only for a CSV row that states a result and no code.
SignIn = namedtuple("SignIn", "row time result upn account object_id ip app device home resource asn country event_id code")


class Read:
    """What one pass over a sign-in file kept.

    The file's records are not held: a drawable one is a SignIn, and any other only adds to a count. Nothing is
    drawn until the file has been read to its end, because only then is it known whether it could be read at all.
    """

    def __init__(self, format, window=None):
        self.format = format
        self.span = spans.Span(window)  # the times of the records read, whether or not the map draws them
        self.trailing = False   # the last row is something after the array's end, not a record of it
        self.rows = 0           # records read, the ones that can't be drawn included
        self.signins = []       # a SignIn for each record the map draws, in file order
        self.skipped = {}       # reason -> how many records
        self.malformed = {"count": 0, "lines": []}  # rows that aren't JSON: how many, and the first few
        self.incomplete = None  # where the file stopped being readable, when it did
        self.header = None      # a CSV's discover.SigninHeader
        self.unreadable = {}    # Log Analytics or CSV column -> how many drawn rows hold a value there that can't be read
        self.partial = False    # a query response that says its query failed part way
        self.pages = jsonstream.Pages()  # what the pages of a list response say of themselves
        self.dates = None       # a CSV's Dates: how its time column is read
        self.order = None       # the order a CSV's day-and-month-first dates are read in, when a pass before this found it
        self.no_ip = 0          # drawn records that state no IP address
        self.unnamed_app = 0    # drawn records that give the app they signed in to no name

    def capped(self):
        """Whether the file holds exactly as many records as an export stops at. One damaged part way holds more than
        were read, so its count says nothing."""
        return (self.rows - self.trailing == spans.EXPORT_CAP
                and not (self.incomplete and "record" in self.incomplete))

    def skip(self, reason):
        self.skipped[reason] = self.skipped.get(reason, 0) + 1

    def bad_row(self, row):
        self.skip("entra: unreadable JSON line")
        self.malformed["count"] += 1
        if len(self.malformed["lines"]) < discover.MALFORMED_SHOWN:
            self.malformed["lines"].append(row)


SNIFF_BYTES = discover.SNIFF_BYTES      # the recognition cap, shared with discover.py
DETECT_RECORDS = discover.DETECT_RECORDS

# status.errorCode: 0 is success. These codes are interrupts or a multifactor requirement, not a
# rejected credential (descriptions from https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes):
INTERRUPTED_CODES = {
    50072,  # UserStrongAuthEnrollmentRequiredInterrupt
    50074,  # UserStrongAuthClientAuthNRequiredInterrupt
    50076,  # UserStrongAuthClientAuthNRequired (MFA required)
    50079,  # UserStrongAuthEnrollmentRequired (must register for MFA)
    50125,  # PasswordResetRegistrationRequiredInterrupt
    50140,  # KmsiInterrupt ("Keep me signed in")
    50158,  # External security challenge not satisfied (redirected to another provider)
    50199,  # CmsiInterrupt (user confirmation required)
}

TIME_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.(?P<fraction>\d+))?(?P<zone>Z|[+-]\d{2}:\d{2})$")
GUID_RE = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\Z")


def signin_id(value):
    """Opaque IDs compare exactly; only GUID letter case is insignificant."""
    if not isinstance(value, str) or not value.strip():
        return ""
    return value.lower() if GUID_RE.fullmatch(value) else value


def result_for(code):
    if code == 0:
        return "success"
    return "interrupted" if code in INTERRUPTED_CODES else "failure"


def utc_time(text):
    """`2026-11-03T13:20:05Z` (fraction and offset allowed) as `2026-11-03 13:20:05` UTC, or None."""
    m = TIME_RE.match(text.strip()) if isinstance(text, str) else None
    if not m:
        return None
    zone = "+00:00" if m.group("zone") == "Z" else m.group("zone")
    try:
        t = datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}{zone}").astimezone(timezone.utc)
    except (ValueError, OverflowError):  # OverflowError: the offset takes it before year 1 or past 9999
        return None
    return t.strftime("%Y-%m-%d %H:%M:%S")


def error_code(record):
    """status.errorCode as an int, or None when there's no usable status."""
    status = record.get("status")
    return code_of(status.get("errorCode")) if isinstance(status, dict) else None


def code_of(code):
    """An error code written as a whole number or its digits, or None."""
    if isinstance(code, bool):
        return None
    if isinstance(code, int):
        return code
    if isinstance(code, str) and code.strip().isdigit():
        try:
            return int(code.strip())
        except ValueError:  # a digit int() won't take, or more digits than it converts
            return None
    return None


def text(value):
    """A string field as written, or '' when absent, null or not a string."""
    return value.strip() if isinstance(value, str) else ""


def is_signin(item):
    """A record that has the sign-in shape: createdDateTime, and ipAddress or status; or a Log Analytics row's.

    The second test keeps Graph or az lists of users or apps (which also have createdDateTime) out.
    """
    return discover.signin_shaped(item)


# ---- Log Analytics rows. Column names and meanings: the table references linked in docs/entra-signins.md. ----

# The tables read, by the name a row's own Type column gives. The last has the third's columns.
LOG_TABLES = ("SigninLogs", "AADNonInteractiveUserSignInLogs", "AADServicePrincipalSignInLogs",
              "AADManagedIdentitySignInLogs")
# Columns that hold plain text, under the Graph name of the same field. Id is the sign-in's own ID. CorrelationId
# (shared by a session), OriginalRequestId (the sequence's first request) and UniqueTokenIdentifier (a token) are not.
LOG_TEXT = (("createdDateTime", "CreatedDateTime"), ("id", "Id"), ("userPrincipalName", "UserPrincipalName"),
            ("servicePrincipalName", "ServicePrincipalName"), ("userId", "UserId"), ("ipAddress", "IPAddress"),
            ("resourceDisplayName", "ResourceDisplayName"), ("homeTenantId", "HomeTenantId"),
            ("resourceTenantId", "ResourceTenantId"))
# The resource's own ID, which names the App when the row gives it no name: the tables call it ResourceIdentity, and a
# Graph record saved with capitals ResourceId. In the tables ResourceId is another thing, the log's own Azure resource.
LOG_RESOURCE_ID = ("ResourceIdentity", "ResourceId")
# Every column read, by its name in lower case: a record whose names are written another way is read by these.
LOG_COLUMNS = {column.lower(): column for column in (
    *(column for _, column in LOG_TEXT), *LOG_RESOURCE_ID, "Type", "Status", "ResultType", "ResultSignature",
    "DeviceDetail", "LocationDetails", "Location", "AutonomousSystemNumber")}
# The members read of the objects a row holds, by their names in lower case.
OBJECT_MEMBERS = {name.lower(): name for name in ("errorCode", "deviceId", "displayName", "countryOrRegion")}


def is_log_row(item):
    """Whether a record's names are a Log Analytics row's and not Graph's own: it has no `createdDateTime`, and has that
    name written another way. A Graph record saved by PowerShell, whose names start with a capital, is one of these."""
    return "createdDateTime" not in item and ("CreatedDateTime" in item or any(
        isinstance(name, str) and name.lower() == "createddatetime" for name in item))


def by_column(record):
    """A row with each column read under the name the tables give it, whatever letter case the row writes it in."""
    return _renamed(record, LOG_COLUMNS, _LOG_NAMES)


def members(value):
    """An object a row holds, with each member read under Graph's name for it, whatever letter case it is written in."""
    return _renamed(value, OBJECT_MEMBERS, _MEMBER_NAMES) if isinstance(value, dict) else value


_LOG_NAMES, _MEMBER_NAMES = frozenset(LOG_COLUMNS.values()), frozenset(OBJECT_MEMBERS.values())


def _renamed(value, names, written):
    """value itself when none of its names is one of `names` in other letters, else a copy with those renamed."""
    for name in value:
        if name not in written and isinstance(name, str) and name.lower() in names:
            return {names.get(n.lower(), n) if isinstance(n, str) else n: v for n, v in value.items()}
    return value


def log_value(value):
    """A column's value, or None when it is empty: null, blank, or the text `None`, which `az monitor log-analytics
    query` writes for a null (it turns every value into Python text)."""
    return None if isinstance(value, str) and value.strip() in ("", "None") else value


@lru_cache(maxsize=4096)
def parsed_object(value):
    """The JSON object a text column holds: (object or None, whether it could be read). Shared, so never changed."""
    try:
        found = json.loads(value)
    except (ValueError, RecursionError):
        return None, False
    return (found, True) if isinstance(found, dict) else (None, found is None)


def log_object(record, column, unreadable):
    """A column that holds an object, or that object as JSON text; None, noted in unreadable, when it holds neither."""
    value = log_value(record.get(column))
    if value is None or isinstance(value, dict):
        return value
    if not isinstance(value, str):
        found, readable = None, False
    else:  # most rows repeat a few short values; a long one isn't worth keeping
        found, readable = (parsed_object if len(value) <= 2048 else parsed_object.__wrapped__)(value)
    if not readable:
        unreadable.append(column)
    return found


def log_result(record, unreadable):
    """The row's error code, None when it states none, or CONFLICTING when its columns state different ones.

    ResultType holds the code. The references of all but SigninLogs say it holds Success or Failure, so those words
    are read too: Success is code 0, and Failure takes its code from Status or, failing that, ResultSignature.
    """
    status = members(log_object(record, "Status", unreadable)) or {}
    stated = log_value(status.get("errorCode"))
    code = code_of(stated)
    if stated is not None and code is None:
        unreadable.append("Status")
    result = log_value(record.get("ResultType"))
    if result is None:
        return code
    word = result.strip().lower() if isinstance(result, str) else ""
    if word == "failure":
        code = code_of(record.get("ResultSignature")) if code is None else code
        return CONFLICTING if code == 0 else code
    typed = 0 if word == "success" else code_of(result)
    if typed is None:
        unreadable.append("ResultType")
        return code
    return typed if code is None or code == typed else CONFLICTING


CONFLICTING = object()


def graph_shape(record):
    """(the Graph record a Log Analytics row states, [columns holding a value that can't be read], why the row can't be
    drawn or None). Only the fields read_record reads are carried over; one the table lacks stays absent. Names compare
    with letter case aside, the row's and those inside the objects it holds."""
    record = by_column(record)
    table = log_value(record.get("Type"))
    if table is not None and table not in LOG_TABLES:
        return None, [], "entra: another table's row"
    unreadable = []
    code = log_result(record, unreadable)
    if code is CONFLICTING:
        return None, [], "entra: result columns disagree"
    out = {field: log_value(record.get(column)) for field, column in LOG_TEXT}
    own = log_value(record.get("ResourceId"))  # a path is the log's own Azure resource, which the tables keep there
    out["resourceId"] = log_value(record.get("ResourceIdentity")) or (
        own if isinstance(own, str) and not own.lstrip().startswith("/") else None)
    out["status"] = {"errorCode": code}
    out["deviceDetail"] = members(log_object(record, "DeviceDetail", unreadable))
    place = log_value(record.get("Location"))  # an object in a Graph record; in the tables a country or a region, as text
    out["location"] = members(log_object(record, "LocationDetails", unreadable)
                              or (place if isinstance(place, dict) else None))
    out[networks.ASN_FIELD] = log_value(record.get("AutonomousSystemNumber"))
    if not asn_readable(out):
        unreadable.append("AutonomousSystemNumber")
    return out, unreadable, None


def asn_readable(record):
    """Whether a Graph-shaped record's ASN is absent, a number, or 0, which means none."""
    asn = record[networks.ASN_FIELD]
    return asn is None or networks.asn_of(record) is not None or (code_of(asn) == 0 and str(asn).isascii())


# ---- The portal's CSV rows. Column names, and what no page settles about them: docs/entra-signins.md. ----

PORTAL_TIME_RE = re.compile(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2}(?:\.\d+)?)(Z|[+-]\d{2}:\d{2})?")
PORTAL_TEXT = tuple(field for field, _ in discover.SIGNIN_NEEDED + discover.SIGNIN_ACCOUNT + discover.SIGNIN_USER_DETAIL
                    if field not in ("createdDateTime", "status", "deviceId")) + ("resourceTenantId", "resourceId")


# A date with the day and the month first, as a locale writes one and a spreadsheet saves one: `11/3/2026, 2:02:00 PM`,
# `03/11/2026 14:02:00`, `3.11.2026 14:02:00`. Seconds are needed, since the map draws to the second. It names no zone.
LOCAL_TIME_RE = re.compile(r"(\d{1,2})([/.\-])(\d{1,2})\2(\d{4}),?[ \t]+(\d{1,2}):(\d{2}):(\d{2})(\.\d+)?(?:[ \t]*([AP])M)?",
                           re.ASCII | re.IGNORECASE)
ORDER_UNSETTLED = "entra: date order not settled"
NO_ZONE = "entra: no time zone"
ORDERS = {"day": "day-first", "month": "month-first"}


class Dates:
    """How the dates of one CSV's time column are read, and what they say of themselves (docs/entra-signins.md, "Dates in
    a CSV").

    A date written year first is read as it always was. One with the day and the month first is read only in the order
    the file itself shows: some row has a day above 12 in one place, and none has one in the other. Until a whole pass
    has seen the rows, no order is known and no such date is read (load then reads the file again, with the order).
    A time that names no zone is UTC only when the column's name says so. Nothing is guessed: a date this refuses is
    a row not drawn, with the reason in ``why``.

    column: the column's name as the file writes it; utc: whether that name says UTC; order: `day` or `month`, once known.
    """

    def __init__(self, column, utc, order=None):
        self.column, self.utc, self.order = column, utc, order
        self.why = None             # why the last date wasn't read, when it is one of the two reasons above
        self.rows, self.example = 0, ""         # dates with the day and the month first, and the first of them
        self.day_first = self.month_first = False   # a row is a date in that order alone
        self.unzoned, self.unzoned_example = 0, ""  # times that name no zone, in a column that doesn't say UTC

    def read(self, cell):
        """The cell as Graph writes a time, or None."""
        cell, self.why = cell.strip(), None
        time = PORTAL_TIME_RE.fullmatch(cell)
        if time:
            return f"{time[1]}T{time[2]}{time[3] or 'Z'}" if time[3] or self.utc else self.no_zone(cell)
        time = LOCAL_TIME_RE.fullmatch(cell)
        if not time:
            return None
        first, second, half = int(time[1]), int(time[3]), (time[9] or "").upper()
        hour = int(time[5])
        if not (1 <= hour <= 12 if half else hour <= 23):
            return None
        hour = hour % 12 + 12 * (half == "P") if half else hour
        either = {}
        for order, (day, month) in (("day", (first, second)), ("month", (second, first))):
            try:
                either[order] = datetime(int(time[4]), month, day, hour, int(time[6]), int(time[7]))
            except ValueError:
                pass
        if not either:
            return None  # no date in either order
        if not self.utc:
            return self.no_zone(cell)
        self.rows += 1
        self.example = self.example or cell
        if len(either) == 1:
            self.day_first, self.month_first = self.day_first or "day" in either, self.month_first or "month" in either
        if self.order is None:
            self.why = ORDER_UNSETTLED
            return None
        return f"{either[self.order]:%Y-%m-%dT%H:%M:%S}{time[8] or ''}Z"

    def no_zone(self, cell):
        self.unzoned += 1
        self.unzoned_example = self.unzoned_example or cell
        self.why = NO_ZONE

    def settled(self):
        """`day` or `month` when the rows show one order, `conflicting` when they show both, else `unsettled`."""
        if self.day_first and self.month_first:
            return "conflicting"
        return "day" if self.day_first else "month" if self.month_first else "unsettled"

    def record(self):
        """What a source says of its dates: {`local_dates`: ..., `no_zone`: ...}, each only when it has such rows."""
        out = {}
        if self.rows:
            out["local_dates"] = {"column": self.column, "rows": self.rows, "example": self.example,
                                  "order": ORDERS.get(self.settled(), self.settled())}
        if self.unzoned:
            out["no_zone"] = {"column": self.column, "rows": self.unzoned, "example": self.unzoned_example}
        return out


def portal_shape(values, header, when=None):
    """(the Graph record a CSV row states, [columns holding a value that can't be read], why the row can't be drawn or
    None, the result its Status column states when it gives no code). when: its date as Dates.read gives it."""
    if len(values) != header.width:
        return None, [], "entra: not a record", ""  # its values can't be placed under the columns

    def cell(field):
        at = header.columns.get(field)
        return values[at].strip() if at is not None else ""

    unreadable = []
    code, stated = portal_result(cell("status"), cell("errorCode"), unreadable)
    if code is CONFLICTING:
        return None, [], "entra: result columns disagree", ""
    out = {field: cell(field) for field in PORTAL_TEXT}
    if header.columns.get("id") is not None:
        out["id"] = values[header.columns["id"]]  # as written: an ID compares exactly
    out["createdDateTime"] = when
    out["status"] = {"errorCode": code}
    out["deviceDetail"] = {"deviceId": cell("deviceId")}
    country, readable = portal_country(cell("location"))
    out["location"] = {"countryOrRegion": country}
    if not readable:
        unreadable.append("Location")
    out[networks.ASN_FIELD] = cell("autonomousSystemNumber") or None
    if not asn_readable(out):
        unreadable.append("Autonomous system number")
    return out, unreadable, None, stated


def portal_time(text):
    """A CSV's date as Graph writes one, or None. Year first, so nothing about its order is guessed. The column's own name
    says UTC, so no zone means UTC."""
    time = PORTAL_TIME_RE.fullmatch(text.strip())
    return f"{time[1]}T{time[2]}{time[3] or 'Z'}" if time else None


def portal_result(status, code_text, unreadable):
    """(the row's error code, or None when it has none, or CONFLICTING; the result its Status states, or '').

    Status decides whether it is a success: the code can be blank. A code then says which failure or interrupt it is,
    as Graph's does, so that copies of one sign-in are drawn alike. The two never outvote each other.
    """
    stated = status.lower()
    if stated not in ("success", "failure", "interrupted"):
        return None, ""
    code = code_of(code_text) if code_text.isascii() else None
    if code_text and code is None:
        unreadable.append("Sign-in error code")
    if code is not None and (code == 0) != (stated == "success"):
        return CONFLICTING, ""
    return (0 if stated == "success" else code), stated


@lru_cache(maxsize=4096)
def portal_country(text):
    """(the two-letter country that ends a `City, State, Country` location, or None; whether it could be read). With
    fewer parts the last could be a state (`Sacramento, CA`), so it isn't taken for a country."""
    parts = [part.strip() for part in text.split(",")]
    if not any(parts):
        return None, True
    readable = len(parts) >= 3 and re.fullmatch("[A-Z]{2}", parts[-1]) is not None
    return (parts[-1] if readable else None), readable


def table_row(values, header, when):
    """A row of a Log Analytics table saved as CSV as the same row is as JSON: {column: its cell}, with its time as
    Dates.read gives it (when; None is a time that can't be read). None when its values can't be placed under the columns.

    A cell is text. An empty one is an empty value, and a column that holds an object holds it as JSON text, both as
    log_value and log_object already read a row."""
    if len(values) != header.width:
        return None
    record = dict(zip(header.names, values))
    record[header.names[header.time]] = when
    return record


def row_time(record):
    """The time a refused Log Analytics row states, as utc_time gives it, or None."""
    return utc_time(log_value(by_column(record).get("CreatedDateTime")))


def load(path, format=None, progress=None, named=False, window=None):
    """The file's Read, from one pass, or None when it isn't an Entra sign-in download. A record's row is its 1-based
    place in a JSON array, or its line number in a JSON Lines file.

    A discovered file is read only when its decision is sign-ins. Every other decision, for an array or for
    JSON Lines, returns without an input read; the report says why. The one other read is a file the manifest
    names (``named``), whatever the prefix says. A cut-off first record whose top-level keys already mark a
    sign-in is that sign-ins decision, so it takes the same input read. Recognition itself never reads past
    the cap. window: the case window, (first, last), that the rows' times are counted against.
    """
    try:
        return _load(path, format, progress, named, window)
    except discover.OtherEncoding:
        pass  # what was read is let go of first
    return _load(path, format, progress, named, window)


def _load(path, format, progress, named, window):
    """One pass, and for a CSV whose dates have the day and the month first a second: only a whole pass says which of
    the two its rows put first (Dates), so the first pass reads none of those dates and the second reads them all."""
    got = _pass(path, format, progress, named, window)
    if got is not None and got.dates is not None and got.dates.rows and got.dates.settled() in ORDERS:
        got = _pass(path, format, progress, named, window, got.dates.settled())
    return got


def _pass(path, format, progress, named, window, order=None):
    found = discover.file_decision(path)
    format = format or found.format
    decision = discover.input_decision(found)
    if not named and decision not in (discover.ARRAY_SIGNINS, discover.LINE_SIGNINS):
        if decision == discover.ARRAY_MORE:
            found.oversized_rejected = True
        return None
    records = {"array": array_records, "lines": line_records, "tables": table_records,
               "csv": csv_rows}.get(format)
    if records is None:
        return None
    got = Read(format, window)
    got.order = order
    # A response's or a CSV's columns were recognised already, so one that holds no rows is still named as read.
    recognised = format == "csv" or (decision == discover.TABLE_SIGNINS and format == "tables") or found.no_items
    shared = {}  # one copy of each value the records repeat
    with discover.access.open(path, "read", "rb", progress=progress) as handle:
        for row, record in records(handle, got, path):
            if progress and got.rows % 256 == 0:
                progress.tick(rows=got.rows)
            got.rows += 1
            # Recognised by any of its first DETECT_RECORDS records, so a malformed first record doesn't hide
            # the file: each record is then checked on its own, and a bad one is skipped with its reason.
            if not recognised:
                recognised = is_signin(record)
                if not recognised and got.rows == DETECT_RECORDS:
                    return None
            if record is MALFORMED:
                got.bad_row(row)
                continue
            unreadable, refused, stated, written, undated = (), None, "", record, None
            if format == "csv":
                # Its date is read once, by the file's own rules. A row whose cells don't fit its columns has none.
                when = got.dates.read(record[got.header.time]) if len(record) == got.header.width else None
                undated = got.dates.why if when is None and len(record) == got.header.width else None
                if got.header.table:  # a Log Analytics table's row, read from here on as its row is as JSON
                    record = written = table_row(record, got.header, when)
                else:
                    record, unreadable, refused, stated = portal_shape(record, got.header, when)
            if not refused and isinstance(record, dict) and is_log_row(record):
                record, unreadable, refused = graph_shape(record)
            if format == "csv" and not got.header.table:
                time = utc_time(when)
            elif refused:
                time = row_time(written)
            else:
                time = utc_time(record.get("createdDateTime")) if isinstance(record, dict) else None
            got.span.add(time)
            # A date that is refused for what the file doesn't say is the row's reason, unless it has another.
            kept = refused or undated or read_record(row, record, time, shared, stated)
            if isinstance(kept, SignIn):
                got.signins.append(kept)
                got.no_ip += not kept.ip
                got.unnamed_app += not text(record.get("resourceDisplayName"))
                for column in unreadable:
                    got.unreadable[column] = got.unreadable.get(column, 0) + 1
            else:
                got.skip(kept)
    if progress:
        progress.tick(rows=got.rows)
    if got.incomplete:
        got.incomplete["byte"] = discover.file_byte(path, got.incomplete["byte"])
    return got if recognised else None


def array_records(handle, got, path):
    """(row, record) for each value of a JSON array the decoder returned, one held at a time.

    A value the decoder cannot return ends the read, and every record before it stands: got.incomplete holds the
    record number, the byte offset, the file size and how many records were read. A file whose first value fails is
    unreadable, as a whole-file decode used to be. Junk after a finished array is one malformed row. A byte after it
    that isn't UTF-8 cost no record, so got.incomplete then names no record, only the byte. MemoryError is not caught.
    """
    text = jsonstream.text_reader(handle)
    yield from streamed(jsonstream.array_items(text, pages=got.pages), text, got, path)


def table_records(handle, got, path):
    """(row, record) for each row of a Log Analytics query response, counted through its tables from 1: an object of
    the row's values under its table's column names, or None, which is no record, when it isn't one value per column."""
    text = jsonstream.text_reader(handle)
    rows = jsonstream.TableRows(text)
    yield from streamed((dict(zip(names, row)) if isinstance(row, list) and len(row) == len(names) else None
                         for names, row in rows), text, got, path)
    got.partial = rows.partial


def streamed(items, text, got, path):
    """(row, item) counted from 1, with the damage that ends a read noted: array_records says how. text: their reader."""
    n = 0
    try:
        for n, item in enumerate(items, 1):
            yield n, item
    except (ValueError, RecursionError) as damage:
        if text.damaged:
            discover.stray_byte(path)
        if isinstance(damage, jsonstream.TrailingDamage):
            got.incomplete = {"byte": damage.byte, "size": path.stat().st_size, "read": n}
        elif not n:
            raise ValueError("unreadable JSON file") from None
        elif isinstance(damage, jsonstream.ArrayDamage):
            got.incomplete = {"record": damage.record, "byte": damage.byte, "size": path.stat().st_size, "read": n}
        else:
            got.trailing = True
            yield n + 1, MALFORMED


def csv_rows(handle, got, path):
    """(row, its values) for each record of the portal's CSV that isn't blank, numbered as every CSV citation is.

    Damage ends the read as in array_records, and got.incomplete says where. The rows before it stand; one that would be
    the first makes the file unreadable as a whole.
    """
    lines = CsvLines(handle)
    reader = csv.reader(lines)
    row, start = 0, 0
    try:
        names = [name.strip() for name in next(reader, [])]
        got.header = discover.signin_header(names)
        if not got.header.fits and discover.workspace_header(names).fits:
            got.header = discover.workspace_header(names)
        # The portal's column is found by its name, which says UTC; a table's says how its times are shown, or doesn't.
        got.dates = Dates(names[got.header.time], got.header.table is False or got.header.utc, got.order)
        while True:
            start = lines.byte
            lines.held = 0
            values = next(reader, None)
            if values is None:
                return
            row += 1
            if lines.ended:  # the reader asked for a line past the last to finish this record: its quote never closed
                raise ValueError("a quote is never closed")
            if any(value.strip() for value in values):
                yield row, values
    except (ValueError, csv.Error):
        discover.stray_byte(path)  # whatever the damage is, the bytes past it still say how the file is written
        if not got.rows:
            raise ValueError("unreadable CSV file") from None
        got.incomplete = {"record": row + (not lines.ended), "byte": start, "size": path.stat().st_size, "read": got.rows}
    finally:
        lines.text.detach()  # the caller closes the file


class CsvLines:
    """A CSV's lines for csv.reader, split where it splits them, with the bytes taken so far (byte), the characters since
    the caller last cleared them (held) and whether the reader asked for more than there are (ended). A byte that isn't
    UTF-8, or too many characters held, raises ValueError."""

    def __init__(self, handle):
        self.text = io.TextIOWrapper(handle, encoding="utf-8", errors="surrogateescape", newline="")
        self.byte = self.held = 0
        self.ended = False

    def __iter__(self):
        return self

    def __next__(self):
        line = self.text.readline(CSV_RECORD_CHARS + 1)
        if not line:
            self.ended = True
            raise StopIteration
        self.held += len(line)
        if self.held > CSV_RECORD_CHARS:
            raise ValueError("a record is too long")
        size = len(line) if line.isascii() else len(line.encode("utf-8"))  # UnicodeEncodeError: a byte isn't UTF-8
        if not self.byte:
            line = line.removeprefix("\ufeff")
        self.byte += size
        return line


def line_records(handle, got, path):
    """(line number, record or MALFORMED) for a JSON Lines file: lines split at `\\n` (a `\\r` before it is
    whitespace), a BOM before the first line dropped, blank lines no record."""
    for n, raw in enumerate(handle, 1):
        if n == 1:
            raw = raw.removeprefix(b"\xef\xbb\xbf")
        if not raw.strip():
            continue
        try:
            record = json.loads(raw.decode("utf-8"))
        except UnicodeDecodeError:
            discover.stray_byte(path)
            record = MALFORMED
        except (ValueError, RecursionError):
            record = MALFORMED
        yield n, record


def read(inputs, add_node, add_edge, skip, network=None, loaded=None, progress=None, window=None):
    """Add distinct Entra sign-ins in the files discover.py offers (inputs.entra) to the map; returns the
    sources read, and tells inputs which files were read (inputs.note_entra).

    add_node(type, value, nid=None, upn=None, object_id=None, wrote=()) -> node id (upn and object_id feed
    merge.py: a user's userPrincipalName and userId; wrote, for an IP, is the citations of the records that spell it so);
    add_edge(src, dst, kind, result, time, citations, layer, source=key) (key: the sign-in, so its lines share one input
    even when they have different supporting citations);
    skip(reason, count). network: when given, network.note(ip node, asn, country, citation) is called for every record
    drawn, for the IP collapse (network.py). loaded: for each of inputs.entra in order, what load() returned or the
    error it raised; repeated IDs keep all supporting citations and any differing optional facts.
    Without it, each file is read as it is reached. window: load()'s, for a file read here.
    """
    sources = []
    malformed = {}  # rel -> the rows that aren't JSON: how many, and the first few
    damaged = {}    # rel -> array damage: the file stopped, and the rest was not read
    # Group: [core spelling, citations, origin file index/indices, differing copies or None, core conflict].
    # The common unique-record path needs no optional-fact dictionaries or extra copy records.
    events = {}
    uncoded = {}   # IDs, in order, of repeated sign-ins with a copy that states a result and no code
    ordered = []   # groups in drawing order; the ID index can be released before drawing starts
    device_names = {}
    repeated = None
    if loaded is not None:
        # Inputs are already held as compact records. Count IDs without another file read so a unique ID can
        # draw immediately, avoiding a retained group per row on the common non-overlapping workload.
        def identifiers():
            for (path, _rel), got in zip(inputs.entra, loaded):
                if not isinstance(got, Read) or inputs.usable(path)[0] is None:
                    continue
                for signin in got.signins:
                    if signin.device:
                        did, name = signin.device
                        device_names[did] = max(device_names.get(did, ""), name)
                    if signin.event_id:
                        yield signin.event_id
        counts = Counter(identifiers())
        repeated = {identifier for identifier, count in counts.items() if count > 1}
        counts.clear()  # retain only repeated IDs, not a table with one entry per unique row
    for i, (path, rel) in sorted(enumerate(inputs.entra), key=lambda item: item[1][1]):
        if progress:
            progress.tick(path=path)
        # discover.py's one rule (inputs.usable), checked again at the read: a file whose real path leaves the case
        # root, or lies in the output folder, isn't read; its records would be cited as evidence they aren't.
        real, why = inputs.usable(path)
        if real is None:
            skip("entra: file links outside the case" if why == "links outside the case" else f"entra: file {why}")
            continue
        found = None
        try:
            found = discover.file_decision(path)
            if loaded is None:
                got = load(path, found.format, named=inputs.entra_by != "discovery", window=window)
            else:
                got, loaded[i] = loaded[i], None
            if isinstance(got, Exception):
                raise got
        except (ValueError, UnicodeDecodeError, RecursionError, OSError):
            kind = "JSON" if discover.is_json_name(rel) else "CSV"
            inputs.entra_errors[rel] = f"unreadable {kind} file"
            if found and found.unmarked:
                inputs.entra_errors[rel] += f": {discover.UNMARKED}"
            inputs.entra_doubts.add(rel)  # it was taken for sign-ins, or the analyst named it
            skip(f"entra: unreadable {kind} file")
            continue
        if got is None:
            if inputs.entra_by != "discovery":
                # the analyst chose this file, so name it: with several named, a count can't say which was wrong
                inputs.entra_errors[rel] = "not recognised as Entra sign-in records"
                inputs.entra_doubts.add(rel)
                if found.format is None and not discover.is_json_name(rel):
                    header = discover.signin_header(discover.read_header(path) or [])
                    inputs.entra_errors[rel] += f": it has {header.problem}"
                elif found.unmarked:
                    inputs.entra_errors[rel] += f": {discover.UNMARKED}"
            else:
                why, skip_reason = discover.refusal(found, rel)
                if why is None:
                    inputs.entra_other.add(rel)
                else:
                    inputs.entra_errors[rel] = why
                    if discover.may_be_signins(found, rel):
                        inputs.entra_doubts.add(rel)
                    if skip_reason:
                        skip(skip_reason)
            continue
        inputs.entra_errors.pop(rel, None)
        entry = {"adapter": ADAPTER, "file": rel, "rows": got.rows, **got.span.record(got.rows)}
        if got.capped():
            entry["export_cap"] = spans.EXPORT_CAP
        encoding = discover.access.encoding_name(path)
        if encoding:
            entry["encoding"] = encoding
        if got.incomplete:
            entry["incomplete"] = damaged[rel] = got.incomplete
        if got.unreadable:
            entry["unreadable"] = dict(sorted(got.unreadable.items()))
        if got.header is not None and got.header.absent:
            entry["missing_columns"] = got.header.absent
        if got.dates is not None:
            entry.update(got.dates.record())
        if got.partial or got.pages.failed:  # a query response's own error, or an error response among the pages
            entry["partial"] = True
        if got.pages.errors:
            entry["error_pages"] = got.pages.errors
        whole = not got.incomplete and not got.trailing
        if whole and got.pages.more:
            entry["more_pages"] = True
        if whole and got.pages.stated is not None and got.pages.stated != got.rows:
            entry["stated_rows"] = got.pages.stated
        if got.no_ip:
            entry["no_ip"] = got.no_ip
        if got.unnamed_app:
            entry["unnamed_app"] = got.unnamed_app
        if got.skipped:
            entry["not_drawn"] = dict(sorted(got.skipped.items()))
        if got.malformed["count"]:
            malformed[rel] = got.malformed
        for reason, count in got.skipped.items():
            skip(reason, count)
        sources.append(entry)
        origin = len(sources) - 1
        cite_file = inputs.cite_text(path)
        tool = TOOLS[got.format]
        for n, signin in enumerate(got.signins):
            if progress and n % 256 == 0:
                progress.tick(records=n)
            citation = {"tool": tool, "file": cite_file, "row": signin.row}
            if signin.device:
                did, name = signin.device
                device_names[did] = max(device_names.get(did, ""), name)
            if repeated is not None and signin.event_id not in repeated:
                draw(signin, [citation], add_node, add_edge, network, source=("entra", origin, signin.row),
                     device_names=device_names)
            elif not signin.event_id:
                ordered.append([signin, [citation], origin, None, False])
            else:
                if signin.code is None:
                    uncoded[signin.event_id] = True
                previous = events.get(signin.event_id)
                if previous is None:
                    event = events[signin.event_id] = [signin, [citation], origin, None, False]
                    ordered.append(event)
                elif isinstance(previous, list) and signature(previous[0]) == signature(signin):
                    add_copy(previous, signin, citation, origin)
                    entry["duplicates"] = entry.get("duplicates", 0) + 1
                else:
                    if isinstance(previous, list):
                        previous[4] = True
                        previous = events[signin.event_id] = {signature(previous[0]): previous}
                    key = signature(signin)
                    if key in previous:
                        add_copy(previous[key], signin, citation, origin)
                        entry["duplicates"] = entry.get("duplicates", 0) + 1
                    else:
                        event = previous[key] = [signin, [citation], origin, None, True]
                        ordered.append(event)
        got.signins.clear()  # representatives survive in ordered; the other compact records are no longer needed
        if progress:
            progress.tick(records=got.rows)
    previous = None
    join_uncoded(events, uncoded, sources)
    events.clear()
    if repeated is not None:
        repeated.clear()
    event = None  # nor may the last group read stay alive during drawing
    for n, event in enumerate(ordered):
        ordered[n] = None  # release each group's compact records as its edges take over the citations
        if not event:
            continue  # its copies joined another group (join_uncoded)
        signin, citations, origins, copies, conflict = event
        if conflict:
            for origin in ([origins] if isinstance(origins, int) else origins):
                entry = sources[origin]
                entry["conflicts"] = entry.get("conflicts", 0) + 1
        if copies is not None:
            report_disagreements(copies, sources)
        first_origin = origins if isinstance(origins, int) else origins[0]
        draw(signin, citations, add_node, add_edge, network, copies,
             ("entra", first_origin, citations[0]["row"]), device_names)
    inputs.note_entra([s["file"] for s in sources], malformed, damaged)
    return sources


def report_lines(sources):
    lines = []
    for s in sources:
        if s.get("error_pages"):
            lines.append(f"! entra: {s['file']}: {discover.error_pages_text(s['error_pages'], 'sign-ins')}")
        elif s.get("partial"):
            lines.append(f"! entra: {s['file']}: the response says its query failed part way: sign-ins may be missing")
        if s.get("more_pages"):
            lines.append(f"! entra: {s['file']}: its last page links to a next page, so the export stopped before the "
                         "end of the list: sign-ins are missing")
        if "stated_rows" in s:
            lines.append(f"! entra: {s['file']}: the response says the list has {s['stated_rows']:,} "
                         f"sign-in{'' if s['stated_rows'] == 1 else 's'}; the file holds {s['rows']:,}")
        lines += date_lines(s)
        lost = s.get("not_drawn", {})
        if s["rows"] and sum(lost.values()) == s["rows"]:
            # every row, so the file gives the map nothing: said plainly, with why, never left to a count of skips
            why = ", ".join(f"{reason.split(': ', 1)[-1]}: {n:,}" for reason, n in lost.items())
            lines.append(f"! entra: {s['file']}: none of its {s['rows']:,} row{'' if s['rows'] == 1 else 's'} was "
                         f"drawn ({why})")
        if s.get("missing_columns"):
            lines.append(f"entra: {s['file']}: no column named {', '.join(s['missing_columns'])}: what it would state is "
                         "not on the map")
        n = s.get("no_ip", 0)
        if n:
            lines.append(f"entra: {s['file']}: " + (
                "1 sign-in states no IP address: drawn from its account to its app only" if n == 1 else
                f"{n:,} sign-ins state no IP address: each drawn from its account to its app only"))
        n = s.get("unnamed_app", 0)
        if n:
            lines.append(f"entra: {s['file']}: {n:,} sign-in{' names' if n == 1 else 's name'} no app: drawn to the "
                         f"app's ID, or to {UNNAMED_APP}")
        if s.get("unreadable"):
            lines.append(f"entra: {s['file']}: values that can't be read, not used: " + ", ".join(
                f"{column} ({count} {'row' if count == 1 else 'rows'})" for column, count in s["unreadable"].items()))
        if not (s.get("duplicates") or s.get("conflicts") or s.get("disagreements")):
            continue
        line = (f"entra: {s['file']}: {s.get('duplicates', 0)} duplicate rows counted once; "
                f"{s.get('conflicts', 0)} rows with conflicting IDs kept")
        if s.get("disagreements"):
            line += "; optional facts disagree: " + ", ".join(
                f"{field} ({count} {'row' if count == 1 else 'rows'})" for field, count in sorted(s["disagreements"].items()))
        lines.append(line)
    return lines


def date_lines(s):
    """What the report says of a CSV source's dates: how those with the day and the month first were read, or why they
    were not; and the times left out because nothing says their zone. A date that isn't drawn is a problem line."""
    lines = []
    local, unzoned = s.get("local_dates"), s.get("no_zone")
    if local:
        one = local["rows"] == 1
        said = (f"entra: {s['file']}: {local['rows']:,} date{'' if one else 's'} in {local['column']} "
                f"{'is' if one else 'are'} written like \"{local['example']}\"")
        lost = f": {'that row was' if one else 'those rows were'} not drawn"
        if local["order"] == "unsettled":
            lines.append(f"! {said}, and no row has a day above 12 to say whether the day or the month comes first{lost}")
        elif local["order"] == "conflicting":
            lines.append(f"! {said}, and the rows disagree on whether the day or the month comes first{lost}")
        else:
            lines.append(f"{said}: read {local['order'].split('-')[0]} first, since a row has a day above 12")
    if unzoned:
        one = unzoned["rows"] == 1
        lines.append(f"! entra: {s['file']}: {unzoned['rows']:,} time{'' if one else 's'} in {unzoned['column']} "
                     f"name{'s' if one else ''} no time zone, like \"{unzoned['example']}\", and the column doesn't say "
                     f"UTC: {'that row was' if one else 'those rows were'} not drawn")
    return lines


def signature(signin):
    """The fields on which copies must agree before they can be one occurrence. The last is the error code, or the
    result's name for a copy that states no code (join_uncoded)."""
    account = (merges.upn_key(signin.account) or signin.account) if signin.upn else signin.account
    return signin.time, signin.upn, account, addresses.key(signin.ip), signin.app, (
        signin.result if signin.code is None else signin.code)


def join_uncoded(events, uncoded, sources):
    """Join copies that state a result and no code to the copies of the same sign-in that state its code.

    A missing code is no disagreement: when one variant alone agrees on everything else, result included, they are copies
    of it. With two (different failure codes) nothing says which, so the copies stay a variant of their own. This runs
    once every file is read, so the read order can't matter.
    """
    for identifier in uncoded:
        variants = events[identifier]
        if isinstance(variants, list):
            continue  # its copies all agree already
        coded = {}
        for key, group in variants.items():
            if not isinstance(key[-1], str):
                coded.setdefault((key[:-1], group[0].result), []).append(key)
        for key in [key for key in variants if isinstance(key[-1], str)]:
            same = coded.get((key[:-1], key[-1]), ())
            if len(same) == 1:
                variants[same[0]] = combine(variants[same[0]], variants.pop(key), sources)
        if len(variants) == 1:
            next(iter(variants.values()))[4] = False


def combine(a, b, sources):
    """Two groups as one, in the place of the one read first; the other is emptied."""
    copies = []
    for signin, citations, origins, differing, _ in (a, b):
        copies += differing or [(signin, cite, origin) for cite, origin in zip(
            citations, [origins] if isinstance(origins, int) else origins)]
    copies.sort(key=lambda copy: (copy[2], copy[1]["row"]))
    first, later = (a, b) if copies[0][1] is a[1][0] else (b, a)
    entry = sources[later[2] if isinstance(later[2], int) else later[2][0]]
    entry["duplicates"] = entry.get("duplicates", 0) + 1  # its first copy is no longer a sign-in's first
    preferred = said_interrupted(max(a[0], b[0], key=lambda signin: signin.account), a[0], b[0])
    same = len({copy_fields(signin) for signin, _, _ in copies}) == 1
    first[:] = [preferred, [cite for _, cite, _ in copies], [origin for _, _, origin in copies],
                None if same else copies, True]
    later.clear()
    return first


def copy_fields(signin):
    return (signin.account, signin.ip, signin.object_id, signin.device, signin.home, signin.resource,
            signin.asn, signin.country)


def add_copy(event, signin, citation, origin):
    if event[3] is None and copy_fields(signin) != copy_fields(event[0]):
        origins = [event[2]] if isinstance(event[2], int) else event[2]
        event[3] = [(event[0], c, o) for c, o in zip(event[1], origins)]
    if event[3] is not None:
        event[3].append((signin, citation, origin))
    event[1].append(citation)
    if isinstance(event[2], int):
        event[2] = [event[2], origin]
    else:
        event[2].append(origin)
    # spelling only; every copy's optional facts survive separately
    event[0] = said_interrupted(signin if signin.account > event[0].account else event[0], signin, event[0])


def said_interrupted(signin, *copies):
    """The sign-in with the result its copies give it. They share a code, so they differ only when one's source calls it
    Interrupted and another's leaves the code to say: the word decides, whichever is read first."""
    if signin.result != "interrupted" and any(copy.result == "interrupted" for copy in copies):
        return signin._replace(result="interrupted")
    return signin


def report_disagreements(copies, sources):
    rows = []
    distinct = {}
    for signin, _citation, origin in copies:
        did, name = signin.device or ("", "")
        values = {"device": did, "device_name": name, "home_tenant": signin.home,
                  "resource_tenant": signin.resource, "user_id": signin_id(signin.object_id),
                  "asn": signin.asn, "country": signin.country}
        rows.append((origin, values))
        for field, value in values.items():
            if value:
                distinct.setdefault(field, set()).add(value)
    disputed = {field for field, values in distinct.items() if len(values) > 1}
    for origin, values in rows:
        for field in sorted(disputed):
            if values[field]:
                counts = sources[origin].setdefault("disagreements", {})
                counts[field] = counts.get(field, 0) + 1


def read_record(row, record, time, shared, stated=""):
    """The record's SignIn, or why it can't be drawn. time: its createdDateTime as utc_time gives it. shared: {value: the copy to keep}. stated: the result its source
    states in words, for a record without a code."""
    if not isinstance(record, dict):
        return "entra: not a record"
    code = error_code(record)
    ip = text(record.get("ipAddress"))
    upn = text(record.get("userPrincipalName"))
    sp_name = text(record.get("servicePrincipalName"))
    app = text(record.get("resourceDisplayName"))
    if time is None:
        return "entra: bad time"
    if code is None and not stated:
        return "entra: no status"
    if not upn and not sp_name:
        return "entra: no account"
    # No address is no reason to lose the sign-in: the account still signed in to the app (ip stays ''). Nor is an app
    # with no name: it is drawn under the resource's ID, or as UNNAMED_APP when the record gives neither.
    app = app or text(record.get("resourceId")) or UNNAMED_APP

    def keep(value):
        return shared.setdefault(value, value)

    device = record.get("deviceDetail")
    device_id = text(device.get("deviceId")) if isinstance(device, dict) else ""
    # A source that calls a sign-in Interrupted has said what it is, whatever its code is taken for.
    result = "interrupted" if stated == "interrupted" else stated if code is None else result_for(code)
    return SignIn(row, time, result, bool(upn), keep(upn or sp_name),
                  keep(text(record.get("userId"))) if upn else "", keep(ip), keep(app),
                  keep((device_id, text(device.get("displayName")))) if device_id else None,
                  keep(text(record.get("homeTenantId"))) if upn else "", keep(text(record.get("resourceTenantId"))),
                  keep(networks.asn_of(record)), keep(networks.country_of(record)), signin_id(record.get("id")), code)


def draw(signin, citations, add_node, add_edge, network=None, copies=None, source=None, device_names=None):
    """Draw one record's nodes and edges."""
    if signin.upn:
        acct = add_node("Account", signin.account, f"account:entra-user:{signin.account}", upn=signin.account,
                        object_id=signin.object_id)
    else:
        acct = add_node("Account", signin.account, f"account:entra-sp:{signin.account}")
    # A sign-in that states no address has no IP, and no line from one: its line from the account to the app stands.
    ip_node = add_node("IP", signin.ip, wrote=citations if copies is None else ()) if signin.ip else None
    app_node = add_node("App", signin.app)

    citation = citations[0]
    source = source or ("entra", citation["file"], citation["row"])

    def edge(src, dst, kind, cites=citations):
        add_edge(src, dst, kind, signin.result, signin.time, cites, "environment", source=source)

    if ip_node:
        edge(ip_node, acct, "signin")
    edge(acct, app_node, "signin")
    if ip_node is None:
        network = None
    if copies is None:
        if network is not None:
            network.note(ip_node, signin.asn, signin.country, citation, order=(source[1], citation["row"]))
        if signin.device:
            dev_id, name = signin.device
            label = (device_names or {}).get(dev_id, name) or dev_id
            edge(add_node("Device", label, f"device:{dev_id}"), acct, "signin")
        if signin.home:
            edge(acct, add_node("Tenant", signin.home), "home-tenant")
        if signin.resource:
            edge(app_node, add_node("Tenant", signin.resource), "resource-tenant")
        return

    optional, identities = {}, set()
    asns, countries = {}, {}
    for copy, cite, origin in copies:
        if copy.ip:
            add_node("IP", copy.ip, wrote=[cite])
        identity = (copy.account, copy.object_id)
        if copy.upn and identity not in identities:
            add_node("Account", copy.account, f"account:entra-user:{copy.account}", upn=copy.account,
                     object_id=copy.object_id, time=copy.time)
            identities.add(identity)
        for field, value in (("device", copy.device[0] if copy.device else ""),
                             ("home", copy.home), ("resource", copy.resource)):
            if value:
                optional.setdefault((field, value), []).append(cite)
        if copy.asn:
            asns.setdefault(copy.asn, (cite, origin))
        if copy.country:
            countries.setdefault(copy.country, (cite, origin))
    for (field, value), cites in sorted(optional.items()):
        if field == "device":
            edge(add_node("Device", (device_names or {}).get(value) or value, f"device:{value}"), acct, "signin", cites)
        elif field == "home":
            edge(acct, add_node("Tenant", value), "home-tenant", cites)
        else:
            edge(app_node, add_node("Tenant", value), "resource-tenant", cites)
    if network is not None:
        network.note(ip_node, None, None, citation)
        for asn, (cite, origin) in sorted(asns.items()):
            network.note(ip_node, asn, None, cite, count=False, order=(origin, cite["row"]))
        for country, (cite, origin) in sorted(countries.items()):
            network.note(ip_node, None, country, cite, count=False, order=(origin, cite["row"]))
