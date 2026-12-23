"""Entra adapter: the Environment layer from Entra sign-in log JSON downloads. Standard library only.

The analyst downloads each sign-in tab from the Entra admin center (Sign-in logs > Download > JSON):
interactive, non-interactive, service principal and managed identity sign-ins. What this reads, and
where each field was confirmed, is in docs/entra-signins.md.

Finding the files: discover.py looks at `*.json` and `*.jsonl` anywhere under the case root and chooses
their format by content (json_format), ignoring a leading BOM and whitespace, from one prefix of at most
SNIFF_BYTES: `[` starts an array, `{` starts JSON Lines (one record per line, as Graph exports,
`az ... | jq -c '.[]'` and Sentinel exports write them). A top-level object is JSON Lines, not a wrapper
around an array. Arrays and JSON Lines whose first lines are sign-in records are offered here (or the files
the inputs manifest names). This module reads an array as sign-ins when at least one of the first
DETECT_RECORDS complete values is an object with `createdDateTime` and `ipAddress` or `status` (so a
Graph list of users or apps, which also has `createdDateTime`, isn't taken for sign-ins). Values that fit
in the prefix decide it, and recognition never reads past that cap. When the first record is cut off, the
complete top-level keys already in the prefix decide it, by the same test as a whole record. If they are a
sign-in, the normal input read takes the file. If they are not, the file is not read; the report names it
and says the manifest can name it as sign-ins. A key inside a nested value, or text inside a string, does
not count. A discovered file is read as an input only when that decision is sign-ins. Every other decision,
including a broken array and any decision added later, stops at the prefix, and the report says why. JSON
Lines follow the same rule. A file the manifest names is the only other read, whatever the prefix says.
JSON Lines that are read go line by line, the same test on the first DETECT_RECORDS records; a blank line
is no record, and a line that isn't JSON is skipped and reported by its line number (inputs.note_entra),
never a crash. Both are read once, one record at a time, and only what the map keeps of each record is held
(SignIn), so memory follows the records drawn and not the file. A file's records are drawn after its last one is
read: a file that can't be read as a whole draws nothing. A value the decoder cannot return
(invalid JSON, a number it will not convert, nesting it cannot walk, or a byte that is not UTF-8)
stops that file: the records before it are kept, and the report and the source name the file as
incomplete, with the record, the byte and how many were read. The rest of the file is not read, and
it is not counted as one skipped row. A byte that isn't UTF-8 after the array has ended is reported the same way,
naming no record, since every one was read. File names
are not used (the portal's default names aren't documented). Files are read in order of their path from
the root, so the map doesn't depend on the disk. A file whose real path, links followed, is outside the
real case root is skipped unread.

Each record becomes, all citing the record (file relative to <root>/Parsed when it is under it, else to
the case root; row = 1-based position in the array, or in JSON Lines the record's line number, 1 the
first line, blank lines counted):
- `IP -> Account` and `Account -> App`, kind `signin`;
- `Device -> Account`, kind `signin`, when `deviceDetail.deviceId` is set;
- `Account -> Tenant`, kind `home-tenant`, when the record has a user and `homeTenantId`;
- `App -> Tenant`, kind `resource-tenant`, when `resourceTenantId` is set.
Every edge from a record carries the record's result, so hiding failures hides all of a failed
record's edges. A record missing what it needs is skipped and counted, never drawn with a guess.
"""

import importlib.util
import json
import re
from collections import namedtuple
from datetime import datetime, timezone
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

ADAPTER = "entra"
TOOL = "Entra sign-in log (JSON)"
TOOL_LINES = "Entra sign-in log (JSON Lines)"  # row is the line number, regardless of suffix
MALFORMED = object()  # a JSON Lines line the decoder could not return. An array that stops is incomplete, not one of these.



# What the map keeps of one record: its row, and the values its edges, nodes and network are drawn from.
SignIn = namedtuple("SignIn", "row time result upn account object_id ip app device home resource asn country")


class Read:
    """What one pass over a sign-in file kept.

    The file's records are not held: a drawable one is a SignIn, and any other only adds to a count. Nothing is
    drawn until the file has been read to its end, because only then is it known whether it could be read at all.
    """

    def __init__(self, format):
        self.format = format
        self.rows = 0           # records read, the ones that can't be drawn included
        self.signins = []       # a SignIn for each record the map draws, in file order
        self.skipped = {}       # reason -> how many records
        self.malformed = {"count": 0, "lines": []}  # rows that aren't JSON: how many, and the first few
        self.incomplete = None  # where the file stopped being readable, when it did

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

TIME_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:\d{2})$")


def result_for(code):
    if code == 0:
        return "success"
    return "interrupted" if code in INTERRUPTED_CODES else "failure"


def utc_time(text):
    """`2026-11-03T13:20:05Z` (fraction and offset allowed) as `2026-11-03 13:20:05` UTC, or None."""
    m = TIME_RE.match(text.strip()) if isinstance(text, str) else None
    if not m:
        return None
    zone = "+00:00" if m.group(3) == "Z" else m.group(3)
    try:
        t = datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}{zone}").astimezone(timezone.utc)
    except (ValueError, OverflowError):  # OverflowError: the offset takes it before year 1 or past 9999
        return None
    return t.strftime("%Y-%m-%d %H:%M:%S")


def error_code(record):
    """status.errorCode as an int, or None when there's no usable status."""
    status = record.get("status")
    if not isinstance(status, dict):
        return None
    code = status.get("errorCode")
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
    """A record that has the sign-in shape: createdDateTime, and ipAddress or status.

    The second test keeps Graph or az lists of users or apps (which also have createdDateTime) out.
    """
    return isinstance(item, dict) and "createdDateTime" in item and ("ipAddress" in item or "status" in item)


def load(path, format=None, progress=None, named=False):
    """The file's Read, from one pass, or None when it isn't an Entra sign-in download. A record's row is its 1-based
    place in a JSON array, or its line number in a JSON Lines file.

    A discovered file is read only when its decision is sign-ins. Every other decision, for an array or for
    JSON Lines, returns without an input read; the report says why. The one other read is a file the manifest
    names (``named``), whatever the prefix says. A cut-off first record whose top-level keys already mark a
    sign-in is that sign-ins decision, so it takes the same input read. Recognition itself never reads past
    the cap.
    """
    found = discover.file_decision(path)
    format = format or found.format
    decision = discover.input_decision(found)
    if not named and decision not in (discover.ARRAY_SIGNINS, discover.LINE_SIGNINS):
        if decision == discover.ARRAY_MORE:
            found.oversized_rejected = True
        return None
    records = {"array": array_records, "lines": line_records}.get(format)
    if records is None:
        return None
    got = Read(format)
    recognised = False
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
            kept = read_record(row, record, shared)
            if isinstance(kept, SignIn):
                got.signins.append(kept)
            else:
                got.skip(kept)
    if progress:
        progress.tick(rows=got.rows)
    return got if recognised else None


def array_records(handle, got, path):
    """(row, record) for each value of a JSON array the decoder returned, one held at a time.

    A value the decoder cannot return ends the read, and every record before it stands: got.incomplete holds the
    record number, the byte offset, the file size and how many records were read. A file whose first value fails is
    unreadable, as a whole-file decode used to be. Junk after a finished array is one malformed row. A byte after it
    that isn't UTF-8 cost no record, so got.incomplete then names no record, only the byte. MemoryError is not caught.
    """
    n = 0
    try:
        for n, item in enumerate(jsonstream.array_items(jsonstream.text_reader(handle)), 1):
            yield n, item
    except jsonstream.ArrayDamage as damage:
        if not n:
            raise ValueError("unreadable JSON file") from None
        got.incomplete = {"record": damage.record, "byte": damage.byte, "size": path.stat().st_size, "read": n}
    except jsonstream.TrailingDamage as damage:
        got.incomplete = {"byte": damage.byte, "size": path.stat().st_size, "read": n}
    except (ValueError, RecursionError):
        if not n:
            raise ValueError("unreadable JSON file") from None
        yield n + 1, MALFORMED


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
        except (ValueError, UnicodeDecodeError, RecursionError):
            record = MALFORMED
        yield n, record


def read(inputs, add_node, add_edge, skip, network=None, loaded=None, progress=None):
    """Add every Entra sign-in record in the files discover.py offers (inputs.entra) to the map; returns the
    sources read, and tells inputs which files were read (inputs.note_entra).

    add_node(type, value, nid=None, upn=None, object_id=None) -> node id (upn and object_id feed
    merge.py: a user's userPrincipalName and userId); add_edge(src, dst, kind, result, time, citations, layer, source=key)
    (key: the input record, so the edges one record makes are known as one record's);
    skip(reason, count). network: when given, network.note(ip node, asn, country, citation) is called for every record
    drawn, for the IP collapse (network.py). loaded: for each of inputs.entra in order, what load() returned or the
    error it raised; each is let go once drawn. Without it, each file is read as it is reached.
    """
    sources = []
    malformed = {}  # rel -> the rows that aren't JSON: how many, and the first few
    damaged = {}    # rel -> array damage: the file stopped, and the rest was not read
    for i, (path, rel) in enumerate(inputs.entra):
        if progress:
            progress.tick(path=path)
        # discover.py's one rule (inputs.usable), checked again at the read: a file whose real path leaves the case
        # root, or lies in the output folder, isn't read; its records would be cited as evidence they aren't.
        real, why = inputs.usable(path)
        if real is None:
            skip("entra: file links outside the case" if why == "links outside the case" else f"entra: file {why}")
            continue
        try:
            found = discover.file_decision(path)
            if loaded is None:
                got = load(path, found.format, named=inputs.entra_by != "discovery")
            else:
                got, loaded[i] = loaded[i], None
            if isinstance(got, Exception):
                raise got
        except (ValueError, UnicodeDecodeError, RecursionError, OSError):
            inputs.entra_errors[rel] = "unreadable JSON file"
            skip("entra: unreadable JSON file")
            continue
        if got is None:
            if inputs.entra_by != "discovery":
                # the analyst chose this file, so name it: with several named, a count can't say which was wrong
                inputs.entra_errors[rel] = "not recognised as Entra sign-in records"
            else:
                why, skip_reason = discover.refusal(found)
                if why is None:
                    inputs.entra_other.add(rel)
                else:
                    inputs.entra_errors[rel] = why
                    if skip_reason:
                        skip(skip_reason)
            continue
        inputs.entra_errors.pop(rel, None)
        entry = {"adapter": ADAPTER, "file": rel, "rows": got.rows}
        if got.incomplete:
            entry["incomplete"] = damaged[rel] = got.incomplete
        if got.malformed["count"]:
            malformed[rel] = got.malformed
        for reason, count in got.skipped.items():
            skip(reason, count)
        sources.append(entry)
        cite_file = inputs.cite_text(path)
        tool = TOOL_LINES if got.format == "lines" else TOOL
        for n, signin in enumerate(got.signins):
            if progress and n % 256 == 0:
                progress.tick(records=n)
            draw(signin, {"tool": tool, "file": cite_file, "row": signin.row}, add_node, add_edge, network)
        if progress:
            progress.tick(records=got.rows)
    inputs.note_entra([s["file"] for s in sources], malformed, damaged)
    return sources


def read_record(row, record, shared):
    """The record's SignIn, or why it can't be drawn. shared: {value: the copy to keep}."""
    if not isinstance(record, dict):
        return "entra: not a record"
    time = utc_time(record.get("createdDateTime"))
    code = error_code(record)
    ip = text(record.get("ipAddress"))
    upn = text(record.get("userPrincipalName"))
    sp_name = text(record.get("servicePrincipalName"))
    app = text(record.get("resourceDisplayName"))
    if time is None:
        return "entra: bad time"
    if code is None:
        return "entra: no status"
    if not upn and not sp_name:
        return "entra: no account"
    if not ip:
        return "entra: no ip"
    if not app:
        return "entra: no app"

    def keep(value):
        return shared.setdefault(value, value)

    device = record.get("deviceDetail")
    device_id = text(device.get("deviceId")) if isinstance(device, dict) else ""
    return SignIn(row, time, result_for(code), bool(upn), keep(upn or sp_name),
                  keep(text(record.get("userId"))) if upn else "", keep(ip), keep(app),
                  keep((device_id, text(device.get("displayName")) or device_id)) if device_id else None,
                  keep(text(record.get("homeTenantId"))) if upn else "", keep(text(record.get("resourceTenantId"))),
                  keep(networks.asn_of(record)), keep(networks.country_of(record)))


def draw(signin, citation, add_node, add_edge, network=None):
    """Draw one record's nodes and edges."""
    if signin.upn:
        acct = add_node("Account", signin.account, f"account:entra-user:{signin.account}", upn=signin.account,
                        object_id=signin.object_id)
    else:
        acct = add_node("Account", signin.account, f"account:entra-sp:{signin.account}")
    ip_node = add_node("IP", signin.ip)
    app_node = add_node("App", signin.app)

    source = ("entra", citation["file"], citation["row"])  # this record: its edges share it (casemap.py)
    citations = [citation]

    def edge(src, dst, kind):
        add_edge(src, dst, kind, signin.result, signin.time, citations, "environment", source=source)

    edge(ip_node, acct, "signin")
    edge(acct, app_node, "signin")
    if network is not None:
        network.note(ip_node, signin.asn, signin.country, citation)
    if signin.device:
        dev_id, name = signin.device
        edge(add_node("Device", name, f"device:{dev_id}"), acct, "signin")
    if signin.home:
        edge(acct, add_node("Tenant", signin.home), "home-tenant")
    if signin.resource:
        edge(app_node, add_node("Tenant", signin.resource), "resource-tenant")
