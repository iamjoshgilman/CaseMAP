"""Entra adapter: the Environment layer from Entra sign-in log JSON downloads. Standard library only.

The analyst downloads each sign-in tab from the Entra admin center (Sign-in logs > Download > JSON):
interactive, non-interactive, service principal and managed identity sign-ins. What this reads, and
where each field was confirmed, is in docs/entra-signins.md.

Finding the files: discover.py looks at `*.json` and `*.jsonl` anywhere under the case root and chooses
their format by content (json_format), ignoring a leading BOM and whitespace: `[` starts an array,
`{` starts JSON Lines (one record per line, as Graph exports, `az ... | jq -c '.[]'` and Sentinel exports
write them). Arrays and JSON Lines whose first lines are sign-in records are offered here (or the files
the inputs manifest names). This module reads an array as sign-ins when at least one
of the first DETECT_RECORDS items is an object with `createdDateTime` and `ipAddress` or `status` (so a
Graph list of users or apps, which also has `createdDateTime`, isn't taken for sign-ins); only files that
contain `"createdDateTime"` anywhere are parsed. JSON Lines are read line by line, the same test on
its first DETECT_RECORDS records; a blank line is no record, and a line that isn't JSON is skipped and
reported by its line number (inputs.note_entra), never a crash. File names are not used (the portal's
default names aren't documented). Files are read in order of their path from the root, so the map
doesn't depend on the disk. A file whose real path, links followed, is outside the real case root is
skipped unread.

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
from datetime import datetime, timezone
from pathlib import Path

# Load by path for isolated Python, which keeps this folder off sys.path.
_spec = importlib.util.spec_from_file_location("entra_discover", Path(__file__).with_name("discover.py"))
discover = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(discover)

ADAPTER = "entra"
TOOL = "Entra sign-in log (JSON)"
TOOL_LINES = "Entra sign-in log (JSON Lines)"  # row is the line number, regardless of suffix
MALFORMED = object()  # a JSON Lines line that isn't JSON
SNIFF_BYTES = 65536
DETECT_RECORDS = 100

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
        t = datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}{zone}")
    except ValueError:
        return None
    return t.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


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
        return int(code.strip())
    return None


def text(value):
    """A string field as written, or '' when absent, null or not a string."""
    return value.strip() if isinstance(value, str) else ""


def looks_like_signins(path):
    """Cheap test before parsing a file already identified as an array: it mentions createdDateTime somewhere.

    The whole file is scanned in chunks (not parsed), so a big first record can't hide the key.
    """
    token = b'"createdDateTime"'
    with open(path, "rb") as f:
        head = f.read(SNIFF_BYTES)
        chunk = head
        while chunk:
            if token in chunk:
                return True
            more = f.read(SNIFF_BYTES)
            if not more:
                return False
            chunk = chunk[-(len(token) - 1):] + more  # keep a tail so a key split across reads is found
    return False


def is_signin(item):
    """A record that has the sign-in shape: createdDateTime, and ipAddress or status.

    The second test keeps Graph or az lists of users or apps (which also have createdDateTime) out.
    """
    return isinstance(item, dict) and "createdDateTime" in item and ("ipAddress" in item or "status" in item)


def load(path, format=None):
    """[(row, record)], or None when the file isn't an Entra sign-in download. row is the record's 1-based place in
    a JSON array, or its line number in a JSON Lines file (where a line that isn't JSON is MALFORMED)."""
    format = format or discover.json_format(path)
    if format == "lines":
        records = load_lines(path)
    elif format == "array":
        if not looks_like_signins(path):
            return None
        with open(path, "r", encoding="utf-8-sig") as f:
            data = json.load(f)
        records = list(enumerate(data, 1)) if isinstance(data, list) else []
    else:
        return None
    # Recognised by any of its first DETECT_RECORDS records, so a malformed first record doesn't hide
    # the file: each record is then checked on its own, and a bad one is skipped with its reason.
    if any(is_signin(item) for _, item in records[:DETECT_RECORDS]):
        return records
    return None


def load_lines(path):
    """A JSON Lines file's records as [(line number, record or MALFORMED)]: lines split at `\\n` (a `\\r` before it
    is whitespace), a BOM before the first line dropped, blank lines no record."""
    records = []
    with open(path, "rb") as f:
        for n, raw in enumerate(f, 1):
            if n == 1:
                raw = raw.removeprefix(b"\xef\xbb\xbf")
            if not raw.strip():
                continue
            try:
                records.append((n, json.loads(raw.decode("utf-8"))))
            except (ValueError, UnicodeDecodeError):
                records.append((n, MALFORMED))
    return records


def read(inputs, add_node, add_edge, skip, network=None):
    """Add every Entra sign-in record in the files discover.py offers (inputs.entra) to the map; returns the
    sources read, and tells inputs which files were read (inputs.note_entra).

    add_node(type, value, nid=None, upn=None, object_id=None) -> node id (upn and object_id feed
    merge.py: a user's userPrincipalName and userId); add_edge(src, dst, kind, result, time, citations, layer, source=key)
    (key: the input record, so the edges one record makes are known as one record's);
    skip(reason). network: when given, network.note(ip node, record, citation) is called for every record drawn,
    so its ASN and country can be read for the IP collapse (network.py).
    """
    sources = []
    malformed = {}  # rel -> [line numbers that aren't JSON]
    for path, rel in inputs.entra:
        # discover.py's one rule (inputs.usable), checked again at the read: a file whose real path leaves the case
        # root, or lies in the output folder, isn't read; its records would be cited as evidence they aren't.
        real, why = inputs.usable(path)
        if real is None:
            skip("entra: file links outside the case" if why == "links outside the case" else f"entra: file {why}")
            continue
        try:
            format = discover.json_format(path)
            records = load(path, format)
        except (ValueError, UnicodeDecodeError, OSError):
            inputs.entra_errors[rel] = "unreadable JSON file"
            skip("entra: unreadable JSON file")
            continue
        if records is None:
            if inputs.entra_by != "discovery":
                # the analyst chose this file, so name it: with several named, a count can't say which was wrong
                inputs.entra_errors[rel] = "not recognised as Entra sign-in records"
            elif format == "array" or (format == "lines" and discover.is_json_lines(path, signins=False)):
                inputs.entra_other.add(rel)
            else:
                inputs.entra_errors[rel] = "not a JSON array or recognised sign-in JSON Lines"
            continue
        inputs.entra_errors.pop(rel, None)
        sources.append({"adapter": ADAPTER, "file": rel, "rows": len(records)})
        cite_file = inputs.cite_text(path)
        tool = TOOL_LINES if format == "lines" else TOOL
        for row, record in records:
            if record is MALFORMED:
                skip("entra: unreadable JSON line")
                malformed.setdefault(rel, []).append(row)
                continue
            reason = add_record(record, [{"tool": tool, "file": cite_file, "row": row}], add_node, add_edge, network)
            if reason:
                skip(reason)
    inputs.note_entra([s["file"] for s in sources], malformed)
    return sources


def add_record(record, citations, add_node, add_edge, network=None):
    """Draw one record; returns a skip reason, or None when it was drawn."""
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

    result = result_for(code)
    if upn:
        acct = add_node("Account", upn, f"account:entra-user:{upn}", upn=upn, object_id=text(record.get("userId")))
    else:
        acct = add_node("Account", sp_name, f"account:entra-sp:{sp_name}")
    ip_node = add_node("IP", ip)
    app_node = add_node("App", app)

    source = ("entra", citations[0]["file"], citations[0]["row"])  # this record: its edges share it (casemap.py)

    def edge(src, dst, kind):
        add_edge(src, dst, kind, result, time, citations, "environment", source=source)

    edge(ip_node, acct, "signin")
    edge(acct, app_node, "signin")
    if network is not None:
        network.note(ip_node, record, citations[0])
    device = record.get("deviceDetail")
    if isinstance(device, dict) and text(device.get("deviceId")):
        dev_id = text(device.get("deviceId"))
        edge(add_node("Device", text(device.get("displayName")) or dev_id, f"device:{dev_id}"), acct, "signin")
    home = text(record.get("homeTenantId"))
    if upn and home:
        edge(acct, add_node("Tenant", home), "home-tenant")
    resource_tenant = text(record.get("resourceTenantId"))
    if resource_tenant:
        edge(app_node, add_node("Tenant", resource_tenant), "resource-tenant")
    return None
