"""What a timeline row says about whether a logon worked (#134): success, failure or unknown.

Read from two columns only, Artifact (which log) and Event ID (which event), because other logs reuse the numbers. The
rules, what an Artifact that names no log can say included, with Microsoft's documentation of each event, are docs/reference.md's, "Whether a logon worked". Event, Detail
and Notes are free text and are never read. Anything unclear is unknown. Standard library only; casemap.py loads this
module by path.
"""
import re
import string

ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)

# Each log's events that say how a logon ended. An event that is written either way (4768, 4769 and 4776), or that
# is about something else (4648, 4740, 4778), isn't here.
SECURITY = {"4624": "success", "4625": "failure",
            "4771": "failure"}  # Kerberos pre-authentication failed: no ticket was issued
SQL_SERVER = dict.fromkeys(("18453", "18454", "18455"), "success")
SQL_SERVER.update(dict.fromkeys((
    "18451", "18452", "18456", "18458", "18459", "18460", "18461",  # refused: the login, the mode or the licences
    "18462", "18463", "18464", "18465", "18466", "18467", "18468", "18471",  # refused: its password change failed
    "18470", "18486", "18487", "18488"), "failure"))  # refused: disabled, locked out, expired, must be changed
RDP_SESSION = {"21": "success"}  # "Session logon succeeded". 25 is a reconnection, not a logon
# A web request's status says what became of the request. Only 401.1 is defined as a failed logon; a 200 or 302 can
# follow no logon at all or a failed one, and 401 alone, 401.2 to 401.5 and 403 refuse for other reasons too.
IIS = {"401.1": "failure"}

# How the Artifact names each log: its words before the first number, less FILLER.
LOGS = {
    ("application",): SQL_SERVER,  # the Windows log SQL Server writes its logins to
    ("mssqlserver",): SQL_SERVER, ("application", "mssqlserver"): SQL_SERVER,
    ("sql", "server"): SQL_SERVER, ("application", "sql", "server"): SQL_SERVER,
    ("sqlserver",): SQL_SERVER, ("application", "sqlserver"): SQL_SERVER,
    ("mssql",): SQL_SERVER, ("application", "mssql"): SQL_SERVER,
    ("localsessionmanager",): RDP_SESSION, ("terminalservices-localsessionmanager",): RDP_SESSION,
    ("microsoft-windows-terminalservices-localsessionmanager",): RDP_SESSION,
    ("iis",): IIS, ("w3svc",): IIS,
}
# The Security log's names. Any words may follow: `Security 4624 type 10`, `Security (from the DC)`.
SECURITY_NAMES = ("security", "security-auditing", "microsoft-windows-security-auditing")
FILLER = {"windows", "event", "events", "eventlog", "eventlogs", "wineventlog", "xmlwineventlog", "log", "logs", "evtx",
          "id", "eventid", "errorlog", "operational", "w3c"}

FILE_ENDING = r"\.(evtx|evt|log)$"
SQL_NAMES = {"application", "mssqlserver", "mssql", "sqlserver", "sql"}
# First words of an Artifact that names a log, for telling "another log" from "no log" (_names_another_log).
OTHER_LOGS = SQL_NAMES | {"security", "localsessionmanager", "terminalservices-localsessionmanager", "iis", "w3svc", "system", "setup",
                          "forwardedevents", "sysmon", "powershell", "taskscheduler", "task", "winrm", "wmi-activity",
                          "remoteconnectionmanager", "terminalservices-remoteconnectionmanager",
                          "security-spp", "security-kerberos", "security-mitigations"}
# Read with no log named. 4624 and 4625 always have been. A SQL Server failure is read too, because a failure takes
# nothing for access; its successes need their log.
NO_LOG = {"4624": "success", "4625": "failure", **{n: r for n, r in SQL_SERVER.items() if r == "failure"}}

# Events that don't show the account doing anything on the host, whatever log the Artifact names: a logon that failed,
# a credential a domain controller checked (written for a refusal too, and the ID doesn't say which), a lockout.
FAILED = {"4625", "18456"}
NOT_ACTIVITY = FAILED | {"4771", "4768", "4769", "4776", "4740"}


def _words(artifact):
    """The Artifact's words, ASCII lower case. A hyphen is part of a name (Security-SPP isn't the Security log), and a
    SQL Server instance (MSSQL$SHOP) is SQL Server, as a site (W3SVC1) is IIS."""
    out = []
    for word in _split(artifact):
        word = re.sub(FILE_ENDING, "", word)
        if word:
            out.append("mssqlserver" if word.startswith("mssql$") else "w3svc" if re.fullmatch(r"w3svc[0-9]+", word) else word)
    return out


def _split(text):
    return [w.strip("-.#\"'") for w in re.split(r"[\s:;,/\\()\[\]|]+", _plain(text))]


def _plain(text):
    """ASCII lower case, with the %4 Windows writes for a channel's slash in a file name read as the slash."""
    return text.translate(ASCII_LOWER).replace("%4", "/")


def _is_number(word):
    return re.fullmatch(r"[0-9]+(\.[0-9]+)?", word) is not None


def _name(artifact):
    """The words that name the log: those before the first number, less FILLER."""
    words = _words(artifact)
    first = next((i for i, w in enumerate(words) if _is_number(w)), len(words))
    return tuple(w for w in words[:first] if w not in FILLER)


def _names_another_log(artifact, own):
    """Whether an Artifact that isn't one of LOGS names a log other than own (the first words of the event's own log).

    It does when it starts with a log known here (OTHER_LOGS), has a file named for one (System.evtx), or has a log's
    form: a Microsoft-Windows- name, or a channel such as X/Operational. Anything else names no log: nothing, a tool, a
    host, or any other file, since exports are often named for their host (DC01.evtx)."""
    name = _name(artifact)
    if name and name[0] in OTHER_LOGS - own:
        return True
    if re.search(r"/(operational|admin|analytic|debug)\b", _plain(artifact)):
        return True
    for word in _split(artifact):
        stem = re.sub(FILE_ENDING, "", word)
        if word != stem and stem in OTHER_LOGS - own:
            return True
        if stem.startswith("microsoft-windows-") and stem not in SECURITY_NAMES:
            return True
    return False


def _reads(artifact, event):
    """The events this row's numbers are read by: the table of the log it names; what can be read with no log named;
    or nothing, when it names another log."""
    name = _name(artifact)
    table = SECURITY if name and name[0] in SECURITY_NAMES else LOGS.get(name)
    if table is not None:
        return table
    own = SQL_NAMES if event in SQL_SERVER else {"security"}
    return {} if _names_another_log(artifact, own) else NO_LOG


def result(artifact, event_id):
    """success, failure or unknown. The event is the Event ID, or the Artifact's first number when that is blank. A row
    that gives a failure's number beside a success's is a failure, so a failed logon is never taken for a way in."""
    given = [w for w in _split(event_id) if _is_number(w)]
    written = [w for w in _words(artifact) if _is_number(w)]
    events = given if event_id else written[:1]
    said = set()
    for event in events:
        reads = _reads(artifact, event)
        if event in reads:
            said |= {reads[n] for n in [event] + written if n in reads}
    if "failure" in said:
        return "failure"
    return "success" if said and len(events) == 1 else "unknown"


def id_not_read(artifact, event_id):
    """Whether the row is unknown though it has a Windows or SQL Server logon event's number. IIS and Remote Desktop
    numbers are too common elsewhere to mean anything alone."""
    numbers = [w for w in (_split(event_id) if event_id else _words(artifact)) if _is_number(w)]
    return any(n in SECURITY or n in SQL_SERVER for n in (numbers if event_id else numbers[:1])) and \
        result(artifact, event_id) == "unknown"


def _numbers(artifact, event_id):
    return set(re.findall(r"[0-9]+", event_id or artifact))


def failed(artifact, event_id):
    """Whether a row must not count as the account getting in: its result is a failure, or it has a failed logon's
    number, whatever log it names. Leaving a row out claims nothing."""
    return result(artifact, event_id) == "failure" or bool(FAILED & _numbers(artifact, event_id))


def not_activity(artifact, event_id):
    """Whether a row with no source doesn't show its account doing something on the host."""
    return result(artifact, event_id) == "failure" or bool(NOT_ACTIVITY & _numbers(artifact, event_id))


def report_lines(casemap):
    """How the logon rows read, for the build's report."""
    n = casemap.get("logon_results")
    if not n or not n["success"] + n["failure"] + n["unknown"]:
        return []
    lines = [f"logon results: {n['success']} success, {n['failure']} failure, {n['unknown']} unknown"]
    if n["id_not_read"]:
        lines.append(f"{n['id_not_read']} of the unknown have a logon event's ID that isn't read: the Artifact names another log, "
                     "or names none and the event needs one, or Event ID holds several (docs/reference.md, Whether a logon "
                     "worked)")
    return lines
