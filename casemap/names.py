"""Conservative account names shared by the timeline, tracker and IOC List.

split reads a cell; describe gives an evidence name's id, comparison key and host.
Only ASCII case is ignored: Unicode case folding can join distinct names.
"""
import string
import ipaddress
import re
from collections import namedtuple
from urllib.parse import quote

ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
# Which of these rules a map was built by (casemap.json's name_rules). A map without it is from before #142, when the
# session accounts, ANONYMOUS LOGON, LocalSystem and .\name were each one card for the case. In 2, before #146, a
# tracker name that means an on-host account could choose a cloud account that only shared the name.
NAME_RULES_VERSION = 3
# Built-ins, as written -> their full name. The documented second spellings of an account are here too.
BUILTINS = {
    "iusr": "nt authority\\iusr", "system": "nt authority\\system",
    "local service": "nt authority\\local service", "network service": "nt authority\\network service",
    "anonymous logon": "nt authority\\anonymous logon", "localsystem": "nt authority\\system",
    "localservice": "nt authority\\local service", "nt authority\\localservice": "nt authority\\local service",
    "networkservice": "nt authority\\network service", "nt authority\\networkservice": "nt authority\\network service",
    "defaultapppool": "iis apppool\\defaultapppool", "sa": "sa", "dbo": "dbo",
}
LOCAL_PREFIXES = {"nt authority", "nt service", "iis apppool", "builtin", "window manager", "font driver host"}
# The accounts Windows makes for each session's Desktop Window Manager and font driver host: DWM-1, UMFD-0.
SESSION_NAME = re.compile(r"(dwm|umfd)-[0-9]+")
SESSION_PREFIX = {"dwm": "window manager\\", "umfd": "font driver host\\"}


def fold(value):
    return value.translate(ASCII_LOWER)


def builtin(key):
    """The full name of a built-in given folded, its prefix optional, or None when it isn't one of the fixed list."""
    session = SESSION_NAME.fullmatch(key)
    return SESSION_PREFIX[session[1]] + key if session else BUILTINS.get(key)


def upn_key(name):
    """The documented UPN shape, with ASCII case aside; otherwise no UPN key."""
    if not isinstance(name, str):
        return None
    local, sep, domain = name.partition("@")
    if (not sep or not local or not domain or any(c.isspace() or c in "\\/@" for c in local + domain)
            or len(domain.split(".")) < 2 or any(not p for p in domain.split("."))):
        return None
    return fold(name)


def host_index(hosts):
    return hosts if isinstance(hosts, dict) else {fold(h): h for h in sorted(hosts) if h and not own_host(h)}


def split(cell):
    """Nonempty semicolon-separated names, trimmed, in evidence order."""
    return list(dict.fromkeys(p.strip() for p in (cell or "").split(";") if p.strip()))


def loopback(value):
    """A source referring to the row's own Host, never a case-wide IP or Host."""
    if fold(value) == "localhost":
        return True
    try:
        address = ipaddress.ip_address(value)
        if address.version == 6 and address.ipv4_mapped:
            address = address.ipv4_mapped
        return address.is_loopback
    except ValueError:
        return False


def own_host(prefix):
    """A name's prefix that means the machine the name was recorded on: Windows' `.`, or a loopback."""
    return prefix == "." or loopback(prefix)


def qualified(value):
    """A tracker/IOC/alias name and optional trailing (host); labels stay untouched."""
    m = re.fullmatch(r"(.+?)\s+\(([^()]+)\)", value.strip())
    return (m[1].strip(), m[2].strip()) if m else (value.strip(), None)


class EvidenceAccounts:
    """A row's counterfactual logon identity, followed through actual merges. No name search."""
    def __init__(self, accounts, target, known_hosts):
        self.hosts = known_hosts
        self.drawn, self.windows, self.upns = {}, {}, {}
        for nid, facts in accounts.items():
            card = target[nid]
            if "timeline" in facts["adapters"]:
                self.drawn[nid] = card
                for key in facts.get("windows", ()):
                    self.windows[key] = card
            for name in facts["upns"]:
                key = upn_key(name)
                if key is not None:
                    self.upns[key] = card

    def account(self, user, host):
        nid, windows, _local = describe(user, host, self.hosts)
        return self.drawn.get(nid) or self.windows.get(windows) or self.upns.get(upn_key(user))

    def cell(self, user, host):
        return {card for name in split(user) if (card := self.account(name, host)) is not None}


Entry = namedtuple("Entry", "card name host cloud")


class _Bucket:
    def __init__(self):
        self.hosts = {}
        self.cards = set()

    def add(self, entry):
        self.hosts.setdefault(fold(entry.host) if entry.host else None, []).append(entry)
        self.cards.add(entry.card)

    def entries(self, hosts):
        if hosts is None:
            return (e for group in self.hosts.values() for e in group)
        return (e for h in [None] + sorted({fold(h) for h in hosts}) for e in self.hosts.get(h, ()))


def cloud_name(member, node_id):
    """Whether a card's name is an Entra account's and no valid UPN: a service principal's, or a user's such as
    `administrator`. An on-host account can have the same text. member: one of the node's members, or the node's own."""
    nid = member.get("id", node_id)
    if member.get("adapter", "entra") != "entra" or not nid.startswith("account:entra-"):
        return False
    return nid.startswith("account:entra-sp:") or upn_key(member["name"]) is None


def name_keys(name):
    """What two written names share when they are the same name: the spelling, the Windows name or the valid UPN."""
    windows, upn = describe(name)[1], upn_key(name)
    return {("raw", name)} | ({("windows", windows)} if windows else set()) | ({("upn", upn)} if upn else set())


def written_keys(cells):
    """The name_keys of every name in the timeline's User cells, drawn or not, and of each whole cell."""
    return frozenset(k for cell in {c.strip() for c in cells if c} for name in {cell, *split(cell)} if name for k in name_keys(name))


class AnalystAccounts:
    """Indexed analyst names. Aliases, IOC badges and tracker footprints have distinct policies."""
    def __init__(self, nodes):
        nodes = list(nodes)
        hosts = {n["label"] for n in nodes if n["type"] == "Host"}
        hosts.update(h for n in nodes for h in n.get("account_hosts", []))
        self.hosts = host_index(hosts)
        self.exact, self.folded, self.normal = {}, {}, {}
        for n in nodes:
            if n["type"] != "Account":
                continue
            members = n.get("members") or [{"name": n["label"], "id": n["id"],
                       "host": (n.get("account_hosts") or [None])[0]}]
            for m in members:
                entry = Entry(n["id"], m["name"], m.get("host"), cloud_name(m, n["id"]))
                self.exact.setdefault(entry.name, _Bucket()).add(entry)
                self.folded.setdefault(fold(entry.name), _Bucket()).add(entry)
                if not m.get("id", n["id"]).startswith("account:entra-sp:"):
                    keys = set()
                    if entry.host:
                        _, windows, _ = describe(entry.name, entry.host, self.hosts)
                        if windows:
                            keys.add(("windows", windows[1]))
                        prefix, sep, user = fold(entry.name).partition("\\")
                        if sep and (own_host(prefix) or prefix == fold(entry.host)):
                            keys.add(("local-user", user))
                    elif upn_key(entry.name):
                        keys.add(("upn", upn_key(entry.name)))
                    elif "\\" in entry.name and fold(entry.name).partition("\\")[0] not in LOCAL_PREFIXES:
                        keys.add(("windows", fold(entry.name)))
                    for key in keys:
                        self.normal.setdefault(key, _Bucket()).add(entry)

    def _key(self, name):
        prefix, sep, user = fold(name).partition("\\")
        if sep and user and own_host(prefix):
            return ("local-user", user)
        _, windows, _ = describe(name, "", self.hosts)
        return ("windows", windows[1]) if windows else ("upn", upn_key(name))

    def _buckets(self, name, mode):
        raw = self.folded.get(fold(name)) if mode == "ioc" else self.exact.get(name)
        normal = self.normal.get(self._key(name)) if mode != "alias" else None
        return [b for b in (raw, normal) if b is not None]

    def _term(self, value, mode):
        buckets = self._buckets(value, mode)
        if buckets:
            return value, None, buckets
        bare, host = qualified(value)
        buckets = self._buckets(bare, mode) if host else []
        return (bare, host, buckets) if buckets else None

    def _queries(self, cell, mode):
        written = cell.strip()
        term = self._term(written, mode)
        if term:
            return [(written, term)]
        return [(p, self._term(p, mode)) for p in split(written)]

    @staticmethod
    def _entries(term, hosts=None):
        return [e for bucket in term[2] for e in bucket.entries([term[1]] if term[1] else hosts)]

    def aliases(self, name):
        term = self._term(name, "alias")
        return {e.card: e.name for e in self._entries(term)} if term else {}

    def iocs(self, cell):
        return {e.card: e.name for _query, term in self._queries(cell, "ioc") if term
                for e in self._entries(term)}

    def tracker(self, cell, hosts=(), named=frozenset()):
        """[(name as written, {card: name}, why it has none)]. hosts: the finding's Hosts. named: written_keys of the
        timeline's User cells."""
        result, own_hosts = [], {fold(h) for h in hosts}
        for query, term in self._queries(cell, "tracker"):
            if not term:
                result.append((query, {}, "account not on the map"))
                continue
            name, scope, buckets = term
            prefix, sep, _user = fold(name).partition("\\")
            context = [scope] if scope else ([self.hosts[prefix]] if sep and prefix in self.hosts else list(hosts))
            entries = self._entries(term, context)
            hits = {e.card: e.name for e in entries}
            reason = None
            if not context and any(b.cards - hits.keys() for b in buckets):
                reason = "account name on several nodes" if hits else "account host missing"
            elif len(hits) > 1 and any(not e.host for e in entries):
                reason = "account name on several nodes"
            elif hits and all(e.cloud for e in entries):
                # A cloud account is no answer to a name that means an on-host one: a name tied to a Host, one that is
                # always local, or, when Hosts gives one, a name the timeline uses too (docs/merges.md).
                tied = scope or (sep and (prefix in self.hosts or prefix in own_hosts))
                local = describe(name, "", self.hosts)[2] is not None
                if tied or context and (local or not named.isdisjoint(name_keys(name))):
                    reason = "only a cloud account has the name"
                elif local:
                    reason = "account host missing"
            result.append((query, {} if reason else hits, reason or (None if hits else "account not on the map")))
        return result


def describe(name, host="", hosts=()):
    """(id, Windows comparison key or None, local host or None).

    DOMAIN\\user remains global. `.\\user` is local to the row's own host. A prefix
    known to be a Host denotes that Host's local account, even when the row was
    recorded at a different destination.
    Ordinary ids retain their 0.2 spelling for saved links.
    """
    key = fold(name)
    prefix, sep, user = key.partition("\\")
    known = host_index(hosts)
    local = None
    explicit_host = False
    if builtin(key):
        key, local = builtin(key), host
    elif sep and user and prefix in LOCAL_PREFIXES:
        local = host
    elif sep and user and own_host(prefix):
        local = host
        key = fold(host) + "\\" + user if host else key
    elif sep and user and prefix in known:
        local = known[prefix]
        explicit_host = True
    if local is not None:
        # The scope and written name are encoded separately, so punctuation can't
        # make two host/name pairs share an id. Preserve every variant for members.
        nid = ("account:" + name if explicit_host else
               "account-local:" + quote(fold(local), safe="") + ":" + quote(name, safe=""))
        return nid, (fold(local), key), local
    return "account:" + name, ("", key) if sep and prefix and user and "\\" not in user else None, None
