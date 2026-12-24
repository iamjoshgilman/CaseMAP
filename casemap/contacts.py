"""Contact lines (kind contact, #136): a timeline row with a source and a Host whose User names nobody.

A web request, an exploit attempt, a scan, a firewall's deny. Such a row is one edge, source -> Host. It says that
something from the source was recorded at the Host, and nothing more: no logon, no access, no answer, no outcome, so no
path, blast radius, hop or compromise state uses it. The rules are docs/reference.md's, "Contact: a source, a host and
no account". Standard library only; casemap.py loads this module by path.
"""
import ipaddress
import string
from functools import lru_cache

KIND = "contact"
NOBODY = "-"  # how Windows and web server logs write an empty field
BAD_SOURCE = "bad source"
ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
# A group with more cards than this starts as one card (views.js COLLAPSE_AT; a test holds the two together).
COLLAPSE_AT = 24


def people(parts):
    """The names in a split User cell, less `-`, which names nobody."""
    return [name for name in parts if name != NOBODY]


@lru_cache(maxsize=1 << 16)
def address(value):
    """The value as an address, an IPv4-mapped IPv6 one as its IPv4 form, or None when it isn't one."""
    try:
        a = ipaddress.ip_address(value)
    except ValueError:
        return None
    return a.ipv4_mapped if a.version == 6 and a.ipv4_mapped else a


def host_names(names):
    """The names of the case's hosts, for names_ip: ASCII case aside, as Host Scope finds its Host."""
    return frozenset(name.translate(ASCII_LOWER) for name in names if name)


def names_ip(text, hosts):
    """Whether a Source Host cell names an IP and not a Host, on any kind of row (#169): it holds an address, and no
    host of the case has exactly that name. hosts: host_names() of every timeline row's Host and every Host Scope Host,
    so the answer is the same whatever order the rows come in. The rule is docs/merges.md's, "An address in Source
    Host"."""
    return address(text) is not None and text.translate(ASCII_LOWER) not in hosts


def _read(value, host, hosts=None):
    """One source cell: (what it is, its value): "blank", "self" (the row's own Host), "IP" or "Host". hosts: the
    case's host_names() for a Source Host cell, which can hold a host's name; None for a Source IP cell."""
    if value in ("", NOBODY):
        return "blank", None
    a = address(value)
    # the row's own Host by its name, in either cell, is no other machine, when that name is an address too
    if (a is not None and a.is_loopback) or value.translate(ASCII_LOWER) in ("localhost", host.translate(ASCII_LOWER)):
        return "self", None
    if a is not None and (hosts is None or names_ip(value, hosts)):
        return ("blank", None) if a.is_unspecified else ("IP", value)
    return "Host", value


def source(src_host, src_ip, host, hosts=frozenset()):
    """Who a row with no User says contacted its Host: ("IP", value), ("Host", value), (BAD_SOURCE, None) when its
    Source IP isn't an address and nothing else names a source, or None when it names no source but the Host itself.

    A Source Host that names another machine wins, as it does for a logon. One that holds an address is that IP, unless
    a host of the case has that name (names_ip).
    """
    kind, value = _read(src_host, host, hosts)
    if kind in ("IP", "Host"):
        return kind, value
    kind, value = _read(src_ip, host)
    if kind == "Host":
        return BAD_SOURCE, None
    return (kind, value) if kind == "IP" else None


def own_cards(nodes, edges, rows, story, group_of):
    """Mark `own_card` on each card that lines like these would otherwise fold away in a group's one card.

    The viewer draws a group of more than COLLAPSE_AT cards, or an IP network, as one card. Of the IPs and Hosts in one:
    - a contact's source that is in the IOC List, or that a finding of the walk-through cites, keeps its own card;
    - when sources that only made contact are what made the group too big, so does every other card in it, as each had
      before contact was drawn.
    group_of(node) -> (a hashable group key, whether the group is a network's).
    """
    sources = {e["from"] for e in edges if e["kind"] == KIND}
    if not sources:
        return
    by_id = {e["id"]: e for e in edges}
    cited = {by_id[ref["edge"]]["from"] for step in (story or {}).get("steps", []) for ref in step["occurrences"]
             if by_id[ref["edge"]]["kind"] == KIND}
    busy = {r["host"] for r in rows}
    for e in edges:
        busy.add(e["to"])
        if e["kind"] != KIND:
            busy.add(e["from"])
    groups = {}
    for node in nodes.values():
        if node["type"] in ("IP", "Host"):
            groups.setdefault(group_of(node), []).append(node)
    for (_key, is_network), members in groups.items():
        others = [n for n in members if n["id"] not in sources or n["id"] in busy or n.get("scope")]
        if not is_network and len(members) <= COLLAPSE_AT:
            continue
        tipped = not is_network and len(others) <= COLLAPSE_AT
        for n in members:
            if n["id"] in sources and (n.get("iocs") or n["id"] in cited):
                n["own_card"] = True
        if tipped:
            for n in others:
                n["own_card"] = True


def report_lines(casemap):
    """What the contact lines are, for the build's report."""
    lines = [e for e in casemap["edges"] if e["kind"] == KIND]
    if not lines:
        return []
    n = {"source": len({e["from"] for e in lines}), "host": len({e["to"] for e in lines}), "row": sum(e["count"] for e in lines)}
    said = {word: f"{k} {word}{'s' if k != 1 else ''}" for word, k in n.items()}
    out = [f"contact, no account named: {said['source']} to {said['host']}, {said['row']}. Not logons, and nothing says "
           "any of it got in"]
    own = sum(1 for n in casemap["nodes"] if n.get("own_card"))
    if own:
        out.append(f"kept {own} card{'s' if own != 1 else ''} out of the folded groups (in the IOC List or a finding, or more than contact)")
    return out
