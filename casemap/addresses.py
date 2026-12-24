"""One card per IP address, however the evidence spells it (#143). Standard library only.

The rules are docs/merges.md's, "One card per IP address". In short: equal addresses are one card, an IPv4-mapped IPv6
address is its IPv4 one, an IPv6 address with a zone id is only equal to the same address with the same zone id, and text
that isn't an address is only equal to itself. casemap.py loads this module by path.
"""
import ipaddress
from functools import lru_cache

# Which of these rules a map was built by (casemap.json's address_rules). A map without it is from before #143, when
# logons and sign-ins drew a card for each spelling. In 1, before #169, an address in the Source Host of a logon or a
# remote execution was a Host, and contact's was an IP even when a host of the case had that name (contacts.names_ip).
ADDRESS_RULES_VERSION = 2


@lru_cache(maxsize=1 << 16)
def key(text):
    """What every spelling of one address shares: the address in its standard form, or the text when it isn't one."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return text
    # IPv4 has no zones, so a mapped address's zone id says nothing; an IPv6 one's stays in its standard form
    return str(getattr(address, "ipv4_mapped", None) or address)


class Spellings:
    """How the drawn rows wrote each IP card's address: note() every one, then finish()."""

    def __init__(self):
        self.seen = {}  # IP node id -> {spelling: [timeline row number, or a sign-in's citation]}

    def note(self, node, text, rows):
        self.seen.setdefault(node, {}).setdefault(text, []).extend(rows)

    def finish(self, nodes):
        """Label each IP with a spelling its rows used, the same one whatever order they were read in: the standard form
        when some row has it, else the shortest, then the first in text order. One written several ways gets `spellings`."""
        for node, texts in self.seen.items():
            standard = key(next(iter(texts)))
            nodes[node]["label"] = standard if standard in texts else min(texts, key=lambda t: (len(t), t))
            if len(texts) > 1:
                nodes[node]["spellings"] = [{"text": text, **where(texts[text])} for text in sorted(texts)]
        self.seen.clear()


def where(rows):
    """The rows that used one spelling: the timeline's by number, the sign-ins' by file."""
    timeline, files = set(), {}
    for row in rows:
        if isinstance(row, int):
            timeline.add(row)
        else:
            files.setdefault((row["file"], row["tool"]), set()).add(row["row"])
    out = {"timeline": sorted(timeline)} if timeline else {}
    if files:
        out["signins"] = [{"tool": tool, "file": file, "rows": sorted(found)}
                          for (file, tool), found in sorted(files.items())]
    return out
