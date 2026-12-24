"""Which of many values some text holds, each matched whole. Standard library only.

One place for the matching rules, which are in docs/zones-and-iocs.md ("In the timeline's text"), so everything that says
a value is or isn't in the timeline's text means the same thing. It says nothing about the evidence behind the timeline.
In short: ASCII case is ignored, defanged writing is read as what it stands for, an address matches however it is
written, a URL must end where the text's does, and nothing beside a value may make it part of a longer one.

Searching costs about one pass over the text, however many values there are: each value is looked up by one of its words
(letters, digits and `_`, joined by `.`), the one fewest other values share, and only then compared in full.
"""

import bisect
import ipaddress
import re
import string

ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
WORDS = re.compile(r"\w+(?:\.\w+)*")
V6_PIECE = re.compile(r"[\w:.]+")
V6_PART = re.compile(r"[0-9a-f]{0,4}|[0-9]{1,3}(?:\.[0-9]{1,3}){3}")
URL = re.compile(r"[a-z][a-z0-9+.\-]*://|(?:[\w\-]+\.)+[a-z]{2,}(?::[0-9]+)?/")

DEFANGED = re.compile(r"(?<=\w)(?:\[(?:\.|dot)\]|\((?:\.|dot)\)|\{(?:\.|dot)\}|(?P<at>\[at\]))(?=\w)"
                      r"|\[(?P<plain>://|//|[:/@])\]"
                      r"|(?P<scheme>(?<!\w)hxxp(?=s?\[?:))")
DEFANGED_TELLS = ("[.]", "(.)", "{.}", "[dot]", "(dot)", "{dot}", "[at]", "[:", "[/", "[@]", "hxxp")

SHORT = 4  # a value with fewer letters and digits than this is a whole word in text that has nothing to do with it


def fold(text):
    return text.lower() if text.isascii() else text.translate(ASCII_LOWER)


def read(text):
    """(text folded, with defanged writing undone, [(start, end) in it and (start, end) in the original, as four numbers]
    for each piece undone)."""
    text = fold(text)
    if not any(tell in text for tell in DEFANGED_TELLS):
        return text, ()
    out, pieces, at, length = [], [], 0, 0
    for m in DEFANGED.finditer(text):
        said = "http" if m.group("scheme") else "@" if m.group("at") else m.group("plain") or "."
        out += (text[at:m.start()], said)
        length += m.start() - at + len(said)
        at = m.end()
        pieces.append((length - len(said), length, m.start(), at))
    out.append(text[at:])
    return "".join(out), pieces


def original(text, pieces, start, end):
    """What text holds from start to end of its read form, a piece undone taken whole."""
    i, j = bisect.bisect_left(pieces, (start + 1,)) - 1, bisect.bisect_left(pieces, (end,)) - 1
    if i >= 0:
        start = pieces[i][2] if start < pieces[i][1] else pieces[i][3] + start - pieces[i][1]
    if j >= 0:
        end = pieces[j][3] + max(0, end - pieces[j][1])
    return text[start:end]


def address(text):
    """The IP address text is (an IPv4-mapped IPv6 address as its IPv4 one), or None."""
    if "%" in text:
        return None  # a zone index: compared as text
    try:
        found = ipaddress.ip_address(text)
    except ValueError:
        return None
    return getattr(found, "ipv4_mapped", None) or found


def v6_addresses(text):
    """(start, end, address) of each address read text writes as IPv6, an IPv4-mapped one as its IPv4 address."""
    for m in V6_PIECE.finditer(text) if "::" in text or text.count(":") >= 7 else ():
        piece = m.group()
        start = m.start() + len(piece) - len(piece.lstrip("."))
        piece = piece.strip(".")
        if piece.endswith(":") and not piece.endswith("::"):
            piece = piece[:-1]
        parts = piece.split(":")
        last = max((i for i, part in enumerate(parts) if not V6_PART.fullmatch(part)), default=-1)
        if len(parts) - last - 1 < 3:
            continue  # a time of day's worth of colons, or fewer
        tail = ":".join(parts[last + 1:])
        found = address(tail)
        if found is not None:
            end = start + len(piece)
            yield end - len(tail), end, found


def is_short(value):
    text = read(value.strip())[0]
    return address(text) is None and sum(c.isalnum() for c in text) < SHORT


class Value:
    """One value to look for: `given` as it was given, `text` read (empty for an IPv6 address), `ip` its address or
    None."""

    def __init__(self, given):
        self.given = given
        self.text = read(given.strip())[0]
        self.ip = address(self.text)
        self.url = self.ip is None and URL.match(self.text) is not None
        self.slash = self.url and self.text.endswith("/")
        if self.ip is not None:
            self.text = str(self.ip) if self.ip.version == 4 else ""
        elif self.slash:
            self.text = self.text[:-1]
        self._pattern = None

    def pattern(self):
        """What finds it whole in read text."""
        if self._pattern is None:
            text = self.text
            before = r"(?<!\w)(?<!(?<!\.)\.)" + ("" if self.ip else r"(?<!\w-)") if re.match(r"\w", text) else ""
            if self.ip:
                after = r"(?!\w)(?!\.\w)"
            elif self.url:
                after = r"(?![/?#&=%+~@$.:\-]*\w)"
            elif re.search(r"\w\Z", text):
                after = r"(?![\w$])(?![.\-]\w)"
            else:
                after = r"(?!\w)" if text.endswith((".", "-")) else ""
            self._pattern = re.compile(before + re.escape(text) + ("/?" if self.slash else "") + after)
        return self._pattern

    def words(self):
        """The words that text holding the value has whole. One beside a `.` that begins or ends the value (`.locked`) may
        be part of a longer word there."""
        return [m.group() for m in WORDS.finditer(self.text)
                if self.text[:m.start()] != "." and self.text[m.end():] != "."]


class Values:
    """Values to look for. Blank ones are never found."""

    def __init__(self, values):
        self._by_word, self._ips, self._bare = {}, {}, []
        wanted = []
        for given in dict.fromkeys(values):
            value = Value(given)
            if value.ip:
                self._ips.setdefault(value.ip, []).append(value)
            if value.text:
                wanted.append((value, value.words()))
        shared = {}
        for _value, words in wanted:
            for word in set(words):
                shared[word] = shared.get(word, 0) + 1
        for value, words in wanted:
            if words:
                self._by_word.setdefault(min(words, key=lambda w: (shared[w], -len(w), w)), []).append(value)
            else:
                self._bare.append(value)  # punctuation alone, or one word that a `.` begins or ends

    def _near(self, whole):
        """The values that read text may hold: every one it does, and few others."""
        out = [v for v in self._bare if v.text in whole]
        for word in self._by_word.keys() & set(WORDS.findall(whole)) if self._by_word else ():
            out += [v for v in self._by_word[word] if v.text in whole]
        return out

    def maybe(self, text):
        """Whether text may hold any of them: False is certain."""
        whole = read(text)[0]
        return bool(self._near(whole) or self._ips and any(ip in self._ips for _s, _e, ip in v6_addresses(whole)))

    def find(self, text):
        """{value: {a way text writes it, folded: the same as written, the first time}} for each value text holds."""
        whole, pieces = read(text)
        sixes = list(v6_addresses(whole)) if self._ips else []
        spans = [(value, start, end) for start, end, ip in sixes for value in self._ips.get(ip, ())]
        for value in self._near(whole):
            for m in value.pattern().finditer(whole):
                if not value.ip or not any(start < m.end() and m.start() < end for start, end, _ip in sixes):
                    spans.append((value, *m.span()))
        found = {}
        for value, start, end in sorted(spans, key=lambda s: s[1:]):
            said = original(text, pieces, start, end)
            found.setdefault(value.given, {}).setdefault(fold(said), said)
        return found


def rows_naming(values, rows):
    """{value: {"rows": {row number: [columns]}, "written": {way: (as written, first row)}}} for each value some row names.

    rows: the rows in order, each [(column, text)]; numbers are from 1. `written` holds the ways that aren't the value as
    given, ASCII case aside."""
    out, looking = {}, Values(values)
    for n, cells in enumerate(rows, 1):
        if not looking.maybe("\n".join(text for _column, text in cells)):
            continue
        for column, text in cells:
            for given, ways in looking.find(text).items() if text else ():
                got = out.setdefault(given, {"rows": {}, "written": {}})
                columns = got["rows"].setdefault(n, [])
                if column not in columns:
                    columns.append(column)
                for way, said in ways.items():
                    if way != fold(given.strip()):
                        got["written"].setdefault(way, (said, n))
    return out
