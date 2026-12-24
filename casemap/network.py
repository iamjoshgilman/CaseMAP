"""IP networks: the ASN and country an IP's own sign-in records give it, for the viewer's IP collapse (#14).

Standard library only. casemap.py loads this module by path. Nothing is looked up: there is no ASN or geo
database, online or off. The only source is the evidence, read from the Entra sign-in records the map draws:

- `autonomousSystemNumber` (Graph: Int32, "the Autonomous System Number of the network the user signed in
  from"). An integer, or a string of digits, is read as that number and written as its decimal digits, so
  64501 and "64501" are one ASN. 0 is not an ASN (AS 0 is reserved for "no AS", RFC 7607), and nor is
  anything else (a negative, a fraction, true, text): those records give no ASN.
- `location.countryOrRegion` (Graph: a two-letter country code), as written, surrounding spaces trimmed.

Only a sign-in the Entra adapter drew counts, so every value cites a supporting row. Each value an IP's
sign-ins give is kept with how many distinct sign-ins gave it and the first supporting row (files in path order, records in
file order): `node.network`, see `finish`.

The key. An IP whose records give exactly one ASN is keyed by it (`asn:64501`); one whose records give none,
or disagree (two ASNs), is keyed by its country when they give exactly one (`country:NL`); otherwise it has no
key and is drawn as written, never placed in a guessed network. An IP no sign-in record names (one from the
timeline alone) has no `network` at all.

The group. The viewer draws an IP whose key another IP in the same zone shares inside that network's group,
collapsed by default into one card; `grouped` says so. An IP alone in its network has nothing to gather: it
is drawn as itself, its ASN or country on its panel.
"""

ASN_FIELD = "autonomousSystemNumber"


def asn_of(record):
    """The record's ASN as decimal digits, or None when it gives none (absent, 0, or not a whole number)."""
    v = record.get(ASN_FIELD)
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return str(v) if v > 0 else None
    if isinstance(v, str) and v.strip().isascii() and v.strip().isdigit():
        try:
            n = int(v.strip())
        except ValueError:  # more digits than int() converts: no ASN is that long
            return None
        return str(n) if n > 0 else None
    return None


def country_of(record):
    """location.countryOrRegion as written (trimmed), or None when absent or empty."""
    loc = record.get("location")
    if not isinstance(loc, dict):
        return None
    c = loc.get("countryOrRegion")
    return c.strip() if isinstance(c, str) and c.strip() else None


class Networks:
    """What the drawn sign-in records say about each IP node: note() each one, then finish()."""

    def __init__(self):
        self.facts = {}  # IP node id -> {"records": n, "asn": {value: [records, cite]}, "country": {...}}
        self.order = {}  # (IP, field, value) -> supporting input file rank and row

    def note(self, ip_node, asn, country, citation, count=True, order=None):
        """One drawn record's ASN and country (asn_of, country_of; None when it gives none).

        order, when supplied, is the supporting input's (file rank, row); deferred drawing must not
        change which supporting row is first. Calls without it retain their arrival order.
        """
        f = self.facts.setdefault(ip_node, {"records": 0, "asn": {}, "country": {}})
        f["records"] += int(count)
        for field, value in (("asn", asn), ("country", country)):
            if value is None:
                continue
            seen = f[field].setdefault(value, [0, citation])
            seen[0] += 1
            key = ip_node, field, value
            if order is not None and (key not in self.order or order < self.order[key]):
                self.order[key] = order
                seen[1] = citation

    def finish(self, nodes, zone_of):
        """Write `network` on each IP node the records named; returns the report (see report_lines).

        zone_of(node) -> a hashable zone key; two IPs share a group only inside one zone.
        """
        keyed = {}
        for nid in sorted(self.facts):
            node = nodes.get(nid)
            if node is None or node["type"] != "IP":
                continue
            f = self.facts[nid]
            net = {"records": f["records"]}
            for field in ("asn", "country"):
                net[field] = [{"value": v, "records": n, "cite": cite}
                              for v, (n, cite) in sorted(f[field].items(), key=lambda kv: kv[0])]
            if len(net["asn"]) == 1:
                net["key"] = "asn:" + net["asn"][0]["value"]
            elif len(net["country"]) == 1:
                net["key"] = "country:" + net["country"][0]["value"]
            node["network"] = net
            if "key" in net:
                keyed.setdefault((zone_of(node), net["key"]), []).append(node)
        for members in keyed.values():
            for node in members:
                node["network"]["grouped"] = len(members) > 1


def report(nodes):
    """Counts for the build summary, from the map's nodes: IPs grouped by ASN and by country, and the IPs drawn as
    written, by why."""
    out = {"groups": {"asn": set(), "country": set()}, "grouped": 0, "as_written": {}}
    for n in nodes:
        if n["type"] != "IP":
            continue
        net = n.get("network")
        if net and net.get("grouped"):
            by = net["key"].split(":", 1)[0]
            out["groups"][by].add((zone_name(n), net["key"]))
            out["grouped"] += 1
            continue
        if not net:
            why = "no sign-in record"
        elif "key" not in net:
            why = "conflicting ASNs, no single country" if len(net["asn"]) > 1 else "no ASN or country"
        else:
            why = "alone in its network"
        out["as_written"][why] = out["as_written"].get(why, 0) + 1
    return out


def zone_name(n):
    z = n.get("zone") or {}
    return (z.get("name"), z.get("tenant"))


def zone_key(node):
    """The zone two IPs must share to share a group: its name and, in the cloud, its tenant."""
    return zone_name(node)


def report_lines(nodes):
    rep = report(nodes)
    if not rep["grouped"]:
        return []  # every IP is drawn as itself, which needs no saying
    asn, country = len(rep["groups"]["asn"]), len(rep["groups"]["country"])
    line = f"grouped {rep['grouped']} IPs into {asn + country} networks (by ASN: {asn}, by country: {country})"
    if rep["as_written"]:
        line += "; drew " + ", ".join(f"{n} as written ({why})" for why, n in sorted(rep["as_written"].items()))
    return [line]
