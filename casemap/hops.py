"""Hops: each timeline logon's two edges, folded into one line for the viewer's hops toggle (#14).

Standard library only. casemap.py loads this module by path and calls `build` once the edges are final.

A timeline logon row with a source is drawn as two Story edges through its Account, Source -> Account and
Account -> Host (casemap.py), each citing the row's evidence. A **Hop** is that move read as one
line, Source -> Host, labelled with the Account: `WS01 -> DC01` as CORP\\jsmith. It is not a new edge and not
an inference: it is made from exactly those two edges' occurrences for that one row, and cites the same rows.
The viewer draws hops in place of the edges they fold while the toggle is on, and the edges again when it is
off. The pairing is by timeline row, never by account: the edges into CORP\\jsmith and out of it are not
crossed with each other, so a row from 203.0.113.45 to WS01 and another from WS01 to DC01 make the hops
203.0.113.45 -> WS01 and WS01 -> DC01, and never 203.0.113.45 -> DC01.

Hops aggregate like edges: one per (from, to, account, kind, result, layer), with a count, first and last
times, `names` (the User values its rows wrote, sorted, each once: the label), the citations of its rows, and one
occurrence per row (`time`, `cites`: indexes into the hop's citations, `folds`: the indexes of the row's
occurrence on each of the two edges), sorted by time, then first citation index. `edges` is [the Source ->
Account edge, the Account -> Host edge] it folds; every occurrence of the hop is one occurrence on each of
them, named exactly by `folds`, with the same time and the same rows cited. The viewer hides, with hops on,
only the edge occurrences a hop folds: an edge that also carries a row no hop represents (a host logging on to
itself through an Account another host's logon also reaches) keeps showing that row. A row whose source is its own host (WS01 -> WS01) makes no hop: it would be a line from
a card to itself, so its two edges stay as they are. Remote execution is one edge already, and Entra sign-ins
end at an App, not a Host, so neither makes hops.
"""

KIND = "logon"


def build(row_refs, edge_list, users, rank=None):
    """The hops, sorted by key and numbered h1, h2, ...

    row_refs: per timeline row and Account it names, the (edge id, occurrence index) pairs its add_edge calls became,
    in call order (after merges and sorting). A logon's are [Source -> Account, Account -> Host]. users: for each of
    those, the User names as written that reached that Account (a cell can spell one Account twice: still one logon),
    which a hop carries in `names` (its label: a merged Account's node may be labelled with
    another of its names). rank: {phase name: its place in the map's phases} (phases.py). A hop occurrence keeps its
    row's `phase`, and a hop with any lists them in `phases`, in that order, as an edge does.
    """
    by_id = {e["id"]: e for e in edge_list}
    hops = {}
    for refs, spelt in zip(row_refs, users):
        if len(refs) != 2:
            continue
        (in_id, in_i), (out_id, out_i) = refs
        e_in, e_out = by_id[in_id], by_id[out_id]
        if e_in["kind"] != KIND or e_out["kind"] != KIND or e_in["to"] != e_out["from"]:
            continue
        if e_in["from"] == e_out["to"]:
            continue  # a card to itself: no line to draw, so its edges stay
        occ_in = e_in["occurrences"][in_i]
        cites = [e_in["citations"][i] for i in occ_in["cites"]]
        key = (e_in["from"], e_out["to"], e_in["to"], KIND, e_in["result"], e_in["layer"])
        h = hops.get(key)
        if h is None:
            h = hops[key] = {"from": key[0], "to": key[1], "account": key[2], "kind": KIND, "result": key[4],
                             "layer": key[5], "names": [], "count": 0, "first": occ_in["time"], "last": occ_in["time"],
                             "edges": [in_id, out_id], "citations": [], "occurrences": [], "_index": {}}
        h["count"] += 1
        h["names"].extend(user for user in spelt if user not in h["names"])
        h["first"] = min(h["first"], occ_in["time"])
        h["last"] = max(h["last"], occ_in["time"])
        mine = set()
        for c in cites:
            ckey = (c["tool"], c["file"], c["row"])
            if ckey not in h["_index"]:
                h["_index"][ckey] = len(h["citations"])
                h["citations"].append(c)
            mine.add(h["_index"][ckey])
        occ = {"time": occ_in["time"], "cites": sorted(mine), "folds": [in_i, out_i]}
        if occ_in.get("phase"):
            occ["phase"] = occ_in["phase"]
        h["occurrences"].append(occ)
    out = []
    for i, key in enumerate(sorted(hops), 1):
        h = hops[key]
        del h["_index"]
        h["names"].sort()
        h["occurrences"].sort(key=lambda o: (o["time"], o["cites"][0]))
        on = sorted({o["phase"] for o in h["occurrences"] if o.get("phase")}, key=lambda n: (rank or {}).get(n, 0))
        if on:
            h["phases"] = on
        out.append({"id": f"h{i}", **h})
    return out


def report_lines(hops):
    if not hops:
        return []
    rows = sum(h["count"] for h in hops)
    return [f"folded {rows} logon rows into {len(hops)} hops (the viewer's hops toggle)"]
