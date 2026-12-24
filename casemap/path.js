// The attack-path query (#47): how did one card reach another, in time order. Kept pure so it can be tested outside
// the browser, under node. The builder inlines this file into casemap.html.
//
// A path is a run of lines where one row per line can be chosen so that the times never go backwards
// (t1 <= t2 <= ...). Equal times are allowed: a logon's Source -> Account and Account -> Host rows share one time.
// Among the paths, the answer arrives earliest; a tie goes to the fewest steps (moves: see below). The search is an earliest-arrival
// search over (time, steps) labels: arriving at a card at t, a line out of it can be taken at its first row at or
// after t. A card can be settled more than once, each time later and in fewer steps, so a route that reaches a card
// later but in fewer steps still wins a tie at the target (a plain earliest-arrival search would lose it).
//
// The rules, and why:
// - Lines are directed, Source -> target, as the map draws them. A logon is Source -> Account -> Host, so the
//   attacker's path follows the arrows; a line walked backwards would say a host reached the IP that logged on to it.
// - An Account is passed through on one input only: reached by an occurrence, it is left only by the occurrences
//   the same input drew (the builder's `input`: one Master Timeline row, or one Entra sign-in record), never by
//   another input's. An Account is shared: the IP that signed in as jsmith at 13:41 did not reach DC01 because
//   jsmith logged on to DC01 from WS01 at 14:31. Without the rule, every Account would be a shortcut between
//   everything that ever used it. The input, not the evidence cited, is the identity: two timeline rows at one time
//   may cite the same log entry and still be two logons. A hop folds exactly one input's two edges (hops.py), so
//   with Hops off the answer is the same as with Hops on by construction: one input's move counts as one step either
//   way, whether drawn as its hop line or as its two edges. An Account picked as the start leaves by any of its rows
//   (where did this account go; with Hops on, by the hop lines labelled with it), and an Account can be the target.
// - A move is everything one input drew, from the card it reached the search at: through an Account, and on past
//   any card the same input leads out of (a sign-in's IP -> Account -> App -> its resource tenant is one move).
// - The order, whole (the #47 spec amendment of 2026-12-21): earliest arrival; then the fewest moves, a move being one
//   input (a remote execution and a logon at one time tie at one move each); then, between routes equal in both, the
//   one whose lines come first in the graph: edges in the map's order (the builder sorts them), then hop lines, each
//   line's rows earliest first (the heap's first-made label). Deterministic for a given map and the rows shown. A
//   route offered through hidden rows, or ignoring time order, is ranked the same way.
// - Failures and interrupted sign-ins are no moves: nothing was reached by them. They still count as lines when the
//   panel says how far the target is from where the search stopped (closest).
// - An activity line is no move either (#126): it says an Account did something on a Host, not that it logged on there or
//   came from anywhere. No path, blast radius or "closest" uses one, whichever card it starts from.
// - Nor is a contact line (#136): a source was recorded at a Host by rows that name no Account and claim no outcome.
//   contacts() lists the ones into an answer's first Host, for the panel to show beside the steps, never as one.
//   contacted() lists the ones out of a card (#183), for a panel to say what the card made contact with when a search
//   from it finds nothing, or beside what it finds. Nothing is searched on from the Hosts they end at.
// - The search reads only the rows it is given (graph's shown): the viewer passes the rows its filters and time
//   range draw. query() then says when the only answer runs through hidden rows, or exists only if time order is
//   ignored, and returns that route for the viewer to offer; it never passes one off as found.
//
// API: graph(map, {hops, shown}) the lines a search may take; reach(graph, start, {untimed, since}) the forward search,
// every card reached with its earliest arrival (#48's blast radius builds on it); reachable(reach) that set as a
// list; route(reach, target) the answer's steps; find(graph, start, target) both at once; query(map, start, target,
// {hops, shown}) the whole answer the panel shows; contacts(map, route) and contacted(map, start) the contact lines beside one.
var CaseMapPath = (function () {
  "use strict";
  // a line's occurrences are read a value at a time (data.js), whichever format the map is in
  var D = typeof CaseMapData !== "undefined" ? CaseMapData : require("./data.js");

  var NO_MOVE = { failure: true, interrupted: true };
  var NO_MOVE_KIND = { activity: true, contact: true };
  var has = function (o, k) { return Object.prototype.hasOwnProperty.call(o, k); };

  // The occurrences hops fold, as the builder recorded them: { edge id: { occurrence index: true } }
  // (timerange.js's foldedOccurrences, repeated so this file stands alone).
  function folds(map) {
    var out = {};
    (map.hops || []).forEach(function (h) {
      for (var j = 0, n = D.count(h); j < n; j++) {
        (D.folds(h, j) || []).forEach(function (i, k) { var id = h.edges[k]; if (id != null) (out[id] = out[id] || {})[i] = true; });
      }
    });
    return out;
  }
  // A line's occurrence i as a search reads it: {time, index, input}. An occurrence without an input (a map written
  // before inputs) is passed through on nothing.
  function row(src, i) {
    var input = D.input(src, i);
    return { time: D.time(src, i), index: i, input: typeof input === "number" ? input : null };
  }

  // The lines a search may take. opts.hops: Hops on, so each hop is a line and an edge keeps only the rows no hop
  // folds. opts.shown(line, row, index): false leaves that row out (the viewer: the rows its filters draw); row is
  // {time, index, input}. By default every row. A line with no row left, or that is a failure, is no line.
  // Returns {type: node id -> type, out: node id -> [line], lines: id -> line}, each line
  // {id, from, to, hop, src (the map's edge or hop), occ: [{time, index, input}]} with its rows earliest first.
  // With Hops on, via: Account id -> the hop lines labelled with it, the moves an Account picked as the start makes
  // by its logons (with Hops off it makes them by their Account -> Host edges, which a hop folds).
  function graph(map, opts) {
    opts = opts || {};
    var g = { type: Object.create(null), out: Object.create(null), lines: Object.create(null), rows: Object.create(null), via: Object.create(null) };
    (map.nodes || []).forEach(function (n) { g.type[n.id] = n.type; });
    var folded = opts.hops ? folds(map) : null;
    var add = function (src, hop, skip) {
      if (NO_MOVE[src.result] || NO_MOVE_KIND[src.kind]) return;
      var occ = [];
      for (var i = 0, n = D.count(src); i < n; i++) {
        if (skip && skip[i]) continue;
        var o = row(src, i);
        if (opts.shown && !opts.shown(src, o, i)) continue;
        occ.push(o);
      }
      if (!occ.length) return;
      occ.sort(function (a, b) { return a.time < b.time ? -1 : a.time > b.time ? 1 : a.index - b.index; });
      var line = { id: src.id, from: src.from, to: src.to, hop: hop, src: src, occ: occ };
      g.lines[src.id] = line;
      (g.out[src.from] = g.out[src.from] || []).push(line);
      if (hop && src.account) (g.via[src.account] = g.via[src.account] || []).push(line);
    };
    (map.edges || []).forEach(function (e) { add(e, false, folded && folded[e.id]); });
    if (opts.hops) (map.hops || []).forEach(function (h) { add(h, true, null); });
    return g;
  }

  // A card's rows out, by the input that drew each, so the row a search came in by is found at once (built lazily).
  function rowsOut(g, acc) {
    if (g.rows[acc]) return g.rows[acc];
    var by = Object.create(null);
    (g.out[acc] || []).forEach(function (m) {
      m.occ.forEach(function (p) { if (p.input !== null) (by[p.input] = by[p.input] || []).push({ line: m, occ: p }); });
    });
    return (g.rows[acc] = by);
  }
  // The same input's rows out of a card: the rows the input that came in drew. Never a row of another input, even one
  // at the same time citing the same evidence (two timeline rows may cite one log record).
  function sameRow(g, acc, o) {
    return o.input === null ? [] : rowsOut(g, acc)[o.input] || [];
  }
  function firstAtOrAfter(occ, t) {
    var lo = 0, hi = occ.length;
    while (lo < hi) { var mid = (lo + hi) >> 1; if (occ[mid].time < t) lo = mid + 1; else hi = mid; }
    return lo;
  }
  function part(l, o) { return { line: l.id, index: o.index, time: o.time }; }

  // Every move out of card u, arriving there at t: emit(to, time, 1, parts). A move is one input's: one line, or into
  // an Account and on by the same input (two lines, or more if it runs through Accounts again), and counts as one
  // step either way, as its hop line does with Hops on. untimed: any row, whatever its time. every: each row of a
  // plain line, not only its first at or after t. start: u is the search's start (an Account start also leaves by
  // the hop lines labelled with it). A hop line also reaches its Account, at its time, on its move: the Account its
  // logon's first half reached with Hops off.
  function moves(g, u, t, untimed, every, emit, start, since) {
    var plain = function (l) {
      // A later row arrives no earlier. But where the input that drew a row goes on from l.to (through an Account, or
      // a sign-in's App on to its tenant), a later row may go on in fewer moves, so those rows count too.
      var acc = l.hop ? l.src.account : null, first = true;
      for (var k = firstAtOrAfter(l.occ, untimed ? since || "" : t); k < l.occ.length; k++) {
        var o = l.occ[k], ps = [part(l, o)], more = sameRow(g, l.to, o).length > 0;
        if (!first && !every && !more) continue;
        first = false;
        emit(l.to, o.time, 1, ps);
        if (acc && g.type[acc]) emit(acc, o.time, 1, ps);
        if (more) onward(g, l.to, o, ps, emit, 0, since);
        if (!every && !goesOn(g, l)) break;
      }
    };
    (g.out[u] || []).forEach(plain);
    if (start && g.type[u] === "Account") (g.via[u] || []).forEach(plain);
  }
  // whether some row of line l goes on from l.to by its input (worked out once per line)
  function goesOn(g, l) {
    if (l.on === undefined) l.on = l.occ.some(function (o) { return sameRow(g, l.to, o).length > 0; });
    return l.on;
  }
  // The rest of a move: from card n, reached by occurrence o, every line out of n that the same input drew, and on
  // from where those lead, so all an input drew is one move (a logon through its Account; a sign-in's IP -> Account
  // -> App -> its tenant). depth bounds a cycle (a host to itself through its Account). since applies to every row,
  // including when time order is ignored.
  function onward(g, n, o, ps, emit, depth, since) {
    if (depth > 4) return;
    sameRow(g, n, o).forEach(function (x) {
      if (since && x.occ.time < since) return;
      var next = ps.concat([part(x.line, x.occ)]);
      emit(x.line.to, x.occ.time, 1, next);
      onward(g, x.line.to, x.occ, next, emit, depth + 1, since);
    });
  }

  // A small binary heap of labels, earliest first, then fewest moves, then first made: the tie-break the header
  // states (the route whose lines come first in the graph).
  function before(a, b) { return a.time !== b.time ? a.time < b.time : a.hops !== b.hops ? a.hops < b.hops : a.seq < b.seq; }
  function Heap() { this.a = []; }
  Heap.prototype.push = function (x) {
    var a = this.a; a.push(x);
    for (var i = a.length - 1; i > 0;) { var p = (i - 1) >> 1; if (!before(a[i], a[p])) break; var s = a[i]; a[i] = a[p]; a[p] = s; i = p; }
  };
  Heap.prototype.pop = function () {
    var a = this.a, top = a[0], last = a.pop();
    if (a.length) {
      a[0] = last;
      for (var i = 0; ;) {
        var l = 2 * i + 1, r = l + 1, m = i;
        if (l < a.length && before(a[l], a[m])) m = l;
        if (r < a.length && before(a[r], a[m])) m = r;
        if (m === i) break;
        var s = a[i]; a[i] = a[m]; a[m] = s; i = m;
      }
    }
    return top;
  };

  // The forward search from start. Returns {start, untimed, graph, best: node -> its first label}, a label being
  // {node, time, hops (its steps), prev, via (the parts of the move that reached it)}: the card's earliest arrival, and the
  // fewest steps at that time (a step is one input's move: see moves). opts.untimed: time order ignored, so fewest steps only.
  function reach(g, start, opts) {
    var untimed = !!(opts && opts.untimed), heap = new Heap(), seq = 0, minHops = Object.create(null), best = Object.create(null);
    heap.push({ node: start, time: opts && opts.since || "", hops: 0, prev: null, via: null, seq: seq++ });
    while (heap.a.length) {
      var L = heap.pop();
      if (has(minHops, L.node) && L.hops >= minHops[L.node]) continue; // as early, in no fewer steps: nothing new
      minHops[L.node] = L.hops;
      if (!best[L.node]) best[L.node] = L;
      if (g.type[L.node] === "Account" && L.node !== start) continue; // passed through on its row only (moves)
      var near = Object.create(null);
      moves(g, L.node, L.time, untimed, false, function (to, time, n, parts) {
        var at = untimed ? "" : time, h = L.hops + n, s = near[to];
        if (s && s.time <= at && s.hops <= h) return; // this expansion has a move there already, as good
        near[to] = { time: at, hops: h };
        heap.push({ node: to, time: at, hops: h, prev: L, via: parts, seq: seq++ });
      }, L.node === start, opts && opts.since);
    }
    return { start: start, untimed: untimed, graph: g, best: best };
  }

  // the parts as steps: each line with its row, time and ends; back marks a step earlier than the one before it
  function steps(g, parts) {
    var out = [], prev = null;
    parts.forEach(function (p) {
      var l = g.lines[p.line];
      out.push({ line: p.line, index: p.index, time: p.time, from: l.from, to: l.to, hop: l.hop, back: prev !== null && p.time < prev });
      prev = p.time;
    });
    return out;
  }

  // The route reach() found to target: {start, target, arrival, hops, steps}, or null when it found none (or the
  // target is the start).
  function route(r, target) {
    var L = r.best[target];
    if (!L || target === r.start) return null;
    var parts = [];
    for (var x = L; x && x.via; x = x.prev) parts = x.via.concat(parts);
    var st = steps(r.graph, parts);
    return { start: r.start, target: target, arrival: st[st.length - 1].time, hops: L.hops, steps: st };
  }
  function find(g, start, target, opts) { return route(reach(g, start, opts), target); }

  // Every card reached, but the start: {node, time, hops (steps)}, earliest first (then fewest steps, then id).
  function reachable(r) {
    return Object.keys(r.best).filter(function (n) { return n !== r.start; }).map(function (n) {
      return { node: n, time: r.best[n].time, hops: r.best[n].hops };
    }).sort(function (a, b) { return a.time < b.time ? -1 : a.time > b.time ? 1 : a.hops - b.hops || (a.node < b.node ? -1 : a.node > b.node ? 1 : 0); });
  }

  // How many lines each card is from target, following the map's lines forward, whatever their time, result or
  // filters: { node: lines }. The panel's "closest" reads it, so a failed try still counts as getting near.
  function toward(map, target, hops) {
    var into = Object.create(null), dist = Object.create(null), queue = [target];
    var add = function (l) { if (!NO_MOVE_KIND[l.kind]) (into[l.to] = into[l.to] || []).push(l.from); };
    (map.edges || []).forEach(add);
    if (hops) (map.hops || []).forEach(add);
    dist[target] = 0;
    for (var i = 0; i < queue.length; i++) {
      (into[queue[i]] || []).forEach(function (f) { if (!has(dist, f)) { dist[f] = dist[queue[i]] + 1; queue.push(f); } });
    }
    return dist;
  }

  // The moves into target from every card the search reached (at its earliest arrival), each with the route to it:
  // other ways into the target the search could take, earliest first, the answer's own left out.
  function into(r, target, answer) {
    var out = [], g = r.graph, mine = answer ? JSON.stringify(answer.steps.slice(-1)[0]) : null, seen = Object.create(null);
    Object.keys(r.best).forEach(function (u) {
      if (u === target || (g.type[u] === "Account" && u !== r.start)) return;
      var head = u === r.start ? [] : route(r, u).steps, L = r.best[u];
      moves(g, u, L.time, false, true, function (to, time, n, parts) {
        if (to !== target) return;
        var st = steps(g, parts), key = JSON.stringify(st.map(function (s) { return [s.line, s.index]; }));
        if (seen[key] || (mine && JSON.stringify(st[st.length - 1]) === mine)) return;
        seen[key] = true;
        out.push({ from: u, time: time, hops: L.hops + 1, steps: st, before: head });
      }, u === r.start);
    });
    return out.sort(function (a, b) { return a.time < b.time ? -1 : a.time > b.time ? 1 : a.hops - b.hops; });
  }

  // The whole answer the panel shows, for start -> target through the rows opts.shown keeps (opts.hops: Hops on):
  //   status "found": route, through what the map shows; into, the other ways in after it.
  //   status "hidden": no route through what the map shows, but one through rows it hides; hidden, its steps' indexes
  //     the map hides. The viewer offers to show them, and never draws this route until asked.
  //   status "untimed": a route only if time order is ignored (its steps marked back where they go back in time), shown
  //     or hidden (hidden as above). Offered, never drawn until asked.
  //   status "none": nothing, even ignoring time. closest: the cards the search reached (or the start) fewest lines
  //     from the target, {nodes, hops}, or null when none leads there at all.
  //   status "same": the start is the target.
  // reach: the search through what the map shows, in time order, for every status (how far it got).
  function query(map, start, target, opts) {
    opts = opts || {};
    // The start moment is a boundary, never a hidden row the panel may offer to reveal. Apply it to fallback
    // searches too, including those ignoring the order between moves.
    var after = function (l, o) { return !opts.since || o.time >= opts.since; };
    var shown = graph(map, { hops: opts.hops, shown: function (l, o, i) { return after(l, o) && (!opts.shown || opts.shown(l, o, i)); } }), r = reach(shown, start, { since: opts.since });
    var out = { status: "none", start: start, target: target, route: null, hidden: [], into: [], reach: r, closest: null };
    if (start === target) { out.status = "same"; return out; }
    var hiddenSteps = function (rt) {
      if (!opts.shown) return [];
      var list = [];
      rt.steps.forEach(function (s, i) {
        var src = shown.lines[s.line] ? shown.lines[s.line].src : null;
        if (!src || !opts.shown(src, row(src, s.index), s.index)) list.push(i);
      });
      return list;
    };
    var found = route(r, target);
    if (found) { out.status = "found"; out.route = found; out.into = into(r, target, found); return out; }
    var whole = opts.shown ? graph(map, { hops: opts.hops, shown: after }) : shown;
    var tries = [[whole, false, "hidden"], [shown, true, "untimed"], [whole, true, "untimed"]];
    for (var i = 0; i < tries.length; i++) {
      if (tries[i][0] === shown && !tries[i][1]) continue;
      var rt = find(tries[i][0], start, target, { untimed: tries[i][1] });
      if (rt) {
        if (rt.steps.length && tries[i][1]) rt.arrival = null; // no arrival time to speak of when time is ignored
        out.status = tries[i][2]; out.route = rt; out.hidden = hiddenSteps(rt);
        return out;
      }
    }
    var dist = toward(map, target, opts.hops), near = null;
    [start].concat(Object.keys(r.best)).forEach(function (n) {
      if (!has(dist, n) || n === target) return;
      if (!near || dist[n] < near.hops) near = { nodes: [n], hops: dist[n] };
      else if (dist[n] === near.hops && near.nodes.indexOf(n) < 0) near.nodes.push(n);
    });
    out.closest = near;
    return out;
  }

  // The contact lines into a route's first Host, up to the moment the route leaves it (or arrives, when it ends
  // there): {host, by, list: [{edge, from, first, count, rows (occurrence indexes)}]}, earliest first; null when the
  // route touches no Host. opts.shown and opts.since as for graph() and query(). They are no part of the route.
  function contacts(map, rt, opts) {
    opts = opts || {};
    var type = Object.create(null), host = null, by = null;
    (map.nodes || []).forEach(function (n) { type[n.id] = n.type; });
    rt.steps.forEach(function (s) {
      if (host === null && type[s.from] === "Host") host = s.from;
      if (host === null && type[s.to] === "Host") host = s.to;
      if (host !== null && s.from === host && by === null) by = s.time;
    });
    if (host === null) return null;
    if (by === null) by = rt.steps[rt.steps.length - 1].time;
    return { host: host, by: by, list: contactLines(map, function (e) { return e.to === host; }, opts, by) };
  }
  // The contact lines that pass `mine`, each with the rows opts.shown keeps from opts.since up to `by` (null: no
  // end): [{edge, from, to, first, count, rows (occurrence indexes)}], earliest first.
  function contactLines(map, mine, opts, by) {
    var list = [];
    (map.edges || []).forEach(function (e) {
      if (e.kind !== "contact" || !mine(e)) return;
      var rows = [], first = null;
      for (var i = 0, n = D.count(e); i < n; i++) {
        var o = row(e, i);
        if ((by !== null && o.time > by) || (opts.since && o.time < opts.since) || (opts.shown && !opts.shown(e, o, i))) continue;
        rows.push(i);
        if (first === null || o.time < first) first = o.time;
      }
      if (rows.length) list.push({ edge: e.id, from: e.from, to: e.to, first: first, count: rows.length, rows: rows });
    });
    return list.sort(function (a, b) { return a.first < b.first ? -1 : a.first > b.first ? 1 : a.edge < b.edge ? -1 : 1; });
  }
  // What a card only made contact with (#183): the contact lines out of start, as contactLines lists them. They are
  // no moves, and nothing is searched on from the Hosts they end at: a logon that leaves one later is not joined to
  // the contact, since contact is no proof of access. The panels say them beside an answer, never as part of one.
  function contacted(map, start, opts) {
    return contactLines(map, function (e) { return e.from === start; }, opts || {}, null);
  }

  var api = { graph: graph, reach: reach, route: route, find: find, reachable: reachable, toward: toward, into: into, query: query, contacts: contacts, contacted: contacted };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  return api;
})();
