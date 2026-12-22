// The viewer's time-range logic, kept pure so it can be tested outside the browser:
// under node. The builder inlines this file into casemap.html.
//
// Times are casemap/1 UTC strings, "yyyy-MM-dd HH:mm:ss". That form sorts as text in time order, so
// nothing here parses a date or touches a time zone, and every time shown is the one the map wrote.
var CaseMapTime = (function () {
  "use strict";

  // Every distinct time in the map, earliest first: each edge occurrence's, each listed row's (a timeline row
  // drawn as no edge, map.rows), each skipped row's that is a time (map.skipped_rows), and the First Seen of each
  // finding none of whose Supporting Events is a timeline row, or that is no step (story.excluded). So the full span
  // holds everything the Activity list can show, even a row or finding after the last connection, and each can still
  // be selected (#35).
  var TIME = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/;
  function times(map) {
    var seen = Object.create(null); // keyed by case-written text: no prototype to find "constructor" on
    map.edges.forEach(function (e) {
      e.occurrences.forEach(function (o) { seen[o.time] = true; });
    });
    (map.rows || []).forEach(function (r) { seen[r.time] = true; });
    (map.skipped_rows || []).forEach(function (r) { if (TIME.test(r.time)) seen[r.time] = true; });
    ((map.story && map.story.steps) || []).forEach(function (s) {
      var onRow = (s.events || []).some(function (ev) { return (ev.rows || []).length > 0; });
      if (!onRow && TIME.test(s.first_seen)) seen[s.first_seen] = true;
    });
    // a finding that is no step of the walk-through (no Supporting Events, a duplicate id...): listed all the same
    ((map.story && map.story.excluded) || []).forEach(function (s) { if (TIME.test(s.first_seen)) seen[s.first_seen] = true; });
    return Object.keys(seen).sort();
  }

  // An edge as seen through the range [from, to], both ends included: null when no occurrence falls
  // inside, else its count, first and last within the range, and the indexes of the citations behind
  // those occurrences (sorted, each once), and occ: the indexes of the occurrences it took in, in order. Whether a
  // row is shown is membership in occ, never its time and citations (a row of another phase can sit between two
  // shown rows and share their citation). skip (optional): occurrence indexes to leave out, { index: true }, as
  // foldedOccurrences gives them for one edge: with the hops toggle on, the rows a hop draws instead. phase
  // (optional): the phase filter (#55), only the rows of that phase (occurrence.phase, as the timeline wrote it), so an
  // Environment edge, whose rows name none, shows nothing while a phase is chosen.
  function edgeInRange(edge, from, to, skip, phase) {
    var count = 0, first = null, last = null, cited = Object.create(null), took = [];
    edge.occurrences.forEach(function (o, i) {
      if (!shows(o, i, from, to, skip, phase)) return;
      count += 1; took.push(i);
      if (first === null || o.time < first) first = o.time;
      if (last === null || o.time > last) last = o.time;
      o.cites.forEach(function (c) { cited[c] = true; });
    });
    if (count === 0) return null;
    var cites = Object.keys(cited).map(Number).sort(function (a, b) { return a - b; });
    return { count: count, first: first, last: last, cites: cites, occ: took };
  }

  // whether one occurrence (index i) shows: in [from, to], not skipped, and of the phase when one is chosen
  function shows(o, i, from, to, skip, phase) {
    return o.time >= from && o.time <= to && !(skip && skip[i]) && (!phase || o.phase === phase);
  }

  // The multi-phase rule (#55, casemap/phases.py line_phase): the phase a Story line is drawn in is its earliest shown
  // row's (the occurrences are in time order, then first citation), passing over rows that name none; null when no
  // shown row names one (an Environment line, or a timeline with no Phase column). Arguments as edgeInRange.
  function linePhase(edge, from, to, skip, phase) {
    var at = linePhaseAt(edge, from, to, skip, phase);
    return at ? at.phase : null;
  }
  // the same, with that row's time ({phase, time}, or null), so a line drawn for several edges (a collapsed group's)
  // takes the earliest of theirs
  function linePhaseAt(edge, from, to, skip, phase) {
    var occs = edge.occurrences;
    for (var i = 0; i < occs.length; i++) {
      if (occs[i].phase && shows(occs[i], i, from, to, skip, phase)) return { phase: occs[i].phase, time: occs[i].time };
    }
    return null;
  }
  // every phase the line's shown rows name, each once, in the map's phase order (rank: { name: place })
  function linePhases(edge, from, to, skip, phase, rank) {
    var seen = Object.create(null), out = [];
    edge.occurrences.forEach(function (o, i) {
      if (o.phase && !seen[o.phase] && shows(o, i, from, to, skip, phase)) { seen[o.phase] = true; out.push(o.phase); }
    });
    var place = function (p) { return Object.prototype.hasOwnProperty.call(rank || {}, p) ? rank[p] : 0; };
    return out.sort(function (a, b) { return place(a) - place(b); });
  }

  // The indexes of an edge's occurrences in [from, to], in the edge's order, leaving out skip's (as edgeInRange):
  // one per row the edge shows, so a list of rows (the viewer's activity) matches the edge's count exactly.
  function occurrencesInRange(edge, from, to, skip, phase) {
    var out = [];
    edge.occurrences.forEach(function (o, i) { if (shows(o, i, from, to, skip, phase)) out.push(i); });
    return out;
  }

  // Which edge occurrences the map's hops fold, exactly as the builder recorded them (each hop occurrence's
  // folds: its row's occurrence index on each of the hop's two edges): { edge id: { occurrence index: true } }.
  // With hops on, an edge shows only its other occurrences; one whose every occurrence is folded is drawn as its
  // hops alone. A row no hop represents (a host's logon to itself through an Account that another host's logon
  // also reaches) stays on the shared edge.
  function foldedOccurrences(map) {
    var out = {}; // keyed by edge id, which the builder makes (e1, e2...), never case-written text
    (map.hops || []).forEach(function (h) {
      h.occurrences.forEach(function (o) {
        (o.folds || []).forEach(function (i, k) { var id = h.edges[k]; if (id != null) (out[id] = out[id] || {})[i] = true; });
      });
    });
    return out;
  }
  // is every occurrence of the edge in skip?
  function allFolded(edge, skip) {
    return !!skip && edge.occurrences.length > 0 && edge.occurrences.every(function (o, i) { return skip[i]; });
  }

  // The whole map through the range. edges: id -> edgeInRange result, for visible edges only.
  // hidden: ids of edges with nothing in range. idle: ids of nodes that have edges, none of them
  // visible (the viewer dims these). Nodes that never had an edge are in neither list.
  function filter(map, from, to) {
    var edges = {}, hidden = [], hasEdge = {}, hasVisible = {};
    map.edges.forEach(function (e) {
      hasEdge[e.from] = hasEdge[e.to] = true;
      var v = edgeInRange(e, from, to);
      if (v) {
        edges[e.id] = v;
        hasVisible[e.from] = hasVisible[e.to] = true;
      } else {
        hidden.push(e.id);
      }
    });
    var idle = map.nodes.filter(function (n) { return hasEdge[n.id] && !hasVisible[n.id]; })
      .map(function (n) { return n.id; });
    return { edges: edges, hidden: hidden, idle: idle };
  }

  // A citation's key: the same row or record, whichever edge cites it.
  function citeKey(c) { return c.file + "\u0000" + c.row; }

  // Does this edge, seen through the range, share a row or record with these citation keys? Only its
  // in-range citations count (view: its edgeInRange result, or null when nothing is in range).
  function sharesRecord(edge, view, keys) {
    if (!view) return false;
    return view.cites.some(function (i) { return keys[citeKey(edge.citations[i])]; });
  }

  // Filter on an IP, through the range [from, to]: the ids of the IP's own edges that show, and of
  // every Account -> App edge that shows and shares an in-range row or record with them. An edge
  // shows when it has something in range and, unless showFailures, isn't a failure. So a highlight
  // never rests on a record that is out of range or hidden. folded (optional, foldedOccurrences): with hops on,
  // the occurrences hops draw instead are left out, so an edge lights only by the rows it still shows (its
  // hops light by hopHighlight). phase (optional): the phase filter, so only the rows it takes in light (#55).
  // ipLight gives both at once.
  function ipHighlight(map, ipId, from, to, showFailures, folded, phase) {
    return ipLight(map, ipId, from, to, showFailures, folded, phase).edges;
  }
  // The IP filter's whole result, one structure for everything that reads it (the lines, the cards, the panel's
  // words and counts): {edges, hops}, the edge ids ipHighlight describes and, while hops are on (folded given),
  // the hop ids hopHighlight gives. A lit hop's in-range rows count as the IP's own rows, so an Account -> App
  // edge sharing a record with a logon drawn as a hop still lights.
  function ipLight(map, ipId, from, to, showFailures, folded, phase) {
    var hops = folded ? hopHighlight(map, ipId, from, to, showFailures, phase) : [];
    var types = Object.create(null);
    map.nodes.forEach(function (n) { types[n.id] = n.type; });
    var views = Object.create(null);
    var shows = function (e) {
      if (!(e.id in views)) views[e.id] = edgeInRange(e, from, to, folded ? folded[e.id] : null, phase);
      return views[e.id] !== null && (showFailures || e.result !== "failure");
    };
    var keys = Object.create(null), out = [], hopById = Object.create(null);
    (map.hops || []).forEach(function (h) { hopById[h.id] = h; });
    hops.forEach(function (id) {
      var h = hopById[id];
      edgeInRange(h, from, to, null, phase).cites.forEach(function (i) { keys[citeKey(h.citations[i])] = true; });
    });
    map.edges.forEach(function (e) {
      if (e.from !== ipId || !shows(e)) return;
      out.push(e.id);
      views[e.id].cites.forEach(function (i) { keys[citeKey(e.citations[i])] = true; });
    });
    map.edges.forEach(function (e) {
      if (types[e.from] === "Account" && types[e.to] === "App" && shows(e) && sharesRecord(e, views[e.id], keys)) {
        out.push(e.id);
      }
    });
    return { edges: out, hops: hops };
  }

  // The same filter for hops (map.hops, drawn when the hops toggle is on): the ids of the hops from the IP that
  // show by the same rule as an edge, so a logon from the IP lights as its hop line when its two edges are
  // folded into one. A hop carries occurrences and citations like an edge, so edgeInRange reads it.
  function hopHighlight(map, ipId, from, to, showFailures, phase) {
    return (map.hops || []).filter(function (h) {
      return h.from === ipId && (showFailures || h.result !== "failure") && edgeInRange(h, from, to, null, phase) !== null;
    }).map(function (h) { return h.id; });
  }

  // The lines a selection of edges lights, exact to the row: a story step, a hop's two edges once Hops is off,
  // one edge picked on the map or in a panel. ids: the selected edge ids. refs (optional): the occurrences the
  // selection is about, [{edge, index}], as a story step names them. folded: foldedOccurrences(map) while hops are
  // on, else null (every selected edge is its own line, and no hop lights).
  // Returns {edges, hops}: the selected edges whose own line still carries a selected row, and the hops to light.
  //   With refs: a hop lights when one of its occurrences folds a referenced occurrence. A row is in one hop at
  //   most, so the Source -> Account edge two logons share never brings in the other logon's hop. An edge's own
  //   line lights when a referenced occurrence on it is not folded. The range isn't applied: as for edges, the
  //   step's status and the filters decide what shows, and a hidden step still rings its cards.
  //   Without refs: the selected rows are the edges' rows in [from, to] (and of phase, the phase filter, when one is
  //   chosen: the rows the filters took in). A hop lights when it folds one of them;
  //   an edge's own line lights while it has a row no hop folds (the line buildView draws).
  function selectionLines(map, ids, refs, from, to, folded, phase) {
    var sel = Object.create(null), picked = Object.create(null);
    ids.forEach(function (id) { sel[id] = true; });
    if (!folded) return { edges: ids.slice(), hops: [] };
    if (refs) refs.forEach(function (r) { if (sel[r.edge]) picked[r.edge + "\u0000" + r.index] = true; });
    var byId = Object.create(null);
    map.edges.forEach(function (e) { byId[e.id] = e; });
    var edges = ids.filter(function (id) {
      var e = byId[id]; if (!e) return false;
      var skip = folded[id];
      if (!refs) return !allFolded(e, skip);
      return refs.some(function (r) { return r.edge === id && e.occurrences[r.index] && !(skip && skip[r.index]); });
    });
    var hops = (map.hops || []).filter(function (h) {
      return h.occurrences.some(function (o, j) {
        if (!refs && !shows(o, j, from, to, null, phase)) return false;
        return (o.folds || []).some(function (i, k) {
          var id = h.edges[k];
          return refs ? !!picked[id + "\u0000" + i] : !!sel[id];
        });
      });
    }).map(function (h) { return h.id; });
    return { edges: edges, hops: hops };
  }

  return { times: times, edgeInRange: edgeInRange, linePhase: linePhase, linePhaseAt: linePhaseAt, linePhases: linePhases, filter: filter, sharesRecord: sharesRecord,
           ipHighlight: ipHighlight, ipLight: ipLight, hopHighlight: hopHighlight, occurrencesInRange: occurrencesInRange,
           foldedOccurrences: foldedOccurrences, allFolded: allFolded, selectionLines: selectionLines };
})();

if (typeof module === "object" && module.exports) module.exports = CaseMapTime;
