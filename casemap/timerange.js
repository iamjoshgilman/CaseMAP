// The viewer's time-range logic, kept pure so it can be tested outside the browser:
// under node. The builder inlines this file into casemap.html.
//
// A line's occurrences and citations are read through CaseMapData (data.js), a value at a time, so the same code
// reads a casemap/2 map's packed lines and a casemap/1 map's objects.
//
// Times are casemap/1 UTC strings, "yyyy-MM-dd HH:mm:ss". That form sorts as text in time order, so
// nothing here touches a time zone, and every time shown is the one the map wrote. Only a length (lasting) and a bar
// on a shared scale (bars) read one as a number.
var CaseMapTime = (function () {
  "use strict";
  var D = typeof CaseMapData !== "undefined" ? CaseMapData : require("./data.js");

  // Every distinct time in the map, earliest first: each edge occurrence's, each listed row's (a timeline row
  // that is no connection, map.rows), each skipped row's that is a time (map.skipped_rows), and the First Seen of each
  // finding none of whose Supporting Events is a timeline row, or that is no step (story.excluded). So the full span
  // holds everything the Activity list can show, even a row or finding after the last connection, and each can still
  // be selected (#35).
  var TIME = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/;
  function times(map) {
    var seen = Object.create(null); // keyed by case-written text: no prototype to find "constructor" on
    map.edges.forEach(function (e) {
      for (var i = 0, n = D.count(e); i < n; i++) seen[D.time(e, i)] = true;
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

  // Where the range starts, as stop indexes {from, to}: the whole span, or, when a few timeline rows are far from the
  // rest (map.case_window.apart, #132), past them, so the page opens on the rest. Nothing is dropped: Full span shows all.
  function opening(times, apart) {
    var all = { from: 0, to: Math.max(times.length - 1, 0) }, from = all.from, to = all.to;
    if (!apart) return all;
    if (apart.before) while (from < times.length && times[from] <= apart.before.last) from += 1;
    if (apart.after) while (to >= 0 && times[to] >= apart.after.first) to -= 1;
    return from <= to ? { from: from, to: to } : all;
  }

  // Where Play stops (#182), as {story, stops: [{at, findings}], skipped}: at is an index into times, findings the ids
  // of the story steps whose moment it is. Play moves through the story's own moments, each step's First Seen in time
  // order, and then to the end of the span, so a case plays in a time a room will sit through however many sign-ins it
  // holds: one stop for each moment of the story, never one for each time. A stop shows everything up to its time.
  // Every step of the story (map.story.steps, the Story panel's list) that has a moment has a stop, wherever the
  // moment falls among the map's times. A step on timeline rows adds no time of its own (times, above), so its First
  // Seen can be none of them: between two, it stops at the one before; before every time, at the first, the step
  // named there with whatever of its lines that time shows; after the last, at the end of the span. A step whose
  // First Seen is blank or no time (the builder writes none; an edited map can) takes its earliest line's time, and
  // with no line either it has no moment: it is left out and named in skipped, never dropped without a word.
  // story: false when no step has a moment. The case then plays every time, as Play always did, when there are at
  // most PLAY_EVERY_TIME of them (a minute at one a second), and has nothing to play when there are more.
  var PLAY_EVERY_TIME = 60;
  function playMoment(s, edges) {
    if (TIME.test(s.first_seen)) return s.first_seen;
    var first = null;
    (s.occurrences || []).forEach(function (o) {
      var e = edges[o.edge], t = e && o.index >= 0 && o.index < D.count(e) ? D.time(e, o.index) : null;
      if (TIME.test(t) && (first === null || t < first)) first = t;
    });
    return first;
  }
  function playStops(map, times) {
    var at = Object.create(null), last = times.length - 1, skipped = [], edges = Object.create(null), moments = [];
    map.edges.forEach(function (e) { edges[e.id] = e; });
    ((map.story && map.story.steps) || []).forEach(function (s, n) {
      if (!s) return;
      var t = playMoment(s, edges);
      if (t === null || last < 0) skipped.push(s.finding); else moments.push({ t: t, n: n, finding: s.finding });
    });
    moments.sort(function (a, b) { return a.t < b.t ? -1 : a.t > b.t ? 1 : a.n - b.n; });
    moments.forEach(function (m) {
      var lo = 0, hi = last, i = 0; // the last time at or before it; the first time when it is before them all
      while (lo <= hi) { var mid = (lo + hi) >> 1; if (times[mid] <= m.t) { i = mid; lo = mid + 1; } else hi = mid - 1; }
      (at[i] = at[i] || []).push(m.finding);
    });
    var stops = Object.keys(at).map(Number).sort(function (a, b) { return a - b; }).map(function (i) { return { at: i, findings: at[i] }; });
    if (stops.length) {
      if (stops[stops.length - 1].at < last) stops.push({ at: last, findings: [] });
      return { story: true, stops: stops, skipped: skipped };
    }
    if (times.length <= PLAY_EVERY_TIME) stops = times.map(function (t, i) { return { at: i, findings: [] }; });
    return { story: false, stops: stops, skipped: skipped };
  }
  // The first stop after a place in the range (an index into times), or null at the end.
  function nextStop(stops, after) {
    for (var i = 0; i < stops.length; i++) if (stops[i].at > after) return stops[i];
    return null;
  }

  // A time as milliseconds, or null for a day no calendar has.
  function ms(time) {
    if (!TIME.test(time)) return null;
    var iso = time.replace(" ", "T") + ".000Z", n = Date.parse(iso);
    return isNaN(n) || new Date(n).toISOString() !== iso ? null : n;
  }

  // How long it is from one time to another, in the report's words (casemap/spans.py length): "23 hours", "17 months".
  function lasting(first, last) {
    var a = ms(first), b = ms(last), n, word;
    if (a === null || b === null) return "";
    var s = (b - a) / 1000;
    if (s < 120) { n = s; word = "second"; }
    else if (s < 7200) { n = Math.floor(s / 60); word = "minute"; }
    else if (s < 172800) { n = Math.floor(s / 3600); word = "hour"; }
    else if (s < 5184000) { n = Math.floor(s / 86400); word = "day"; }
    else { n = Math.floor(s / 2629800 + 0.5); word = "month"; }
    return n + " " + word + (n === 1 ? "" : "s");
  }

  // Spans on one scale, the earliest first to the latest last: [{first, last} or null] -> [{at, width} in percent, or null].
  function bars(spans) {
    var ends = spans.map(function (s) {
      var a = s ? ms(s.first) : null, b = s ? ms(s.last) : null;
      return a === null || b === null ? null : [a, b];
    });
    var known = ends.filter(Boolean);
    var low = known.reduce(function (m, e) { return Math.min(m, e[0]); }, Infinity);
    var high = known.reduce(function (m, e) { return Math.max(m, e[1]); }, -Infinity), whole = high - low;
    return ends.map(function (e) {
      return !e ? null : whole ? { at: (e[0] - low) / whole * 100, width: (e[1] - e[0]) / whole * 100 } : { at: 0, width: 100 };
    });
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
    var cite = function (c) { cited[c] = true; };
    for (var i = 0, n = D.count(edge); i < n; i++) {
      if (!shows(edge, i, from, to, skip, phase)) continue;
      var t = D.time(edge, i);
      count += 1; took.push(i);
      if (first === null || t < first) first = t;
      if (last === null || t > last) last = t;
      D.eachCite(edge, i, cite);
    }
    if (count === 0) return null;
    var cites = Object.keys(cited).map(Number).sort(function (a, b) { return a - b; });
    return { count: count, first: first, last: last, cites: cites, occ: took };
  }

  // whether a line's occurrence i shows: in [from, to], not skipped, and of the phase when one is chosen
  function shows(line, i, from, to, skip, phase) {
    var t = D.time(line, i);
    return t >= from && t <= to && !(skip && skip[i]) && (!phase || D.phase(line, i) === phase);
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
    for (var i = 0, n = D.count(edge); i < n; i++) {
      var p = D.phase(edge, i);
      if (p && shows(edge, i, from, to, skip, phase)) return { phase: p, time: D.time(edge, i) };
    }
    return null;
  }
  // every phase the line's shown rows name, each once, in the map's phase order (rank: { name: place })
  function linePhases(edge, from, to, skip, phase, rank) {
    var seen = Object.create(null), out = [];
    for (var i = 0, n = D.count(edge); i < n; i++) {
      var p = D.phase(edge, i);
      if (p && !seen[p] && shows(edge, i, from, to, skip, phase)) { seen[p] = true; out.push(p); }
    }
    var place = function (p) { return Object.prototype.hasOwnProperty.call(rank || {}, p) ? rank[p] : 0; };
    return out.sort(function (a, b) { return place(a) - place(b); });
  }

  // The indexes of an edge's occurrences in [from, to], in the edge's order, leaving out skip's (as edgeInRange):
  // one per row the edge shows, so a list of rows (the viewer's activity) matches the edge's count exactly.
  function occurrencesInRange(edge, from, to, skip, phase) {
    var out = [];
    for (var i = 0, n = D.count(edge); i < n; i++) if (shows(edge, i, from, to, skip, phase)) out.push(i);
    return out;
  }

  // The rows of many lines as one list in time order, read a page at a time without sorting them all (#118). lines:
  // [{edge, shown}], shown as occurrencesInRange gives it for that edge or hop; or [{occurrences, shown}], a line whose
  // rows are given as [{time}] and not read from an edge. At the same time the earlier line comes first, then
  // the row's place on its line. stops: the map's times, earliest first. They only say where to look, so the order is
  // right with any, but a page costs no more than a page only when every row's time is one of them.
  // Returns {length, slice(from, to) -> [{line, index}], first(line) -> the place of that line's first row, or -1}.
  // Each line's rows are in time order already, so a page is found by counting, on every line, the rows before a stop.
  function inOrder(lines, stops) {
    var length = 0, runs = lines.map(function (l) {
      var o = l.occurrences, e = l.edge, time = o ? function (i) { return o[i].time; } : function (i) { return D.time(e, i); };
      var at = l.shown, late = function (i, k) { return k > 0 && time(i) < time(at[k - 1]); };
      length += at.length;
      // a map this builder didn't write may have a line out of order (sort keeps rows of one time as they were)
      return { time: time, at: at.some(late) ? at.slice().sort(function (a, b) { var x = time(a), y = time(b); return x < y ? -1 : x > y ? 1 : a - b; }) : at };
    });
    // how many of a line's rows are before time t, or with upTo at it too
    function before(run, t, upTo) {
      var lo = 0, hi = run.at.length;
      while (lo < hi) {
        var mid = (lo + hi) >> 1, x = run.time(run.at[mid]);
        if (x < t || (upTo && x === t)) lo = mid + 1; else hi = mid;
      }
      return lo;
    }
    function count(t, upTo) { return runs.reduce(function (n, run) { return n + before(run, t, upTo); }, 0); }
    // the first stop the test holds for (it holds for every later one too), or stops.length
    function firstStop(test) {
      var lo = 0, hi = stops.length;
      while (lo < hi) { var mid = (lo + hi) >> 1; if (test(stops[mid])) hi = mid; else lo = mid + 1; }
      return lo;
    }
    // of the rows at time t, in order, the ones from place `from` to `to`: counted past line by line, never gathered, as
    // a case whose times are rounded can have most of its rows at one time
    function tie(out, t, from, to) {
      for (var k = 0; k < runs.length && to > 0; k++) {
        var i = before(runs[k], t), n = before(runs[k], t, true) - i;
        for (var j = Math.max(from, 0); j < Math.min(n, to); j++) out.push({ line: k, index: runs[k].at[i + j] });
        from -= n; to -= n;
      }
    }
    function slice(from, to) {
      from = Math.max(from, 0); to = Math.min(to, length);
      if (from >= to) return [];
      // the page starts in the rows at stop a, or first of all, and ends in those at stop b: only the rows between the
      // two, fewer than a page, are gathered and sorted
      var a = from ? firstStop(function (t) { return count(t) > from; }) - 1 : -1;
      var b = firstStop(function (t) { return count(t, true) >= to; });
      var out = [], near = [], at = a < 0 ? 0 : count(stops[a]);
      if (a >= 0) tie(out, stops[a], from - at, to - at);
      if (b === a) return out;
      at = 0; // the place of the first row between them
      runs.forEach(function (run, k) {
        var i = a < 0 ? 0 : before(run, stops[a], true), end = b < stops.length ? before(run, stops[b]) : run.at.length;
        at += i;
        for (; i < end; i++) near.push({ line: k, index: run.at[i], time: run.time(run.at[i]) });
      });
      near.sort(function (x, y) { return x.time < y.time ? -1 : x.time > y.time ? 1 : x.line - y.line; });
      near.slice(Math.max(from - at, 0), to - at).forEach(function (x) { out.push({ line: x.line, index: x.index }); });
      if (b < stops.length) tie(out, stops[b], from - at - near.length, to - at - near.length);
      return out;
    }
    function first(line) {
      var run = runs[line];
      if (!run || !run.at.length) return -1;
      var t = run.time(run.at[0]);
      return runs.reduce(function (n, other, k) { return k === line ? n : n + before(other, t, k < line); }, 0);
    }
    return { length: length, slice: slice, first: first };
  }

  // Which edge occurrences the map's hops fold, exactly as the builder recorded them (each hop occurrence's
  // folds: its row's occurrence index on each of the hop's two edges): { edge id: { occurrence index: true } }.
  // With hops on, an edge shows only its other occurrences; one whose every occurrence is folded is drawn as its
  // hops alone. A row no hop represents (a host's logon to itself through an Account that another host's logon
  // also reaches) stays on the shared edge.
  function foldedOccurrences(map) {
    var out = {}; // keyed by edge id, which the builder makes (e1, e2...), never case-written text
    (map.hops || []).forEach(function (h) {
      for (var j = 0, n = D.count(h); j < n; j++) {
        (D.folds(h, j) || []).forEach(function (i, k) { var id = h.edges[k]; if (id != null) (out[id] = out[id] || {})[i] = true; });
      }
    });
    return out;
  }
  // is every occurrence of the edge in skip?
  function allFolded(edge, skip) {
    var n = D.count(edge);
    if (!skip || !n) return false;
    for (var i = 0; i < n; i++) if (!skip[i]) return false;
    return true;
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

  // The key of a line's citation k: the same row or record, whichever edge cites it.
  function citeKey(line, k) { return D.citeFile(line, k) + "\u0000" + D.citeRow(line, k); }

  // Does this edge, seen through the range, share a row or record with these citation keys? Only its
  // in-range citations count (view: its edgeInRange result, or null when nothing is in range).
  function sharesRecord(edge, view, keys) {
    if (!view) return false;
    return view.cites.some(function (i) { return keys[citeKey(edge, i)]; });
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
      edgeInRange(h, from, to, null, phase).cites.forEach(function (i) { keys[citeKey(h, i)] = true; });
    });
    map.edges.forEach(function (e) {
      if (e.from !== ipId || !shows(e)) return;
      out.push(e.id);
      views[e.id].cites.forEach(function (i) { keys[citeKey(e, i)] = true; });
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
      return refs.some(function (r) { return r.edge === id && D.has(e, r.index) && !(skip && skip[r.index]); });
    });
    var folds = function (h) {
      return function (i, k) {
        var id = h.edges[k];
        return refs ? !!picked[id + "\u0000" + i] : !!sel[id];
      };
    };
    var hops = (map.hops || []).filter(function (h) {
      for (var j = 0, n = D.count(h); j < n; j++) {
        if (!refs && !shows(h, j, from, to, null, phase)) continue;
        if ((D.folds(h, j) || []).some(folds(h))) return true;
      }
      return false;
    }).map(function (h) { return h.id; });
    return { edges: edges, hops: hops };
  }

  return { times: times, opening: opening, playStops: playStops, nextStop: nextStop, PLAY_EVERY_TIME: PLAY_EVERY_TIME, lasting: lasting, bars: bars, edgeInRange: edgeInRange, linePhase: linePhase, linePhaseAt: linePhaseAt, linePhases: linePhases, filter: filter, sharesRecord: sharesRecord,
           ipHighlight: ipHighlight, ipLight: ipLight, hopHighlight: hopHighlight, occurrencesInRange: occurrencesInRange, inOrder: inOrder,
           foldedOccurrences: foldedOccurrences, allFolded: allFolded, selectionLines: selectionLines };
})();

if (typeof module === "object" && module.exports) module.exports = CaseMapTime;
