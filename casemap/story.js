// The story walk-through's logic, kept pure so it can be tested outside the browser:
// under node. The builder inlines this file into casemap.html.
//
// A step (casemap/1 story.steps[i]) names edge occurrences: {edge, index}. Under the viewer's filters an
// occurrence is shown when its edge has a view (the filters didn't hide the edge) and the view took it in: its
// index is in the view's occ (CaseMapTime.edgeInRange). Never inferred from the view's span and citations: a row
// the phase filter left out can sit between two shown rows and share their citation. Anything else is hidden, and
// the walk-through says why and offers to reveal it rather than showing nothing.
var CaseMapStory = (function () {
  "use strict";
  // a line's occurrences are read a value at a time (data.js), whichever format the map is in
  var D = typeof CaseMapData !== "undefined" ? CaseMapData : require("./data.js");

  // Is occurrence `index` of an edge shown through `view` (the edge as the filters see it, or null)? Membership in
  // the rows the view took in, nothing else.
  function occurrenceShown(index, view) {
    return !!view && view.occ.indexOf(index) >= 0;
  }

  // Every reason an occurrence is hidden, so one Reveal can undo them all, in the order it undoes them:
  // "failures" (a failed line while the failures toggle is off), "time" (outside the time range [from, to]),
  // "phase" (more.phase chosen and the row is of another, or of none), "story-only" (an Environment line while
  // Story only is on) and "focus" (more.focus names cards and the line touches none of them; a hop counts as its
  // Account's). ["filter"] when none applies: some other filter hid it, and Reveal can't say which. occ: the
  // occurrence's {time, phase}.
  function hiddenReasons(edge, occ, range, showFailures, more) {
    more = more || {};
    var out = [];
    if (edge.result === "failure" && !showFailures) out.push("failures");
    if (range && (occ.time < range.from || occ.time > range.to)) out.push("time");
    if (more.phase && occ.phase !== more.phase) out.push("phase");
    if (more.storyOnly && edge.layer === "environment") out.push("story-only");
    if (more.focus && more.focus.length && !inFocus(edge, more.focus)) out.push("focus");
    return out.length ? out : ["filter"];
  }
  function inFocus(edge, focus) {
    return focus.indexOf(edge.from) >= 0 || focus.indexOf(edge.to) >= 0 || (!!edge.account && focus.indexOf(edge.account) >= 0);
  }
  // The first of them: the one a single word names.
  function hiddenBy(edge, occ, range, showFailures, more) { return hiddenReasons(edge, occ, range, showFailures, more)[0]; }

  // A step under the current filters.
  //   edgeById: id -> edge (or hop line). viewOf(id): its view or null. range: {from, to} times, or null when the
  //   map has no times. showFailures: the toggle's state. more (optional): {phase, storyOnly, focus}, the other
  //   filters Reveal can undo.
  // Returns {total, shown, edges, hidden, reasons, times, phase}: occurrence counts; the ids of the edges with an
  // occurrence shown (to highlight), in the step's order; the hidden occurrences as {edge, index, time, phase, why,
  // all} (why: the first reason, all: every one); the count of occurrences each reason hides ({failures: n, time: n,
  // filter: n...}, an occurrence counted under every reason that hides it); the times of every occurrence,
  // earliest first; and the phase the filter shows ("" for every phase).
  function status(step, edgeById, viewOf, range, showFailures, more) {
    var out = { total: 0, shown: 0, edges: [], hidden: [], reasons: {}, times: [], phase: (more && more.phase) || "" };
    var lit = {};
    step.occurrences.forEach(function (ref) {
      var e = edgeById[ref.edge];
      if (!e || !D.has(e, ref.index)) return;
      var occ = { time: D.time(e, ref.index), phase: D.phase(e, ref.index) };
      out.total += 1;
      out.times.push(occ.time);
      if (occurrenceShown(ref.index, viewOf(e.id))) {
        out.shown += 1;
        lit[e.id] = true;
      } else {
        var all = hiddenReasons(e, occ, range, showFailures, more);
        out.hidden.push({ edge: e.id, index: ref.index, time: occ.time, phase: occ.phase || "", why: all[0], all: all });
        all.forEach(function (why) { out.reasons[why] = (out.reasons[why] || 0) + 1; });
      }
    });
    out.edges = step.edges.filter(function (id) { return lit[id]; });
    out.times.sort();
    return out;
  }

  // The time range, as stop indexes into `times` (the map's sorted occurrence times), widened just enough to
  // take in `need` (times): the current range {from, to} (indexes) grows, never shrinks. Times not in `times`
  // are ignored.
  function widen(times, current, need) {
    var from = current.from, to = current.to;
    need.forEach(function (t) {
      var i = times.indexOf(t);
      if (i < 0) return;
      if (i < from) from = i;
      if (i > to) to = i;
    });
    return { from: from, to: to };
  }

  // One line saying what hides a step's occurrences, for the walk-through card; "" when nothing is hidden.
  // st: status(); all: the step's edges. Counted in edges when whole edges are hidden, else in times (one
  // timeline row is two edges at the same time, so counting occurrences would count it twice).
  function hiddenNote(st, all) {
    if (!st.hidden.length) return "";
    var by = hiddenWords(st);
    var off = all.length - st.edges.length, what;
    if (off === all.length) what = off === 1 ? "Its edge is" : off === 2 ? "Both its edges are" : "All " + off + " of its edges are";
    else if (off > 0) what = off + " of its " + all.length + " edges " + (off === 1 ? "is" : "are");
    else {
      var seen = Object.create(null), hid = Object.create(null);
      st.times.forEach(function (t) { seen[t] = true; });
      st.hidden.forEach(function (x) { hid[x.time] = true; });
      var n = Object.keys(hid).length, m = Object.keys(seen).length;
      what = n + " of its " + m + " times " + (n === 1 ? "is" : "are");
    }
    return what + " hidden by " + by.join(" and ") + ".";
  }

  // What hides the rows of st (a status()), each filter named, in Reveal's order: "the time range", "the phase filter
  // (it shows Initial access; this row is Lateral movement)"... The step's card and the path panel say these.
  function hiddenWords(st) {
    var by = [];
    if (st.reasons.failures) by.push("the failures toggle");
    if (st.reasons.time) by.push("the time range");
    if (st.reasons.phase) {
      var rows = st.hidden.filter(function (x) { return x.all.indexOf("phase") >= 0; }), names = [];
      rows.forEach(function (x) { var n = x.phase || "no phase"; if (names.indexOf(n) < 0) names.push(n); });
      var these = rows.length === 1 ? (rows[0].phase ? "this row is " + rows[0].phase : "this row has no phase")
        : "these rows are " + names.join(", ");
      by.push("the phase filter (it shows " + (st.phase || "one phase") + "; " + these + ")");
    }
    if (st.reasons["story-only"]) by.push("Story only");
    if (st.reasons.focus) by.push("the focus");
    if (st.reasons.filter) by.push("another filter");
    return by;
  }

  // One Reveal for every "Show it" (#55, #67): the walk-through's, the attack path's. What undoes exactly what hides
  // st's rows (a status()): {can, failures, time, phase, storyOnly, focus, times}. can: there is something hidden and
  // every reason for it is one Reveal knows how to undo, so pressing it shows every row; only then is it offered.
  // failures: turn Failures on. time: widen the range to take in times (just enough: widen()). phase: show every
  // phase (one select can't take two phases, so the filter is cleared). storyOnly: turn Story only off. focus: clear it.
  function revealPlan(st) {
    var p = { can: st.hidden.length > 0, failures: false, time: false, phase: false, storyOnly: false, focus: false, times: [] };
    st.hidden.forEach(function (x) {
      x.all.forEach(function (why) {
        if (why === "filter") p.can = false;
        else if (why === "story-only") p.storyOnly = true;
        else p[why] = true;
      });
      if (x.all.indexOf("time") >= 0 && p.times.indexOf(x.time) < 0) p.times.push(x.time);
    });
    p.times.sort();
    return p;
  }
  // What pressing it does, in words for its button's note: "turns on Failures for the whole map"...
  function revealScope(p) {
    var out = [];
    if (p.failures) out.push("turns on Failures for the whole map");
    if (p.time) out.push("widens the time range to take them in");
    if (p.phase) out.push("shows every phase");
    if (p.storyOnly) out.push("turns off Story only");
    if (p.focus) out.push("clears the focus");
    return out;
  }
  // The filters after a reveal, as the viewer sets them through its own controls: ctx {range: {from, to} times,
  // showFailures, phase, storyOnly, focus}; times: the map's sorted times, the range's stops. Only what p names
  // changes. For the tests, and the reference for the viewer's reveal.
  function revealed(ctx, p, times) {
    var out = { range: ctx.range, showFailures: ctx.showFailures, phase: ctx.phase, storyOnly: ctx.storyOnly, focus: ctx.focus };
    if (p.failures) out.showFailures = true;
    if (p.time && ctx.range) {
      var w = widen(times, { from: times.indexOf(ctx.range.from), to: times.indexOf(ctx.range.to) }, p.times);
      out.range = { from: times[w.from], to: times[w.to] };
    }
    if (p.phase) out.phase = null;
    if (p.storyOnly) out.storyOnly = false;
    if (p.focus) out.focus = [];
    return out;
  }

  // Counts for the panel: steps, on the map, not on the map.
  function counts(story) {
    var on = story.steps.filter(function (s) { return s.on_map; }).length;
    return { steps: story.steps.length, onMap: on, notOnMap: story.steps.length - on };
  }

  // Original step indexes, in tracker order. Filters never change this set: on_map is the builder's fact.
  function sequence(story, all) {
    var out = [];
    story.steps.forEach(function (s, i) { if (all || s.on_map) out.push(i); });
    return out;
  }

  var api = { occurrenceShown: occurrenceShown, hiddenReasons: hiddenReasons, hiddenBy: hiddenBy, status: status, widen: widen, hiddenNote: hiddenNote,
              hiddenWords: hiddenWords, revealPlan: revealPlan, revealScope: revealScope, revealed: revealed, counts: counts, sequence: sequence };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  return api;
})();
