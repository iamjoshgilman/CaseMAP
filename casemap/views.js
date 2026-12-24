// Saved views: the viewer's state as a URL fragment and back, kept pure so it can be tested outside the
// browser, under node. The builder inlines this file into casemap.html.
//
// A Saved view lives in the page's URL fragment, `casemap.html#view=BASE&KEY=VALUE...`,
// so copying the link keeps it and opening the link restores it; nothing is saved anywhere, and the
// fragment never reaches a server (a file:// page has none anyway). BASE is "story" (the page as it opens, #131:
// the story and the network, with the bulk sign-ins rolled up), "map" (the whole map, every card in its group, every
// default: what "map" has always meant, so a link made before "story" opens as it was saved); the keys after it say
// where this view differs from that base. A page opened with no fragment is the story. Ids are the map's own deterministic node and edge ids, so a link
// survives a rebuild of the same case. Until #184 BASE could also be a ready-made view the builder wrote ("story-only",
// "footprint:" and an Account's id). Those are gone, and a link that names one opens the story (see retiredView).
//
// The fragment is untrusted input: anyone can hand an analyst a crafted link. So decode() reads only the
// keys below, each against a strict form and a length bound; drops any id that isn't on this map, any time
// that isn't a time, and any number that isn't a plain number; never evaluates anything; and returns plain
// data that the viewer applies through its own controls (it is never written into the page as HTML).
//
// Keys (state field, value):
//   from, to   the time range: yyyy-MM-ddTHH:mm:ss (a space for the T is read too), snapped to the map's
//              occurrence times: from to the first at or after it, to to the last at or before it. Empty: the
//              span's own start or end.
//   fail       failures: 1 shows failed edges, 0 hides them.
//   layer      storyOnly: "story" shows only the Story layer, "all" both.
//   hops       hops: 1 draws each logon's two edges as one hop line (map.hops), 0 as its two edges.
//   cov        coverage: 1 tints hosts by how completely their logs cover the timeline, 0 does not.
//   ip         the IP filter: an IP node id (or, as for any IP here, "ip:" and another spelling the evidence uses), or
//              empty for none.
//   ph         the phase filter (#55): a phase the map's timeline names (map.phases), as written; only its rows show.
//              Empty: every phase.
//   q          the search text (at most 200 characters).
//   sel        the selection: node:ID, edge:ID, hop:ID (a hop line, with hops on), group:GROUP or
//              vedge:A%00B%00KIND%00RESULT%00LAYER (an aggregated edge of a collapsed group, KIND "hop" for a
//              hop line's; see vedgeOk), edges:ID%00ID... (several edges at once, as a story step
//              highlights them; at most 64), or empty for none. With a step only: "none", the analyst cleared the
//              selection the step made (without it, a step selects its own edges again).
//   focus      a node id, repeated for each: only edges into or out of these nodes show. A lone empty focus=
//              means no focus.
//   fold       a group drawn collapsed (a zone and node type, or an IP network; see groupId), repeated for each;
//              a lone empty fold= means none. Absent: the viewer's default (startFolds: big groups and networks
//              collapsed).
//   open       the same folds said the short way, when every collapsed group is one collapsed by default: a group
//              collapsed by default and drawn open, repeated for each; a lone empty open= means the defaults
//              exactly. A big case collapses dozens of groups, and opening one is then one part, not dozens.
//              Read only when there is no fold. The state holds the folds whole either way (fold).
//   keep       with view=story only: a card lifted out of a roll-up to its own card (a search, a list row or a
//              walk-through step brought it onto the map), repeated for each; at most 64.
//   at         zoom and pan. k,x,y,w,h: the zoom, the map point at the middle of the canvas the chrome leaves open
//              (beside the panel, below the top bar), and that canvas's width and height in px, so a window of
//              another size shows the same region, fitted to it (#181). k,x,y, as links said it before: the zoom
//              and the map point at the middle of the free canvas, whatever the window's size. Absent: fit.
//   step       the story walk-through, open at this finding id.
//   act        the activity list's filter (#35): "story" (the whole Master Timeline) or "findings" (the rows the
//              findings cite; only on a map with a Findings Tracker). Absent: "all", every row the map draws, so a
//              link written before the filter opens as it did. It filters the list only, never the map.
//   path       the attack-path query (#47, path.js): FROM%00TO, two node ids, the start and the target; with a third
//              part "any", the analyst chose to see a route that ignores time order. A path is the map's selection
//              while it is shown, so a link with one carries no sel. Absent: no path.
//              A final part since=yyyy-MM-ddTHH:mm:ss keeps a blast-radius path's start moment.
//   blast      blast radius: FROM%00yyyy-MM-ddTHH:mm:ss, the start card and inclusive UTC moment. No snapping.
var CaseMapViews = (function () {
  "use strict";
  var D = typeof CaseMapData !== "undefined" ? CaseMapData : require("./data.js");

  var MAX_FRAGMENT = 8192, MAX_VALUE = 1024, MAX_PAIRS = 256, MAX_FOCUS = 64, MAX_QUERY = 200;
  var KEYS = ["from", "to", "fail", "layer", "hops", "cov", "ip", "ph", "q", "sel", "focus", "fold", "open", "keep", "at", "step", "act", "path", "blast"];
  // the activity list's filters, the first the default
  var ACT = ["all", "story", "findings"];
  // The filter the list is on when a page opens with no link (#185): Story when the map has a timeline row to list
  // (a connection, or a row it only lists), else All, since Story would then be an empty list. A link is not
  // touched by this: one with no act= still means All, so every link opens as it was saved, and a link made on
  // the opening view says act=story.
  function listDefault(map) { return ((map && map.connections) || []).length + ((map && map.rows) || []).length ? "story" : "all"; }
  // a group with more cards than this starts collapsed into one card
  var COLLAPSE_AT = 24;
  // the farthest zoom out, the viewer's and a link's (k is rounded to 3 places, so it stays above 0.001)
  var MIN_K = 0.04;
  var TIME = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})$/;
  var NUM = /^-?\d{1,7}(?:\.\d{1,6})?$/;
  var CONTROL = /[\u0000-\u001f\u007f]/g;
  var has = function (o, k) { return Object.prototype.hasOwnProperty.call(o, k); };

  function defaults() {
    return { from: null, to: null, failures: false, storyOnly: false, hops: false, coverage: false, ip: null, phase: null, q: "", sel: null, focus: [],
             fold: null, at: null, step: null, activity: "all", path: null, blast: null, rolled: false, keep: [] };
  }

  // A node's group, the way the viewer keys its groups (its groupOf): one node type inside one zone, as
  // "<zone>|<type>" with the zone "internet", "azure", "aws", "internal", "on-prem" or "cloud:<tenant node id>" ("on-prem|Host",
  // "cloud:tenant:1111…|App"); a node with no zone the viewer knows stays in a plain type group ("Host"). A cloud
  // account's box (zone.box, cards.py) is a zone of its own: "azure:host:EXAMPLE-PROD|Host". The type is the one the node
  // is drawn as: a Host that is an appliance or a cloud account isn't among the hosts.
  function drawnType(n) { return !n.drawn_as ? n.type : n.drawn_as.kind === "appliance" ? "Appliance" : "CloudAccount"; }
  function zoneId(n) {
    var z = n.zone;
    if (!z || !has(ZONES, z.name)) return "";
    return z.box ? z.name + ":" + z.box : z.name === "cloud" ? "cloud:" + (z.tenant || "") : z.name;
  }
  // An IP in a network group (network.py: its sign-in records give an ASN, else a country, that another IP in its
  // zone shares) is in that network's group instead: "internet|IP|asn:64501", "internet|IP|country:NL".
  var ZONES = { internet: true, cloud: true, azure: true, aws: true, internal: true, "on-prem": true };
  function networkOf(n) { return n.type === "IP" && n.network && n.network.grouped === true && typeof n.network.key === "string" ? n.network.key : ""; }
  // A card marked own_card (contacts.py) is in "internet|IP|own", which never starts collapsed.
  function groupId(n) {
    var zk = zoneId(n), g = zk ? zk + "|" + drawnType(n) : drawnType(n), net = networkOf(n);
    return n.own_card === true ? g + "|own" : net ? g + "|" + net : g;
  }
  // The groups that start collapsed, sorted: those with more than COLLAPSE_AT cards, and every network group (a
  // network is a stand-in for its addresses until it is opened), but never the cards kept out of them (own). info:
  // { group: { size, network, own } }. The viewer
  // starts from this list and the links' fold and open are read against it, so the two can't disagree.
  function startFolds(info) {
    return Object.keys(info).filter(function (g) { return !info[g].own && (info[g].size > COLLAPSE_AT || info[g].network === true); }).sort();
  }

  // What decode() and encode() check against, from the map: node id -> type, edge ids, the groups and each node's
  // group, the sorted occurrence times (CaseMapTime.times) and the story's finding ids. The map's views.ready is not
  // read: it names the Account each finding means (views.py), and is no view to open (#184). groupOf(node id): the
  // viewer passes its own, so the two can't disagree; groupId is the default.
  // more (the viewer's, for the story's groups, which no node's own fields give): { groups: every group id the mode
  // can draw, startFolds: those collapsed as it starts, rolled: true for the story's context }.
  function context(map, times, groupOf, more) {
    var c = { nodes: Object.create(null), edges: Object.create(null), groups: Object.create(null), groupOf: Object.create(null),
              times: times || [], steps: Object.create(null),
              hops: Object.create(null), phases: Object.create(null), former: Object.create(null) };
    var info = Object.create(null);
    (map.nodes || []).forEach(function (n) {
      var g = groupOf ? groupOf(n.id) : groupId(n);
      c.nodes[n.id] = n.type; c.groupOf[n.id] = g; c.groups[g] = true;
      info[g] = info[g] || { size: 0, network: !!networkOf(n), own: n.own_card === true };
      info[g].size += 1;
      (n.members || []).forEach(function (m) { if (typeof m.id === "string") c.former[m.id] = n.id; });
      // before #143 an IP's id was its spelling, so a link from then may hold any the evidence uses (docs/merges.md)
      if (n.type === "IP") [n.label].concat((n.spellings || []).map(function (s) { return s.text; })).forEach(function (t) { c.former["ip:" + t] = n.id; });
    });
    c.rolled = !!(more && more.rolled);
    if (more && more.groups) more.groups.forEach(function (g) { c.groups[g] = true; });
    c.startFolds = more && more.startFolds ? more.startFolds.slice().sort() : startFolds(info);
    c.startFold = Object.create(null);
    c.startFolds.forEach(function (g) { c.startFold[g] = true; });
    (map.edges || []).forEach(function (e) { c.edges[e.id] = true; });
    (map.phases || []).forEach(function (p) { if (p && typeof p.name === "string") c.phases[p.name] = true; });
    c.edgeList = map.edges || [];
    c.hopList = (map.hops || []).filter(function (h) { return h && typeof h.id === "string" && Array.isArray(h.edges); });
    c.hopList.forEach(function (h) { c.hops[h.id] = h; });
    c.coverage = (map.nodes || []).some(function (n) { return !!(n && n.coverage); });
    ((map.story && map.story.steps) || []).forEach(function (s) { c.steps[s.finding] = true; });
    c.findings = !!map.story; // the Findings filter needs a Findings Tracker
    return c;
  }

  function nodeId(id, ctx) { return has(ctx.nodes, id) ? id : (ctx.former[id] || id); }

  // ---- time range ----
  function firstAtOrAfter(times, t) { for (var i = 0; i < times.length; i++) if (times[i] >= t) return i; return -1; }
  function lastAtOrBefore(times, t) { for (var i = times.length - 1; i >= 0; i--) if (times[i] <= t) return i; return -1; }
  // A range as stop indexes into times, {from, to}; null (with why) when it takes in no time.
  function snap(times, from, to) {
    var a = from == null ? 0 : firstAtOrAfter(times, from), b = to == null ? times.length - 1 : lastAtOrBefore(times, to);
    if (!times.length || a < 0 || b < 0 || a > b) return null;
    return { from: a, to: b };
  }
  // A state as a link can carry it, by the same limits decode() reads with, so that nothing encode() writes is
  // refused when it's read back. The range is held as two of the map's times (snapped like a link's), or null
  // for the span's own end; a range that takes in no time is the whole span. The search loses control
  // characters and unpaired surrogates and is cut to MAX_QUERY; the focus is sorted, without repeats, and cut
  // to MAX_FOCUS; a selection of more than MAX_FOCUS edges, or of repeats, is no selection; any id longer than
  // MAX_VALUE is left out; zoom and pan are rounded as written and held to what a link can say.
  function normalize(state, ctx) {
    var t = ctx.times, s = copy(state);
    var fits = function (v) { return typeof v === "string" && v.length <= MAX_VALUE; };
    if (s.from != null || s.to != null) {
      var r = snap(t, s.from == null ? null : s.from, s.to == null ? null : s.to);
      s.from = r ? t[r.from] : null; s.to = r ? t[r.to] : null;
    } else { s.from = null; s.to = null; }
    if (s.from !== null && s.from === t[0]) s.from = null;
    if (s.to !== null && s.to === t[t.length - 1]) s.to = null;
    s.failures = s.failures === true; s.storyOnly = s.storyOnly === true;
    s.hops = s.hops === true && ctx.hopList.length > 0;
    s.coverage = s.coverage === true && !!ctx.coverage;
    // a hop line exists only while hops are on: with them off, a hop selected is its two edges, and a hop line's
    // aggregate is nothing
    if (s.sel && s.sel.hop && !has(ctx.hops, s.sel.hop)) s.sel = null;
    // A selection of edges that names rows ({edges, occurrences}) is kept only when the rows are exactly one hop's:
    // that is a hop handed back as its edges when Hops went off, and it is written as sel=hop. Any other is a plain
    // edge selection (the URL carries no rows, and a story step's own selection is never written).
    if (s.sel && s.sel.edges && s.sel.occurrences) {
      var hid = hopOfRows(s.sel, ctx);
      s.sel = hid ? { hop: hid } : { edges: s.sel.edges.slice() };
    }
    // with hops off, a hop selected is its two edges, about the hop's own rows (so Hops back on lights it alone)
    if (s.sel && s.sel.hop && !s.hops) s.sel = hopSelection(ctx.hops[s.sel.hop]);
    if (s.sel && s.sel.vedge && !s.hops && s.sel.vedge.split("\u0000")[2] === "hop") s.sel = null;
    s.ip = s.ip && fits(s.ip) ? s.ip : null;
    s.phase = typeof s.phase === "string" && has(ctx.phases, s.phase) && fits(s.phase) ? s.phase : null;
    s.q = cleanQuery(s.q);
    s.focus = uniqueSorted((s.focus || []).filter(fits)).slice(0, MAX_FOCUS);
    s.rolled = s.rolled === true;
    s.keep = s.rolled ? uniqueSorted((s.keep || []).filter(fits)).slice(0, MAX_FOCUS) : [];
    if (s.fold) s.fold = uniqueSorted(s.fold.filter(fits));
    if (s.sel && s.sel.edges) {
      var es = s.sel.edges, seen = Object.create(null);
      if (!es.length || es.length > MAX_FOCUS || es.some(function (e) { if (seen[e]) return true; seen[e] = true; return false; })) s.sel = null;
    }
    if (s.sel && !fits(selOut(s.sel, ctx))) s.sel = null;
    s.step = s.step && fits(s.step) ? s.step : null;
    s.activity = ACT.indexOf(s.activity) > 0 && (s.activity !== "findings" || ctx.findings) ? s.activity : "all";
    if (s.sel && s.sel.none) s.sel = s.step ? { none: true } : null; // "no selection" means something only on a step
    // a path: two different cards, each id one a link can carry; while shown it is the selection, so no other is kept
    var p = s.path;
    s.path = p && fits(p.from) && fits(p.to) && p.from !== p.to && fits(pathOut({ from: p.from, to: p.to, any: p.any === true })) ?
      { from: p.from, to: p.to, any: p.any === true } : null;
    if (s.path && p.since != null) {
      if (moment(p.since)) s.path.since = moment(p.since); else s.path = null;
      if (s.path && !fits(pathOut(s.path))) s.path = null;
    }
    var b = s.blast;
    s.blast = b && has(ctx.nodes, b.from) && moment(b.since) && fits(blastOut(b)) ? { from: b.from, since: moment(b.since) } : null;
    if (s.path) s.blast = null;
    if (s.blast && s.sel && !s.sel.none) s.sel = null;
    if (s.path && s.sel && !s.sel.none) s.sel = null;
    if (s.at) {
      var k = Math.max(MIN_K, Math.min(2.5, +num(+s.at.k || 0, 3))), lim = function (x) { return Math.max(-9999999.9, Math.min(9999999.9, +num(+x || 0, 1))) || 0; };
      var px = function (n) { n = Math.round(+n); return n >= 1 && n <= 99999 ? n : 0; }, w = px(s.at.w), ht = px(s.at.h);
      s.at = isFinite(s.at.k) && s.at.k > 0 && isFinite(s.at.x) && isFinite(s.at.y) ? { k: k, x: lim(s.at.x), y: lim(s.at.y) } : null;
      if (s.at && w && ht) { s.at.w = w; s.at.h = ht; } // the canvas it was seen in, both or neither
    }
    return s;
  }
  // The search as a link carries it: no control characters, no unpaired surrogates (they can't be written in a
  // URL), at most MAX_QUERY UTF-16 units (the search box's maxlength), never cutting a pair in two.
  function cleanQuery(q) {
    q = String(q == null ? "" : q).replace(CONTROL, "");
    var out = "";
    for (var i = 0; i < q.length; i++) {
      var c = q.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) {
        var d = q.charCodeAt(i + 1);
        if (d >= 0xdc00 && d <= 0xdfff) { if (out.length + 2 > MAX_QUERY) break; out += q.charAt(i) + q.charAt(i + 1); i++; }
      } else if (c < 0xdc00 || c > 0xdfff) { if (out.length + 1 > MAX_QUERY) break; out += q.charAt(i); }
    }
    return out;
  }
  function uniqueSorted(list) {
    var seen = Object.create(null);
    return (list || []).filter(function (x) { if (seen[x]) return false; seen[x] = true; return true; }).sort();
  }
  function copy(s) {
    var o = {};
    Object.keys(s).forEach(function (k) { o[k] = Array.isArray(s[k]) ? s[k].slice() : s[k] && typeof s[k] === "object" ? JSON.parse(JSON.stringify(s[k])) : s[k]; });
    return o;
  }

  // ---- the bases ----
  // The state a base is: the defaults, rolled up for "story". There are two, the story and the whole map. Nothing
  // the map holds sets a state, so a map edited by hand can't push one into the viewer.
  function baseState(id) {
    var s = defaults();
    if (id === "story") s.rolled = true;
    return s;
  }
  // The ready-made views the builder wrote until #184, "Story only" and a footprint for each Account the findings
  // name, are gone: each opened the whole map, a hairline on a big case, and the story's map does their work. A link
  // made then still names one.
  function retiredView(value) { return value === "story-only" || value.indexOf("footprint:") === 0; }

  // ---- values, field by field ----
  function encodeValue(v) {
    return encodeURIComponent(v).replace(/%3A/g, ":").replace(/%40/g, "@").replace(/%2F/g, "/").replace(/%2C/g, ",");
  }
  function timeOut(t) { return t.replace(" ", "T"); }
  // An exact calendar moment, independent of the map's stops and the browser's local timezone.
  function moment(t) {
    if (typeof t !== "string" || !TIME.test(t)) return null;
    var iso = t.replace(" ", "T"), ms = Date.parse(iso + "Z");
    return isFinite(ms) && new Date(ms).toISOString().slice(0, 19) === iso ? iso.replace("T", " ") : null;
  }
  function num(x, places) { var s = x.toFixed(places); return s.indexOf(".") < 0 ? s : s.replace(/\.?0+$/, ""); }
  function atOut(at) { return num(at.k, 3) + "," + num(at.x, 1) + "," + num(at.y, 1) + (at.w && at.h ? "," + at.w + "," + at.h : ""); }
  // A hop as a selection of its two edges, about the rows it folds: {edges, occurrences: [{edge, index}]}. The
  // viewer selects this when Hops goes off with a hop selected, and the links decode sel=hop to it then.
  function hopSelection(h) {
    var rows = [], each = function (i, k) { rows.push({ edge: h.edges[k], index: i }); };
    for (var j = 0, n = D.count(h); j < n; j++) (D.folds(h, j) || []).forEach(each); // read through data.js, packed or not
    return { edges: h.edges.slice(), occurrences: rows };
  }
  // the hop whose rows a selection names, exactly (the same edges, the same rows), or null
  function hopOfRows(sel, ctx) {
    if (!sel || !sel.edges || !sel.occurrences) return null;
    var key = function (x) {
      return x.edges.slice().sort().join("\u0000") + "\u0001" +
        x.occurrences.map(function (r) { return r.edge + "\u0000" + r.index; }).sort().join("\u0001");
    };
    var want = key(sel), found = null;
    ctx.hopList.forEach(function (h) { if (!found && key(hopSelection(h)) === want) found = h.id; });
    return found;
  }
  function pathOut(p) { return p ? p.from + "\u0000" + p.to + (p.any ? "\u0000any" : "") + (p.since ? "\u0000since=" + timeOut(p.since) : "") : ""; }
  function blastOut(b) { return b ? b.from + "\u0000" + timeOut(b.since) : ""; }
  function selOut(sel, ctx) {
    if (!sel) return "";
    var hid = ctx && hopOfRows(sel, ctx);
    if (hid) return "hop:" + hid;
    if (sel.node) return "node:" + sel.node;
    if (sel.edge) return "edge:" + sel.edge;
    if (sel.hop) return "hop:" + sel.hop;
    if (sel.group) return "group:" + sel.group;
    if (sel.vedge) return "vedge:" + sel.vedge.slice(2);
    if (sel.edges) return "edges:" + sel.edges.join("\u0000");
    if (sel.none) return "none";
    return "";
  }

  // The pairs [key, value] that take base to state, in KEYS order.
  function pairs(state, base, ctx) {
    var out = [];
    var put = function (k, v) { out.push([k, v]); };
    if (state.from !== base.from) put("from", state.from === null ? "" : timeOut(state.from));
    if (state.to !== base.to) put("to", state.to === null ? "" : timeOut(state.to));
    if (state.failures !== base.failures) put("fail", state.failures ? "1" : "0");
    if (state.storyOnly !== base.storyOnly) put("layer", state.storyOnly ? "story" : "all");
    if (state.hops !== base.hops) put("hops", state.hops ? "1" : "0");
    if (state.coverage !== base.coverage) put("cov", state.coverage ? "1" : "0");
    if (state.ip !== base.ip) put("ip", state.ip || "");
    if ((state.phase || null) !== (base.phase || null)) put("ph", state.phase || "");
    if (state.q !== base.q) put("q", state.q);
    if (selOut(state.sel, ctx) !== selOut(base.sel, ctx)) put("sel", selOut(state.sel, ctx));
    if (state.focus.join("\u0000") !== base.focus.join("\u0000")) {
      if (!state.focus.length) put("focus", "");
      else state.focus.forEach(function (n) { put("focus", n); });
    }
    if ((state.fold ? state.fold.join("\u0000") : null) !== (base.fold ? base.fold.join("\u0000") : null) && state.fold) {
      foldPairs(state.fold, base, ctx).forEach(function (kv) { out.push(kv); });
    }
    if (state.keep.join("\u0000") !== base.keep.join("\u0000")) state.keep.forEach(function (n) { put("keep", n); });
    if ((state.at ? atOut(state.at) : null) !== (base.at ? atOut(base.at) : null) && state.at) put("at", atOut(state.at));
    if (state.step !== base.step) put("step", state.step || "");
    if (state.activity !== base.activity) put("act", state.activity);
    if (pathOut(state.path) !== pathOut(base.path)) put("path", pathOut(state.path));
    if (blastOut(state.blast) !== blastOut(base.blast)) put("blast", blastOut(state.blast));
    return out;
  }

  // The folds as fold= parts (every collapsed group) or open= parts (the default-collapsed groups drawn open), the
  // shorter; open= only from a base with the default folds, and only when no group outside the defaults is collapsed.
  function foldPairs(fold, base, ctx) {
    var whole = fold.length ? fold.map(function (g) { return ["fold", g]; }) : [["fold", ""]];
    if (base.fold !== null || !fold.every(function (g) { return has(ctx.startFold, g); })) return whole;
    var on = Object.create(null);
    fold.forEach(function (g) { on[g] = true; });
    var opened = ctx.startFolds.filter(function (g) { return !on[g]; });
    var delta = opened.length ? opened.map(function (g) { return ["open", g]; }) : [["open", ""]];
    var len = function (ps) { return ps.reduce(function (n, kv) { return n + kv[0].length + encodeValue(kv[1]).length + 2; }, 0); };
    return len(delta) < len(whole) ? delta : whole;
  }

  // The fragment for a state, without its "#": its base ("story" while rolled up, else "map"), then the differences.
  function encode(state, ctx) { return carry(state, ctx).fragment; }
  function build(s, ctx) {
    var id = baseOf(s), p = pairs(s, baseState(id), ctx);
    return { text: ["view=" + id].concat(p.map(function (kv) { return kv[0] + "=" + encodeValue(kv[1]); })).join("&"), parts: p.length + 1 };
  }
  // the base a state is written from: the story while rolled, else the whole map
  function baseOf(s) { return s.rolled ? "story" : "map"; }
  // {state, fragment, cut}: the state a link can carry, its fragment, and whether anything had to be left out to
  // keep the fragment within MAX_FRAGMENT characters and MAX_PAIRS parts (decode() refuses a longer one whole).
  // Left out first: focused nodes from the end, then the folds, a group at a time back toward the defaults (a
  // group collapsed beyond them opened, then a default one opened collapsed again, then the defaults themselves),
  // the selection, the path, the search, the IP filter, the phase, the step and the zoom. decode(carry(s).fragment).state equals
  // carry(s).state, always.
  function carry(state, ctx) {
    var s = normalize(state, ctx), cut = false, b = build(s, ctx);
    while (b.text.length > MAX_FRAGMENT || b.parts > MAX_PAIRS) {
      cut = true;
      if (s.focus.length) s.focus.pop();
      else if (s.keep.length) s.keep.pop();
      else if (s.fold) s.fold = foldStep(s.fold, ctx);
      else if (s.sel) s.sel = null;
      else if (s.path) s.path = null;
      else if (s.blast) s.blast = null;
      else if (s.q) s.q = "";
      else if (s.ip) s.ip = null;
      else if (s.phase) s.phase = null;
      else if (s.step) s.step = null;
      else if (s.at) s.at = null;
      else break;
      b = build(s, ctx);
    }
    return { state: s, fragment: b.text, cut: cut };
  }

  // one step of the folds toward the defaults; null once they are the defaults
  function foldStep(fold, ctx) {
    var on = Object.create(null);
    fold.forEach(function (g) { on[g] = true; });
    var extra = fold.filter(function (g) { return !has(ctx.startFold, g); });
    if (extra.length) { var x = extra[extra.length - 1]; return fold.filter(function (g) { return g !== x; }); }
    var missing = ctx.startFolds.filter(function (g) { return !on[g]; });
    if (missing.length) return fold.concat([missing[missing.length - 1]]).sort();
    return null;
  }

  // Which base the state is, ignoring zoom and pan, the selection, a path (a selection too) and the activity list's
  // filter (looking around doesn't leave a view, and the filter changes the list, not the map):
  // "story", "map", or null for a view of the analyst's own.
  function matches(state, ctx) {
    var s = normalize(state, ctx), id = baseOf(s);
    var p = pairs(s, baseState(id), ctx).filter(function (kv) { return kv[0] !== "at" && kv[0] !== "sel" && kv[0] !== "act" && kv[0] !== "path" && kv[0] !== "blast"; });
    return p.length ? null : id;
  }

  // ---- aggregated edges ----
  // A collapsed group draws its cards' edges as one aggregated edge per (ends, kind, result, layer); the viewer's
  // id for it is "v:" + [end a, end b, kind, result, layer] joined by U+0000, each end a node id or "g:" + a node
  // type. That id is made only of the map's own ids and values, so it survives a rebuild. A link names it without
  // the "v:"; it is kept only when it has that shape, an end is a group, both ends are on this map, and some edge
  // of the map has that kind, result and layer and runs between those ends. Whether the link's folds draw it is
  // the viewer's to say once laid out (it drops it then, like any stale part). With hops on, the viewer gathers hop
  // lines the same way under the kind "hop": such an id is kept when some hop has that result and layer and runs
  // between those ends, and the ends differ.
  function vedgeOk(id, ctx) {
    var p = id.split("\u0000");
    if (p.length !== 5) return false;
    var a = p[0], b = p[1];
    var end = function (x) { return x.indexOf("g:") === 0 ? has(ctx.groups, x.slice(2)) : has(ctx.nodes, x); };
    if (!end(a) || !end(b) || (a.indexOf("g:") !== 0 && b.indexOf("g:") !== 0)) return false;
    var at = function (x, nodeId) { return x === nodeId || (x.indexOf("g:") === 0 && ctx.groupOf[nodeId] === x.slice(2)); };
    // a hop whose two ends sit in one collapsed card is counted on the card, not drawn
    if (p[2] === "hop") return a !== b && ctx.hopList.some(function (h) { return h.result === p[3] && h.layer === p[4] && at(a, h.from) && at(b, h.to); });
    return ctx.edgeList.some(function (e) {
      return e.kind === p[2] && e.result === p[3] && e.layer === p[4] && at(a, e.from) && at(b, e.to);
    });
  }

  // several edges selected at once: each an edge of this map, each once, at most MAX_FOCUS of them
  function edgesOk(id, ctx) {
    var ids = id.split("\u0000"), seen = Object.create(null);
    return ids.length > 0 && ids.length <= MAX_FOCUS &&
      ids.every(function (e) { if (!has(ctx.edges, e) || seen[e]) return false; seen[e] = true; return true; });
  }

  // ---- decode ----
  // A fragment (with or without its "#") -> {state, base, dropped, ignored}, or null when it isn't a view (no
  // view key: an empty fragment, or one some other page wrote). dropped: [{key, why}] for each part read and
  // refused (a stale id, a bad time, an oversized value); ignored: the unknown keys, which are skipped.
  // retired: true when the link names a ready-made view of before #184; the state is then the story's own.
  var RETIRED = "that ready-made view is no longer part of CaseMAP, so the story is shown";
  function decode(fragment, ctx) {
    var text = String(fragment == null ? "" : fragment);
    if (text.charAt(0) === "#") text = text.slice(1);
    if (!text) return null;
    var dropped = [], ignored = [];
    var drop = function (key, why) { dropped.push({ key: key, why: why }); };
    if (text.length > MAX_FRAGMENT) return { state: defaults(), base: "map", dropped: [{ key: "", why: "too long to read" }], ignored: [] };
    var parts = text.split("&");
    if (parts.length > MAX_PAIRS) { drop("", "too many parts; only the first " + MAX_PAIRS + " were read"); parts = parts.slice(0, MAX_PAIRS); }
    var got = Object.create(null), focus = null, fold = null, open = null, lift = null, isView = false, base = "map", retired = false;
    parts.forEach(function (part) {
      var eq = part.indexOf("=");
      if (eq <= 0) { if (part) ignored.push(part.slice(0, 40)); return; }
      var key, value;
      try { key = decodeURIComponent(part.slice(0, eq)); value = decodeURIComponent(part.slice(eq + 1)); }
      catch (e) { drop("", "not readable"); return; }
      if (key === "view") {
        if (isView) return; // the first wins
        isView = true;
        if (value === "map" || value === "story") base = value;
        else if (retiredView(value)) retired = true;
        else drop("view", "no such view");
        return;
      }
      if (KEYS.indexOf(key) < 0) { ignored.push(key.slice(0, 40)); return; }
      if (value.length > MAX_VALUE) { drop(key, "too long"); return; }
      if (key === "focus") { (focus = focus || []).push(value); return; }
      if (key === "fold") { (fold = fold || []).push(value); return; }
      if (key === "open") { (open = open || []).push(value); return; }
      if (key === "keep") { (lift = lift || []).push(value); return; }
      if (key in got) return; // the first of a repeated key wins
      got[key] = value;
    });
    if (!isView) return null;
    // A link to a ready-made view of before opens the story as it opens. Its other keys said how it differed from a
    // view over the whole map (a zoom, folds), and mean nothing on the story's map, so none is applied.
    if (retired) return { state: baseState("story"), base: "story", retired: true, dropped: [{ key: "view", why: RETIRED }], ignored: [] };

    var s = baseState(base);
    var t = ctx.times;
    // the time range, snapped to the map's times
    var timeIn = function (key) {
      if (!(key in got)) return undefined;
      if (got[key] === "") return null;
      var m = TIME.exec(got[key]);
      if (!m) { drop(key, "not a time"); return undefined; }
      return m[1] + " " + m[2];
    };
    var f = timeIn("from"), to = timeIn("to");
    if (f !== undefined || to !== undefined) {
      var from0 = f !== undefined ? f : s.from, to0 = to !== undefined ? to : s.to;
      var r = snap(t, from0, to0);
      if (r) { s.from = t[r.from]; s.to = t[r.to]; }
      else drop("from", "the range takes in no time on this map");
    }
    var flag = function (key, yes, no, field) {
      if (!(key in got)) return;
      if (got[key] === yes) s[field] = true; else if (got[key] === no) s[field] = false; else drop(key, "not " + yes + " or " + no);
    };
    flag("fail", "1", "0", "failures");
    flag("layer", "story", "all", "storyOnly");
    if ("hops" in got && !ctx.hopList.length) drop("hops", "no hops on this map");
    else flag("hops", "1", "0", "hops");
    if ("cov" in got && !ctx.coverage) drop("cov", "no coverage on this map");
    else flag("cov", "1", "0", "coverage");
    if ("ip" in got) {
      if (got.ip === "") s.ip = null;
      else if (ctx.nodes[nodeId(got.ip, ctx)] === "IP") s.ip = nodeId(got.ip, ctx);
      else drop("ip", "not an IP on this map");
    }
    if ("ph" in got) {
      if (got.ph === "") s.phase = null;
      else if (has(ctx.phases, got.ph)) s.phase = got.ph;
      else drop("ph", "not a phase on this map");
    }
    if ("q" in got) {
      var q = got.q.replace(CONTROL, "");
      if (q.length > MAX_QUERY) drop("q", "longer than " + MAX_QUERY + " characters");
      else s.q = q;
    }
    if ("sel" in got) {
      var v = got.sel, colon = v.indexOf(":"), kind = colon < 0 ? v : v.slice(0, colon), id = colon < 0 ? "" : v.slice(colon + 1);
      if (kind === "node") id = nodeId(id, ctx);
      if (v === "") s.sel = null;
      else if (v === "none") s.sel = { none: true };
      else if (kind === "node" && has(ctx.nodes, id)) s.sel = { node: id };
      else if (kind === "edge" && has(ctx.edges, id)) s.sel = { edge: id };
      else if (kind === "hop" && has(ctx.hops, id)) s.sel = { hop: id };
      else if (kind === "group" && has(ctx.groups, id)) s.sel = { group: id };
      else if (kind === "vedge" && vedgeOk(id, ctx)) s.sel = { vedge: "v:" + id };
      else if (kind === "edges" && edgesOk(id, ctx)) s.sel = { edges: id.split("\u0000") };
      else drop("sel", "not on this map");
    }
    if (focus) {
      if (focus.length === 1 && focus[0] === "") s.focus = [];
      else {
        var keep = [];
        focus.forEach(function (n) {
          if (n === "") return;
          n = nodeId(n, ctx);
          if (!has(ctx.nodes, n)) { drop("focus", "not a node on this map"); return; }
          if (keep.length >= MAX_FOCUS) { drop("focus", "more than " + MAX_FOCUS + " nodes"); return; }
          keep.push(n);
        });
        s.focus = keep;
      }
    }
    if (lift) {
      if (!s.rolled) drop("keep", "only the story rolls cards up");
      else lift.forEach(function (n) {
        n = nodeId(n, ctx);
        if (!has(ctx.nodes, n)) drop("keep", "not a node on this map");
        else if (s.keep.length >= MAX_FOCUS) drop("keep", "more than " + MAX_FOCUS + " cards");
        else if (s.keep.indexOf(n) < 0) s.keep.push(n);
      });
    }
    if (fold) {
      var ok = [];
      fold.forEach(function (g) {
        if (g === "") return;
        if (!has(ctx.groups, g)) drop("fold", "not a group on this map");
        else if (ok.indexOf(g) < 0) ok.push(g);
      });
      s.fold = ok;
      if (open) drop("open", "fold says the groups already");
    } else if (open) {
      var shut = Object.create(null);
      ctx.startFolds.forEach(function (g) { shut[g] = true; });
      open.forEach(function (g) {
        if (g === "") return;
        if (!has(ctx.groups, g)) drop("open", "not a group on this map");
        else if (!has(ctx.startFold, g)) drop("open", "not a group collapsed by default");
        else delete shut[g];
      });
      s.fold = Object.keys(shut).sort();
    }
    if ("at" in got) {
      var xs = got.at.split(",");
      var sized = xs.length === 5 && /^[1-9]\d{0,4}$/.test(xs[3]) && /^[1-9]\d{0,4}$/.test(xs[4]);
      if ((xs.length === 3 || sized) && xs.slice(0, 3).every(function (x) { return NUM.test(x); })) {
        var k = +xs[0];
        s.at = { k: Math.max(MIN_K, Math.min(2.5, k)), x: +xs[1] || 0, y: +xs[2] || 0 };
        if (sized) { s.at.w = +xs[3]; s.at.h = +xs[4]; }
        if (!(k > 0)) { s.at = null; drop("at", "not a zoom"); }
      } else drop("at", "not k,x,y or k,x,y,w,h");
    }
    if ("step" in got) {
      if (got.step === "") s.step = null;
      else if (has(ctx.steps, got.step)) s.step = got.step;
      else drop("step", "not a finding on this map");
    }
    if ("act" in got) {
      if (got.act === "findings" && !ctx.findings) drop("act", "no Findings Tracker on this map");
      else if (ACT.indexOf(got.act) >= 0) s.activity = got.act;
      else drop("act", "not all, story or findings");
    }
    if ("path" in got && got.path !== "") {
      var pp = got.path.split("\u0000");
      pp[0] = nodeId(pp[0], ctx); pp[1] = nodeId(pp[1], ctx);
      var sincePart = pp.length > 2 && pp[pp.length - 1].indexOf("since=") === 0 ? pp.pop().slice(6) : null;
      if ((pp.length !== 2 && !(pp.length === 3 && pp[2] === "any")) || !has(ctx.nodes, pp[0]) || !has(ctx.nodes, pp[1])) drop("path", "not two cards on this map");
      else if (pp[0] === pp[1]) drop("path", "the same card twice");
      else if (sincePart !== null && !moment(sincePart)) drop("path", "not a start moment");
      else {
        s.path = { from: pp[0], to: pp[1], any: pp.length === 3 };
        if (sincePart !== null) s.path.since = moment(sincePart);
        if (s.sel && !s.sel.none) { s.sel = null; if ("sel" in got) drop("sel", "a path is the selection"); }
      }
    }
    if ("blast" in got && got.blast !== "") {
      var bb = got.blast.split("\u0000");
      bb[0] = nodeId(bb[0], ctx);
      if (bb.length !== 2 || !has(ctx.nodes, bb[0]) || !moment(bb[1])) drop("blast", "not a card and start moment on this map");
      else if (s.path) drop("blast", "a path is the selection");
      else {
        s.blast = { from: bb[0], since: moment(bb[1]) };
        if (s.sel && !s.sel.none) { s.sel = null; if ("sel" in got) drop("sel", "blast radius is the selection"); }
      }
    }
    if (s.sel && s.sel.none && !s.step) drop("sel", "\"none\" goes only with a walk-through step");
    return { state: normalize(s, ctx), base: base, dropped: dropped, ignored: ignored };
  }

  // Does a finding's text name this card (#131)? text: the findings' words, lower case. name: a card's label, or one
  // of its merged names or spellings. The name is found whole, in any case and however short: "sa" in "used sa.",
  // "(sa)" and "sa's", never in "usage", "SAP01", "sa-backup" or "sa.example.com". An account whose name has no
  // domain is also named under one ("CORP\sa", "sa@example.com"), which is how a finding often writes it; a path
  // ("C:\tools\sa") is no domain. A name with a domain is not named by its bare word in a sentence ("the
  // administrator password"): the Findings' Accounts column says that, and the builder resolves it (views.py).
  // account "domain": name is an account's own part ("jdoe" of jdoe@example.com), named only under a domain or as a
  // UPN, so "CORP\jdoe" names the card the logs call jdoe@example.com and the bare word never does.
  var NAME_CHAR = /[\w:@\\-]/;
  function named(text, name, account) {
    name = String(name == null ? "" : name).toLowerCase();
    if (!name || !text) return false;
    var strict = account === "domain", bare = strict || (account === true && !/[\\@]/.test(name));
    for (var i = text.indexOf(name); i >= 0; i = text.indexOf(name, i + 1)) {
      var prev = text[i - 1] || " ", rest = text.slice(i + name.length, i + name.length + 2), next = rest[0] || " ", formed = false;
      var before = !NAME_CHAR.test(prev) && !(prev === "." && /\w/.test(text[i - 2] || " "));
      if (!before && bare && prev === "\\") {
        // DOMAIN\name: the domain is one word (dots allowed) that starts the token; a longer path has a \ before it
        var j = i - 2; while (j >= 0 && /[\w.-]/.test(text[j])) j--;
        before = formed = j < i - 2 && !NAME_CHAR.test(text[j] || " ");
      }
      var after = !NAME_CHAR.test(next) && !(next === "." && /\w/.test(rest[1] || " "));
      if (!after && bare && next === "@") { after = /\w/.test(rest[1] || " "); formed = formed || after; }
      if (before && after && (formed || !strict)) return true;
    }
    return false;
  }

  var api = { named: named, defaults: defaults, listDefault: listDefault, context: context, groupId: groupId, drawnType: drawnType, zoneId: zoneId, startFolds: startFolds, COLLAPSE_AT: COLLAPSE_AT, MIN_K: MIN_K, snap: snap, normalize: normalize, baseState: baseState,
              hopSelection: hopSelection, hopOfRows: hopOfRows, moment: moment,
              encode: encode, carry: carry, decode: decode, matches: matches, KEYS: KEYS, MAX_FRAGMENT: MAX_FRAGMENT,
              MAX_PAIRS: MAX_PAIRS, MAX_VALUE: MAX_VALUE, MAX_FOCUS: MAX_FOCUS, MAX_QUERY: MAX_QUERY };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  return api;
})();
