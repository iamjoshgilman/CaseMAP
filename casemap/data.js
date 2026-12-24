// How the viewer reads a line's citations and occurrences, whichever format the map is in (#98). A line is an edge or
// a hop. Kept pure so it can be tested outside the browser: under node. The builder inlines this file into
// casemap.html.
//
// A casemap/1 map writes them as objects: citations [{tool, file, row}], occurrences [{time, cites, input, phase?}]
// (a hop's: {time, cites, folds, phase?}). A casemap/2 map packs them against four shared tables (casemap/packing.py
// says how): a big case has a million of each, and a million objects is most of a page's memory.
// So nothing here turns a whole map back into objects. open(map) reads each packed line once into a few typed arrays
// and lets go of the parsed JSON; after that every reader asks for one value at a time:
//
//   count(line)          how many occurrences               cited(line)         how many citations
//   time(line, i)        occurrence i's time                cite(line, k)       citation k, {tool, file, row}
//   phase(line, i)       its phase, or undefined            citeFile(line, k)   its file
//   input(line, i)       its input number, or undefined     citeRow(line, k)    its row
//   cites(line, i)       its citation indexes, in order     folds(line, i)      a hop occurrence's folds, or undefined
//   firstCite(line, i)   the first of them                  eachCite(line, i, fn)   fn(index) for each, making no list
//
// The same calls read a casemap/1 line's objects, so a page holding a casemap/1 map opens as it always did. i and k are
// the positions casemap/1 gives them: a connection's, a story step's and a saved link's {edge, index} mean the same row
// in both. occurrences(line) and citations(line) give one line's objects for the few readers that want them all (a
// test, a check); expand(map) gives a whole casemap/1 map, for tools, never for the page.
var CaseMapData = (function () {
  "use strict";

  var PACKED = "casemap/2";

  // whole numbers up to `most`: four bytes each when they fit, else eight (exact to 2^53, as JSON's own numbers are)
  function numbers(n, most) { return most < 2147483648 ? new Int32Array(n) : new Float64Array(n); }

  // how many numbers a packed list stands for: each one, and a [first, last] for every number from first to last
  function spread(items, from, to) {
    var n = 0;
    for (var j = from; j < to; j++) n += typeof items[j] === "number" ? 1 : items[j][1] - items[j][0] + 1;
    return n;
  }

  // One packed line as typed arrays. Citations: tool and file places and the row, one of each per citation. Occurrences:
  // the time's place, the input, the phase's place + 1 (0: none), and where its citation indexes start in `cc` (`co`,
  // one longer than the occurrences, so occurrence i's are cc[co[i]] to cc[co[i + 1]]). A hop: its folds the same way.
  function read(line, tables, hop) {
    var blocks = line.citations, records = line.occurrences, m = 0, most = 0, b, j, k, v, x;
    for (b = 0; b < blocks.length; b++) {
      m += spread(blocks[b], 2, blocks[b].length);
      for (j = 2; j < blocks[b].length; j++) { v = blocks[b][j]; x = typeof v === "number" ? v : v[1]; if (x > most) most = x; }
    }
    var cf = numbers(m, tables.files.length), ct = numbers(m, tables.tools.length), cr = numbers(m, most);
    for (b = 0, k = 0; b < blocks.length; b++) {
      var block = blocks[b];
      for (j = 2; j < block.length; j++) {
        v = block[j];
        if (typeof v === "number") { ct[k] = block[0]; cf[k] = block[1]; cr[k++] = v; }
        else for (x = v[0]; x <= v[1]; x++) { ct[k] = block[0]; cf[k] = block[1]; cr[k++] = x; }
      }
    }
    var n = records.length, total = 0, phased = false, top = 0, nf = 0, r, end, i;
    for (i = 0; i < n; i++) {
      r = records[i]; end = r.length;
      if (typeof r[end - 1] === "number" && r[end - 1] < 0) { phased = true; end -= 1; }
      total += spread(r, 2, end);
      if (hop) nf += r[1].length; else if (r[1] > top) top = r[1];
    }
    var t = numbers(n, tables.times.length), inp = hop ? null : numbers(n, top), ph = phased ? numbers(n, tables.phases.length + 1) : null;
    var co = numbers(n + 1, total), cc = numbers(total, m), fo = hop ? numbers(n + 1, nf) : null, ff = hop ? [] : null;
    for (i = 0, k = 0; i < n; i++) {
      r = records[i]; end = r.length;
      t[i] = r[0];
      if (hop) { fo[i] = ff.length; for (j = 0; j < r[1].length; j++) ff.push(r[1][j]); } else inp[i] = r[1];
      if (typeof r[end - 1] === "number" && r[end - 1] < 0) { ph[i] = -r[end - 1]; end -= 1; }
      co[i] = k;
      for (j = 2; j < end; j++) {
        v = r[j];
        if (typeof v === "number") cc[k++] = v; else for (x = v[0]; x <= v[1]; x++) cc[k++] = x;
      }
    }
    co[n] = k;
    if (hop) fo[n] = ff.length;
    return { tables: tables, n: n, m: m, t: t, inp: inp, ph: ph, co: co, cc: cc, fo: fo, ff: ff, cf: cf, ct: ct, cr: cr };
  }

  // Read a casemap/2 map's lines once, and let go of their parsed JSON. A casemap/1 map is left as it is. Returns map.
  function open(map) {
    if (!map || map.format !== PACKED || !map.tables) return map;
    var each = function (hop) {
      return function (line) {
        if (line._d) return;
        Object.defineProperty(line, "_d", { value: read(line, map.tables, hop) }); // not enumerable: never copied or written out
        // the keys stay where they were, holding nothing: a reader that still wants the objects fails at once
        line.citations = undefined; line.occurrences = undefined;
      };
    };
    (map.edges || []).forEach(each(false));
    (map.hops || []).forEach(each(true));
    return map;
  }

  function count(line) { var d = line._d; return d ? d.n : line.occurrences ? line.occurrences.length : 0; }
  function time(line, i) { var d = line._d; return d ? d.tables.times[d.t[i]] : line.occurrences[i].time; }
  function phase(line, i) {
    var d = line._d;
    if (!d) return line.occurrences[i].phase;
    return d.ph && d.ph[i] ? d.tables.phases[d.ph[i] - 1] : undefined;
  }
  function input(line, i) { var d = line._d; return d ? (d.inp ? d.inp[i] : undefined) : line.occurrences[i].input; }
  function cites(line, i) {
    var d = line._d;
    if (!d) return line.occurrences[i].cites;
    var out = [];
    for (var k = d.co[i]; k < d.co[i + 1]; k++) out.push(d.cc[k]);
    return out;
  }
  function eachCite(line, i, fn) {
    var d = line._d;
    if (!d) { line.occurrences[i].cites.forEach(function (c) { fn(c); }); return; }
    for (var k = d.co[i]; k < d.co[i + 1]; k++) fn(d.cc[k]);
  }
  function firstCite(line, i) {
    var d = line._d;
    return d ? (d.co[i] < d.co[i + 1] ? d.cc[d.co[i]] : undefined) : line.occurrences[i].cites[0];
  }
  function folds(line, i) {
    var d = line._d;
    if (!d) return line.occurrences[i].folds;
    return d.fo ? d.ff.slice(d.fo[i], d.fo[i + 1]) : undefined;
  }
  // is i one of the line's occurrences?
  function has(line, i) { return i >= 0 && i < count(line) && i === Math.floor(i); }

  function cited(line) { var d = line._d; return d ? d.m : line.citations ? line.citations.length : 0; }
  function cite(line, k) {
    var d = line._d;
    if (!d) return line.citations[k];
    return k >= 0 && k < d.m ? { tool: d.tables.tools[d.ct[k]], file: d.tables.files[d.cf[k]], row: d.cr[k] } : undefined;
  }
  function citeFile(line, k) { var d = line._d; return d ? d.tables.files[d.cf[k]] : line.citations[k].file; }
  function citeRow(line, k) { var d = line._d; return d ? d.cr[k] : line.citations[k].row; }

  // One occurrence as casemap/1 writes it: {time, cites, input, phase?}, a hop's {time, cites, folds, phase?}.
  function occurrence(line, i) {
    if (!line._d) return line.occurrences[i];
    var o = { time: time(line, i), cites: cites(line, i) }, p = phase(line, i);
    if (line._d.fo) o.folds = folds(line, i); else o.input = input(line, i);
    if (p !== undefined) o.phase = p;
    return o;
  }
  // A line's occurrences, and its citations, as casemap/1 writes them. Made on each call for a packed line: for a
  // test or a check that wants them all, never for a pass over the whole map.
  function occurrences(line) {
    if (!line._d) return line.occurrences || [];
    var out = [];
    for (var i = 0; i < line._d.n; i++) out.push(occurrence(line, i));
    return out;
  }
  function citations(line) {
    if (!line._d) return line.citations || [];
    var out = [];
    for (var k = 0; k < line._d.m; k++) out.push(cite(line, k));
    return out;
  }

  // A casemap/2 map as the casemap/1 map it packs: a new map, its lines' citations and occurrences objects again.
  // What isn't packed is shared with the map given, not copied. For tools and tests; the page never calls it.
  function expand(map) {
    if (!map || map.format !== PACKED || !map.tables) return map;
    var each = function (hop) {
      return function (line) {
        var from = line._d ? line : Object.defineProperty({}, "_d", { value: read(line, map.tables, hop) }), out = {};
        Object.keys(line).forEach(function (key) { // each key where it was
          out[key] = key === "citations" ? citations(from) : key === "occurrences" ? occurrences(from) : line[key];
        });
        return out;
      };
    };
    var out = {};
    Object.keys(map).forEach(function (key) {
      if (key === "format") out.format = "casemap/1";
      else if (key === "edges") out.edges = map.edges.map(each(false));
      else if (key === "hops") out.hops = map.hops.map(each(true));
      else if (key !== "tables") out[key] = map[key];
    });
    return out;
  }

  return { open: open, expand: expand, count: count, has: has, time: time, phase: phase, input: input, cites: cites,
           eachCite: eachCite, firstCite: firstCite, folds: folds, cited: cited, cite: cite, citeFile: citeFile, citeRow: citeRow,
           occurrence: occurrence, occurrences: occurrences, citations: citations };
})();

if (typeof module === "object" && module.exports) module.exports = CaseMapData;
