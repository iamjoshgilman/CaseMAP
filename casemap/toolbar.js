// How the viewer's toolbar gives way as the window narrows, kept pure so it can be
// tested outside the browser. The builder inlines this file into casemap.html.
//
// The bar is three regions: the brand, the search, and the controls, with `gap` between
// them. `items` are the controls in visual order; `itemGap` is the space between them.
// An item with `pin` stays on the bar (the panel button). The others may move into one
// overflow, from the right, and the first one that leaves is replaced by the overflow
// button (`more`). A later one just leaves.
//
// What gives way, in order:
//   1. The search shrinks from searchMax down to searchFloor.
//   2. Unpinned controls leave, rightmost first, and only when that makes the bar shorter.
//   3. The case name shrinks down to caseMin, then drops, and its separator (`sep`) with it.
// The product name is only ever reserved in full. Room left over is given back in the
// reverse order: the case name, then a control, then the search. Whatever remains is
// slack the viewer can use to centre the search.
var CaseMapToolbar = (function () {
  "use strict";

  function plan(spec) {
    var bar = +spec.bar || 0;
    var gap = +spec.gap || 0;
    var product = +spec.product || 0;
    var sep = +spec.sep || 0;
    var caseFull = Math.max(0, +spec.caseFull || 0);
    var caseMin = Math.max(0, +spec.caseMin || 0);
    var searchMax = Math.max(0, +spec.searchMax || 0);
    var searchFloor = Math.min(Math.max(0, +spec.searchFloor || 0), searchMax);
    var itemGap = +spec.itemGap || 0;
    var more = Math.max(0, +spec.more || 0);
    var unpinned = [], pinned = [];
    (spec.items || []).forEach(function (it) {
      if (!it || !(it.w > 0)) return;
      (it.pin ? pinned : unpinned).push(it);
    });

    function cluster(kept) {
      var parts = [];
      var i;
      for (i = 0; i < kept; i++) parts.push(unpinned[i].w);
      if (kept < unpinned.length) parts.push(more);
      for (i = 0; i < pinned.length; i++) parts.push(pinned[i].w);
      if (!parts.length) return 0;
      var sum = 0;
      for (i = 0; i < parts.length; i++) sum += parts[i];
      return sum + itemGap * (parts.length - 1);
    }
    function total(search, caseW, kept) {
      var brand = product + (caseW > 0 ? sep + caseW : 0);
      var c = cluster(kept);
      var regions = c > 0 ? 3 : 2;
      return brand + search + c + gap * (regions - 1);
    }

    var search = searchMax;
    var caseW = caseFull;
    var kept = unpinned.length;
    var guard = 0;
    while (guard++ < 80) {
      var over = total(search, caseW, kept) - bar;
      if (over > 0) {
        if (search > searchFloor) { search -= Math.min(over, search - searchFloor); continue; }
        if (kept > 0 && total(search, caseW, kept - 1) < total(search, caseW, kept)) { kept -= 1; continue; }
        if (caseW > caseMin) { caseW = Math.max(caseMin, caseW - over); continue; }
        if (caseW > 0) { caseW = 0; continue; }
        break;
      }
      var room = -over;
      if (caseW < caseFull) {
        var next = caseW;
        if (caseW === 0) {
          var can = room - sep;
          if (caseFull > 0 && can >= Math.min(caseMin, caseFull)) next = Math.min(caseFull, can);
        } else if (room > 0) next = Math.min(caseFull, caseW + room);
        if (next !== caseW) { caseW = next; continue; }
      }
      if (kept < unpinned.length && total(search, caseW, kept + 1) <= bar) { kept += 1; continue; }
      if (room > 0 && search < searchMax) { search += Math.min(room, searchMax - search); continue; }
      break;
    }
    return {
      search: search,
      case: caseW,
      overflow: unpinned.slice(kept).map(function (it) { return it.id; }),
      controls: cluster(kept),
      fits: total(search, caseW, kept) <= bar
    };
  }

  var api = { plan: plan };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  return api;
})();
