// Where the walk-through card sits against the colour key and the other corner chrome,
// kept pure so it can be tested outside the browser. The builder inlines this file
// into casemap.html.
//
// The key stays in the bottom-left. A side panel that reaches that band narrows the
// key and the card, stopping a gap short of the panel. A bottom sheet that covers the
// corner lifts the key above the sheet, and the card sits a gap above the key. A menu
// that hangs from the header into the card's column lowers the card's ceiling so the
// card stays below the menu.
//
// During a walk-through the pieces give way in this order: the card's action row,
// then the zoom bar, then the Key. Nothing overlaps, and nothing is drawn outside
// the window. A placement that fails that test is never returned, at any window
// size. When the floor does not fit, the same packing runs again with no floor,
// whether or not the Key is shown. What still does not fit stays hidden: the Key
// first, then the zoom bar, then the action row.
// A toolbar menu may cover the panel or the sheet; that cover is the
// menu. It may not cover the card, the zoom bar, or the Key. The Key folds to one
// line, then the zoom bar sits beside that line,
// then that pair moves to the card's right. A side panel narrows, even to nothing,
// before the card gives up width; the card then narrows down to 128px, enough for
// Back and Next. A toolbar menu that crosses the corner's row takes its width
// from the card, so the zoom bar stays to the left of the menu. The Key hides
// only once the action row and the zoom bar have taken the width that is left.
// The zoom bar hides only once the action row still cannot fit beside it.
// Reopening the Key shows the colours when the action row still fits, and leaves
// the Key folded when showing them would cover Next or Back.
// The phone hides the Key. Hiding it does not turn this order off: the card
// still keeps its action row, and the zoom bar still gives way before the
// card does. A hidden Key takes no width and no height.
var CaseMapChrome = (function () {
  "use strict";

  // The viewer's one-line Key control. #legend.folded is this tall.
  var KEY_LINE = 36;
  // Back and Next need this much card width. A side panel may narrow past this
  // preferred width, down to nothing, when that is what keeps the zoom bar.
  var CARD_MIN = 128;
  var PANEL_MIN = 160;
  // Used when the viewer has not measured the controls yet.
  var LINE_W = 72;
  var ZOOM_W = 162;

  function layout(spec, cornerH) {
    var vw = +spec.vw || 0;
    var vh = +spec.vh || 0;
    var gap = spec.gap == null ? 8 : +spec.gap;
    var margin = spec.margin == null ? 16 : +spec.margin;
    var top = spec.top == null ? 76 : +spec.top;
    cornerH = Math.max(0, +cornerH || 0);
    var cardW = spec.cardW == null ? 360 : Math.max(0, +spec.cardW);
    var blocks = (spec.blocks || []).filter(function (b) {
      return b && b.w > 0 && b.h > 0;
    });

    // The band the key occupies while it sits on the bottom margin. A block that
    // reaches this band from the side is a column; one that starts on the left edge
    // is a sheet and lifts the key instead.
    var bandTop = vh - margin - cornerH;
    var rightLimit = vw - margin;
    blocks.forEach(function (b) {
      if (b.y + b.h < bandTop) return;
      if (b.x <= margin + 8) return;
      rightLimit = Math.min(rightLimit, b.x - gap);
    });
    var legendMax = Math.max(0, Math.round(rightLimit - margin));

    var lift = margin;
    blocks.forEach(function (b) {
      var coversLeft = b.x <= margin + 8 && b.x + b.w >= margin + 24;
      var coversBottom = b.y + b.h >= vh - margin - 2;
      if (coversLeft && coversBottom) lift = Math.max(lift, vh - b.y + gap);
    });

    var cornerTop = vh - lift - cornerH;
    var tourLeft = margin;
    var tourRight = Math.min(tourLeft + cardW, vw - margin);
    blocks.forEach(function (b) {
      if (b.y + b.h < bandTop) return;
      if (b.x <= margin + 8) return;
      if (b.x >= tourLeft + 40 && b.x < tourRight + gap) tourRight = Math.min(tourRight, b.x - gap);
    });
    var maxWidth = Math.max(0, Math.round(tourRight - tourLeft));

    var floorY = cornerTop;
    blocks.forEach(function (b) {
      var over = b.x < tourLeft + maxWidth && b.x + b.w > tourLeft;
      if (!over) return;
      if (b.y + b.h >= vh - margin - 2 && b.y < floorY) floorY = b.y;
    });
    var tourBottom = Math.round(vh - floorY + gap);

    var ceiling = top;
    blocks.forEach(function (b) {
      var over = b.x < tourLeft + maxWidth && b.x + b.w > tourLeft;
      if (!over) return;
      var menuBottom = b.y + b.h;
      if (b.y <= top + 4 && menuBottom + gap > ceiling && menuBottom < floorY) ceiling = menuBottom + gap;
    });
    var maxHeight = Math.max(0, Math.round(vh - tourBottom - ceiling));

    return {
      cornerBottom: Math.round(lift),
      legendMax: legendMax,
      tour: {
        left: Math.round(tourLeft),
        bottom: tourBottom,
        maxWidth: maxWidth,
        maxHeight: maxHeight
      }
    };
  }

  function num(v, fallback) {
    return v == null ? fallback : +v;
  }

  // A right-hand column. A sheet starts on the left edge and is not one of these.
  function isSidePanel(spec, b) {
    if (!b || b.role === "menu" || b.role === "sheet") return false;
    var margin = num(spec.margin, 16);
    if (b.x <= margin + 8) return false;
    return b.x + b.w >= (+spec.vw || 0) - margin - 2;
  }

  function sidePanelOf(spec) {
    var found = null;
    (spec.blocks || []).forEach(function (b) {
      if (isSidePanel(spec, b)) found = b;
    });
    return found;
  }

  // The boxes the viewer draws. Column: the zoom bar on the corner's bottom
  // edge, the key a gap above it. Row (fold "zoom" or "aside"): the key, then
  // the zoom bar, on that edge. The node placer checks the same contract.
  function occupy(spec, placed) {
    var gap = num(spec.gap, 8);
    var margin = num(spec.margin, 16);
    var showKey = !placed || placed.showKey !== false;
    var showZoom = !placed || placed.showZoom !== false;
    var fold = placed && placed.fold;
    var row = fold === "zoom" || fold === "aside";
    var line = fold === "key" || row;
    var legendMax = placed && placed.legendMax != null ? placed.legendMax : (+spec.vw || 0);
    var legendMaxH = placed && placed.legendMaxH != null ? placed.legendMaxH : Infinity;
    var lineW = Math.min(num(spec.lineW, LINE_W), legendMax);
    var lineH = Math.min(num(spec.foldedH, KEY_LINE), legendMaxH);
    var keyW = Math.min(spec.keyW == null ? (+spec.cornerW || 0) : +spec.keyW, legendMax);
    var keyH = Math.min(spec.legendH == null ? (+spec.cornerH || 0) : +spec.legendH, legendMaxH);
    var zoomW = num(spec.zoomW, ZOOM_W);
    var zoomH = Math.max(0, +spec.zoomH || 0);
    var boxes = [];
    var vh = +spec.vh || 0;
    if (spec.walking && placed && placed.tour && placed.tour.maxWidth > 0 && placed.tour.maxHeight > 0) {
      boxes.push({
        name: "card", x: placed.tour.left,
        y: vh - placed.tour.bottom - placed.tour.maxHeight,
        w: placed.tour.maxWidth, h: placed.tour.maxHeight
      });
    }
    var left0 = placed && placed.cornerLeft != null ? placed.cornerLeft : margin;
    var bottom0 = placed ? placed.cornerBottom : margin;
    var zoom = null;
    if (!row) {
      if (showZoom) zoom = { name: "zoom", x: left0, y: vh - bottom0 - zoomH, w: zoomW, h: zoomH };
      if (showKey) {
        var h = line ? lineH : keyH;
        var w = line ? lineW : keyW;
        var y = zoom ? zoom.y - gap - h : vh - bottom0 - h;
        if (w > 0 && h > 0) boxes.push({ name: "key", x: left0, y: y, w: w, h: h });
      }
    } else {
      var parts = [];
      if (showKey) parts.push(lineH);
      if (showZoom) parts.push(zoomH);
      var rowH = parts.length ? Math.max.apply(null, parts) : 0;
      var rowTop = vh - bottom0 - rowH;
      var x = left0;
      if (showKey && lineW > 0 && lineH > 0) {
        boxes.push({ name: "key", x: x, y: rowTop + (rowH - lineH) / 2, w: lineW, h: lineH });
        x += lineW + (showZoom ? gap : 0);
      }
      if (showZoom && zoomW > 0 && zoomH > 0) {
        boxes.push({ name: "zoom", x: x, y: rowTop + (rowH - zoomH) / 2, w: zoomW, h: zoomH });
      }
    }
    if (zoom && zoom.w > 0 && zoom.h > 0) boxes.push(zoom);
    (spec.blocks || []).forEach(function (b) {
      if (!b || b.w <= 0 || b.h <= 0) return;
      var box = { name: b.role || "block", x: b.x, y: b.y, w: b.w, h: b.h };
      if (placed && placed.panelWidth != null && isSidePanel(spec, b) && placed.panelWidth < b.w) {
        box = {
          name: "panel", x: (+spec.vw || 0) - margin - placed.panelWidth,
          y: b.y, w: placed.panelWidth, h: b.h
        };
      }
      if (box.w > 0 && box.h > 0) boxes.push(box);
    });
    return boxes;
  }

  function overlaps(a, b) {
    var x = Math.min(a.x + a.w, b.x + b.w) - Math.max(a.x, b.x);
    var y = Math.min(a.y + a.h, b.y + b.h) - Math.max(a.y, b.y);
    return x > 0.5 && y > 0.5;
  }

  // The toolbar menu drops over the panel or the sheet. That pair is not a clash.
  function menuOverPanel(a, b) {
    var pair = [a.name, b.name].sort().join("/");
    return pair === "menu/panel" || pair === "menu/sheet";
  }

  function fits(spec, placed) {
    var boxes = occupy(spec, placed);
    var vw = +spec.vw || 0;
    var vh = +spec.vh || 0;
    var top = num(spec.top, 76);
    for (var i = 0; i < boxes.length; i++) {
      var a = boxes[i];
      if (a.x < -0.5 || a.y < -0.5 || a.x + a.w > vw + 0.5 || a.y + a.h > vh + 0.5) return false;
      // The menu hangs out of the header. The card, the key and the zoom bar do not.
      if ((a.name === "card" || a.name === "key" || a.name === "zoom") && a.y < top - 0.5) return false;
      for (var j = i + 1; j < boxes.length; j++) {
        if (menuOverPanel(a, boxes[j])) continue;
        if (overlaps(a, boxes[j])) return false;
      }
    }
    return true;
  }

  function withPanel(spec, panelW) {
    var margin = num(spec.margin, 16);
    var blocks = (spec.blocks || []).map(function (b) {
      if (!isSidePanel(spec, b)) return b;
      var w = Math.max(0, panelW);
      var copy = {};
      for (var k in b) if (Object.prototype.hasOwnProperty.call(b, k)) copy[k] = b[k];
      copy.w = w;
      copy.x = (+spec.vw || 0) - margin - w;
      return copy;
    });
    var next = {};
    for (var key in spec) if (Object.prototype.hasOwnProperty.call(spec, key)) next[key] = spec[key];
    next.blocks = blocks;
    return next;
  }

  // The card takes the column down to the corner's bottom edge. That edge is the
  // margin, unless a sheet has lifted the corner: then the card and the row share
  // it, one gap above the sheet. A second gap here leaves the action row short.
  function asideGeometry(spec) {
    var gap = num(spec.gap, 8);
    var aside = layout(spec, 0);
    var vh = +spec.vh || 0;
    var ceiling = vh - aside.tour.bottom - aside.tour.maxHeight;
    aside.tour.bottom = aside.cornerBottom;
    aside.tour.maxHeight = Math.max(0, Math.round(vh - aside.cornerBottom - ceiling));
    aside.cornerLeft = aside.tour.left + aside.tour.maxWidth + gap;
    aside.fold = "aside";
    return aside;
  }

  // Share the bottom band: the card, then the key and the zoom bar, stopping
  // a gap short of a side panel. Narrow that panel only as far as minPanel.
  function packRow(spec, floor, showKey, showZoom, minPanel) {
    var gap = num(spec.gap, 8);
    var margin = num(spec.margin, 16);
    var vw = +spec.vw || 0;
    var lineW = Math.max(0, num(spec.lineW, LINE_W));
    var zoomW = Math.max(0, num(spec.zoomW, ZOOM_W));
    var cardWant = spec.cardW == null ? 360 : Math.max(0, +spec.cardW);
    var row = (showKey ? lineW : 0) + (showKey && showZoom ? gap : 0) + (showZoom ? zoomW : 0);
    var panel = sidePanelOf(spec);
    var panelW = panel ? panel.w : null;
    if (panel) {
      // Keep the card at its full width while the panel can still narrow.
      // Only once the panel is at minPanel does the card give up width.
      var tail = row > 0 ? gap + row : 0;
      var fullCard = Math.floor(vw - margin - gap - (margin + cardWant + tail));
      if (fullCard >= minPanel) {
        if (panel.w > fullCard) panelW = fullCard;
      } else if (panel.w > minPanel) {
        panelW = minPanel;
      }
    }
    var used = panel && panelW < panel.w ? withPanel(spec, panelW) : spec;
    var placed = asideGeometry(used);
    var limit = vw - margin;
    var vh = +spec.vh || 0;
    var top = num(spec.top, 76);
    var rowH = Math.max(num(spec.foldedH, KEY_LINE), Math.max(0, +spec.zoomH || 0));
    // The row may have been lifted off the bottom margin. A menu that crosses
    // that lifted row still takes the width, the same as one that reaches the
    // bottom band. A menu that hangs from the header takes it too: widening
    // the card under that menu collapses the card's height.
    var rowTop = vh - placed.cornerBottom - rowH;
    var rowBottom = vh - placed.cornerBottom;
    (used.blocks || []).forEach(function (b) {
      if (!b || b.w <= 0 || b.h <= 0 || b.x <= margin + 8) return;
      var crossesRow = b.y < rowBottom - 0.5 && b.y + b.h > rowTop + 0.5;
      var reachesBand = b.y + b.h >= vh - margin - rowH;
      var hangs = b.y <= top + 4 && b.y + b.h > top;
      if (!crossesRow && !reachesBand && !hangs) return;
      limit = Math.min(limit, b.x - gap);
    });
    var room = limit - placed.tour.left;
    var cardW = row > 0 ? room - gap - row : Math.min(placed.tour.maxWidth, room);
    cardW = Math.min(cardWant, cardW);
    if (cardW + 0.5 < CARD_MIN) return null;
    cardW = Math.floor(cardW);
    if (cardW + 0.5 < placed.tour.maxWidth) {
      var againSpec = {};
      for (var k in used) if (Object.prototype.hasOwnProperty.call(used, k)) againSpec[k] = used[k];
      againSpec.cardW = cardW;
      var again = asideGeometry(againSpec);
      placed.tour.maxHeight = again.tour.maxHeight;
      placed.tour.bottom = again.tour.bottom;
      placed.cornerBottom = again.cornerBottom;
      placed.legendMax = again.legendMax;
    }
    if (placed.tour.maxHeight + 0.5 < floor) return null;
    placed.tour.maxWidth = cardW;
    if (showKey || showZoom) {
      placed.cornerLeft = placed.tour.left + cardW + gap;
      placed.fold = "aside";
    } else {
      delete placed.cornerLeft;
      delete placed.fold;
    }
    if (showKey) placed.legendMax = Math.max(placed.legendMax, Math.ceil(lineW));
    if (!showKey) placed.showKey = false;
    if (!showZoom) placed.showZoom = false;
    if (panel && panelW < panel.w) placed.panelWidth = panelW;
    if (!fits(spec, placed)) return null;
    return placed;
  }

  function pack(spec, floor) {
    var keyOn = spec.keyShown !== false;
    var floors = [PANEL_MIN, 0];
    var i;
    if (keyOn) {
      for (i = 0; i < floors.length; i++) {
        var both = packRow(spec, floor, true, true, floors[i]);
        if (both) return both;
      }
    }
    for (i = 0; i < floors.length; i++) {
      var zoomOnly = packRow(spec, floor, false, true, floors[i]);
      if (zoomOnly) return zoomOnly;
    }
    // The Key hides before the zoom bar. A shown Key means the zoom bar is shown
    // too, so there is no key-only candidate.
    return packRow(spec, floor, false, false, 0);
  }

  // Idle map: there is no action row, so the Key and the zoom bar take the band
  // from the left. The panel narrows, even to nothing, before either hides.
  // The Key hides first. A shown Key means the zoom bar is shown too.
  function packIdle(spec, showKey, showZoom) {
    var gap = num(spec.gap, 8);
    var margin = num(spec.margin, 16);
    var vw = +spec.vw || 0;
    var vh = +spec.vh || 0;
    var lineW = showKey ? Math.max(0, num(spec.lineW, LINE_W)) : 0;
    var lineH = showKey ? Math.max(0, num(spec.foldedH, KEY_LINE)) : 0;
    var zoomW = showZoom ? Math.max(0, num(spec.zoomW, ZOOM_W)) : 0;
    var zoomH = showZoom ? Math.max(0, +spec.zoomH || 0) : 0;
    if (showKey && (lineW <= 0 || lineH <= 0)) return null;
    if (showZoom && (zoomW <= 0 || zoomH <= 0)) return null;
    var row = lineW + (showKey && showZoom ? gap : 0) + zoomW;
    if (row <= 0) return null;
    var panel = sidePanelOf(spec);
    var panelW = panel ? panel.w : null;
    if (panel) {
      var roomForPanel = Math.floor(vw - margin - margin - row - gap);
      if (roomForPanel < 0) roomForPanel = 0;
      if (panel.w > roomForPanel) panelW = roomForPanel;
    }
    var used = panel && panelW < panel.w ? withPanel(spec, panelW) : spec;
    var placed = layout(used, 0);
    var rowH = Math.max(lineH, zoomH);
    placed.tour.maxWidth = 0;
    placed.tour.maxHeight = 0;
    placed.cornerLeft = margin;
    placed.fold = "aside";
    if (showKey) placed.legendMax = Math.max(placed.legendMax, Math.ceil(lineW));
    if (!showKey) placed.showKey = false;
    if (!showZoom) placed.showZoom = false;
    if (panel && panelW < panel.w) placed.panelWidth = panelW;
    var limit = vw - margin;
    var rowTop = vh - placed.cornerBottom - rowH;
    var rowBottom = vh - placed.cornerBottom;
    (used.blocks || []).forEach(function (b) {
      if (!b || b.w <= 0 || b.h <= 0 || b.x <= margin + 8) return;
      var crossesRow = b.y < rowBottom - 0.5 && b.y + b.h > rowTop + 0.5;
      var reachesBand = b.y + b.h >= vh - margin - rowH;
      if (!crossesRow && !reachesBand) return;
      limit = Math.min(limit, b.x - gap);
    });
    if (limit - margin + 0.5 < row) return null;
    if (!fits(spec, placed)) return null;
    return placed;
  }

  // No card, no zoom bar, no Key. This is the last resort, so a candidate that
  // overlaps or leaves the window is never what place() returns.
  function clearChrome(spec) {
    var margin = num(spec.margin, 16);
    return {
      cornerBottom: margin,
      legendMax: 0,
      showKey: false,
      showZoom: false,
      tour: { left: margin, bottom: margin, maxWidth: 0, maxHeight: 0 }
    };
  }

  function place(spec) {
    var gap = num(spec.gap, 8);
    var margin = num(spec.margin, 16);
    var cornerH = Math.max(0, +spec.cornerH || 0);
    var keyOn = spec.keyShown !== false;
    var walking = !!spec.walking && spec.legendH != null && spec.zoomH != null
      && spec.cardNeed != null && spec.cardFloor != null;
    if (!walking) {
      // A hidden Key takes no height. The idle corner is whatever was measured.
      var idle = layout(spec, keyOn ? cornerH : 0);
      if (!keyOn) idle.showKey = false;
      if (fits(spec, idle)) return idle;
      // No card to reserve. The Key folds into the band beside the zoom bar,
      // and hides first when that row does not fit.
      if (keyOn) {
        var bothIdle = packIdle(spec, true, true);
        if (bothIdle) return bothIdle;
      }
      var zoomIdle = packIdle(spec, false, true);
      if (zoomIdle) return zoomIdle;
      return clearChrome(spec);
    }

    var legendH = keyOn ? Math.max(0, +spec.legendH || 0) : 0;
    var zoomH = Math.max(0, +spec.zoomH || 0);
    var line = !keyOn ? 0 : (spec.foldedH == null ? KEY_LINE : Math.max(0, +spec.foldedH));
    var floor = Math.max(0, +spec.cardFloor || 0);
    // The card wants its own height and the same margin of air the corner keeps.
    // Less than that, and the body is squeezed against the header.
    var need = Math.max(floor, +spec.cardNeed || 0) + margin;
    var openH = (keyOn ? legendH + gap : 0) + zoomH;

    function ready(p, minH) {
      return p.tour.maxHeight + 0.5 >= minH && p.tour.maxWidth + 0.5 >= CARD_MIN && fits(spec, p);
    }
    // A hidden key stays out of every returned placement, including one that
    // was built for a visible key and then rejected.
    function hideKey(p) {
      if (!keyOn && p) p.showKey = false;
      return p;
    }

    if (keyOn && spec.keyOpen) {
      var held = layout(spec, openH);
      if (ready(held, floor)) {
        if (held.tour.maxHeight < need) held.fold = "open";
        return held;
      }
    }

    if (keyOn) {
      var open = layout(spec, openH);
      if (ready(open, need)) return open;

      var stacked = layout(spec, line + gap + zoomH);
      stacked.fold = "key";
      if (ready(stacked, floor)) return stacked;

      var row = layout(spec, Math.max(line, zoomH));
      row.fold = "zoom";
      if (ready(row, floor)) return row;
    } else {
      // No key: the corner is the zoom bar alone. It keeps its place only
      // while the action row still fits above it.
      var zoomCol = hideKey(layout(spec, zoomH));
      if (ready(zoomCol, floor)) return zoomCol;
    }

    var aside = hideKey(asideGeometry(spec));
    if (ready(aside, floor)) return aside;

    var packed = pack(spec, floor);
    if (packed) return packed;
    // The floor does not fit. Pack with no floor whether or not the Key is
    // shown. The Key hides first, then the zoom bar, then the action row.
    // What still does not clear stays hidden: the rejected candidate is not returned.
    var bare = pack(spec, 0);
    if (bare) return bare;
    return clearChrome(spec);
  }

  var api = { place: place };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  return api;
})();
