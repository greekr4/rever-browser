// Where the caret of the focused editable is, in CSS pixels of the top frame's viewport:
// [left, top, lineHeight, fontSize], or null when it cannot be found.
//
// Servo's Range rects cannot locate an offset in a text node. Measure an empty
// inline box at the selection, with canvas re-layout as a fallback.
(() => {
  "use strict";
  // Text that may break before any character, punctuation that may not start a line,
  // and an opening bracket that may not end one.
  const CJK = /[⺀-鿿가-힣豈-﫿︰-﹏＀-￮]/;
  const NO_START = /[)\]}%‰℃.,;:!?、。，．：；！？…‥〕〉》」』】]/;
  const NO_END = /[([{「『（〈《【]/;
  // Elements whose children stay on the line they are in, and elements that take
  // room on a line without their children being text.
  const INLINE = /^(inline|contents|ruby|ruby-base|ruby-text|ruby-text-container|table-row|table-row-group|table-header-group|table-footer-group|table-column|table-column-group)$/;
  const ATOMIC = /^(IMG|VIDEO|CANVAS|INPUT|BUTTON|SELECT|TEXTAREA|IFRAME|SVG|MATH|OBJECT|EMBED)$/;

  // Down through the frames the focus is in, as far as they are same-origin: the
  // caret belongs to the innermost document, and a frame's viewport starts inside
  // its border.
  let doc = document;
  let frameLeft = 0;
  let frameTop = 0;
  for (let depth = 0; depth < 16; depth++) {
    const el = doc.activeElement;
    if (!el || (el.tagName !== "IFRAME" && el.tagName !== "FRAME")) break;
    let inner;
    try {
      inner = el.contentWindow;
      if (!inner) break;
      void inner.document;
    } catch (_) {
      break;
    }
    const box = el.getBoundingClientRect();
    const frameStyle = doc.defaultView.getComputedStyle(el);
    frameLeft += box.left + el.clientLeft + (parseFloat(frameStyle.paddingLeft) || 0);
    frameTop += box.top + el.clientTop + (parseFloat(frameStyle.paddingTop) || 0);
    doc = inner.document;
  }
  const el = doc.activeElement;
  const sel = doc.getSelection();
  const focus = sel?.focusNode;
  if (!el?.isContentEditable || !focus || !el.contains(focus)) return null;
  const offset = sel.focusOffset;
  const view = doc.defaultView;
  // The computed style of each element is asked for more than once on the way down.
  const sheets = new Map();
  const style = (node) => {
    if (!sheets.has(node)) sheets.set(node, view.getComputedStyle(node));
    return sheets.get(node);
  };

  const measuredCaret = () => {
    const isText = focus.nodeType === 3;
    const parent = isText ? focus.parentElement : focus;
    if (!parent?.isContentEditable) return null;
    const sheet = style(parent);
    const size = parseFloat(sheet.fontSize);
    const height = parseFloat(sheet.lineHeight) || 1.2 * size;
    if (!(size > 0) || (sheet.writingMode && sheet.writingMode !== "horizontal-tb")) return null;

    const marker = doc.createElement("span");
    // An empty inline does not take space or add the break opportunity an inline-block
    // would. Align its zero-height box with the top of the actual line.
    marker.style.cssText = "all:unset!important;display:inline!important;vertical-align:top!important;" +
      "font-size:0!important;line-height:0!important";
    const anchor = sel.anchorNode;
    const anchorOffset = sel.anchorOffset;
    let suffix;
    try {
      let next = parent.childNodes[offset] || null;
      if (isText) {
        next = focus;
        if (offset === focus.length) next = focus.nextSibling;
        else if (offset > 0) next = suffix = focus.splitText(offset);
      }
      parent.insertBefore(marker, next);
      const rect = marker.getClientRects()[0];
      return rect ? [frameLeft + rect.left, frameTop + rect.top, height, size] : null;
    } catch (_) {
      return null;
    } finally {
      marker.remove();
      if (suffix) {
        focus.appendData(suffix.data);
        suffix.remove();
      }
      // Keep the original text node and selection direction. Most carets never
      // move during measurement, so avoid writing to the selection in that case.
      if (sel.anchorNode !== anchor || sel.anchorOffset !== anchorOffset ||
          sel.focusNode !== focus || sel.focusOffset !== offset) {
        sel.setBaseAndExtent(anchor, anchorOffset, focus, offset);
      }
    }
  };
  const measured = measuredCaret();
  if (measured) return measured;

  const context = doc.createElement("canvas").getContext("2d");
  if (!context) return null;
  let face = "";
  const advance = (text, next) => {
    if (next !== face) {
      context.font = next;
      face = next;
    }
    return context.measureText(text).width;
  };

  // The block the caret's line is in: the nearest ancestor that is not inline.
  let block = focus;
  while (block.nodeType !== 1 || INLINE.test(style(block).display)) {
    block = block.parentNode;
  }
  const box = block.getBoundingClientRect();
  const sheet = style(block);
  const px = (name) => parseFloat(sheet[name]) || 0;
  const insetX = px("borderLeftWidth") + px("paddingLeft");
  const insetY = px("borderTopWidth") + px("paddingTop");
  const width = box.width - insetX - px("borderRightWidth") - px("paddingRight");
  const height = box.height - insetY - px("borderBottomWidth") - px("paddingBottom");

  // What the block holds, in order: runs of text that may break before them, forced
  // breaks, boxes that are one piece, and blocks nested in this one.
  const items = [];
  let caret = -1;
  let before;
  let after;
  let visited = 0;
  const mark = () => {
    if (caret < 0) caret = items.length;
  };
  const runs = (node, from, to) => {
    const sheet = style(node.parentNode);
    // In `pre` and `nowrap` nothing wraps. There and in `pre-wrap` and `break-spaces`
    // every space keeps its width; elsewhere a run of them is one space.
    const space = sheet.whiteSpace;
    const stiff = space === "pre" || space === "nowrap";
    const kept = stiff || space === "pre-wrap" || space === "break-spaces";
    const text = kept
      ? node.data.slice(from, to)
      : node.data.slice(from, to).replace(/[ \t\n\r\f]+/g, " ");
    const font = sheet.fontStyle + " " + sheet.fontWeight + " " + sheet.fontSize + " " + sheet.fontFamily;
    const spacing = parseFloat(sheet.letterSpacing) || 0;
    const keep = sheet.wordBreak === "keep-all";
    const every = sheet.wordBreak === "break-all";
    let start = 0;
    for (let i = 1; i <= text.length; i++) {
      const last = text[i - 1];
      const next = text[i];
      const brk =
        !stiff &&
        i < text.length &&
        !NO_START.test(next) &&
        !NO_END.test(last) &&
        (every || last === " " || last === "-" || (!keep && (CJK.test(last) || CJK.test(next))));
      if (!brk && i < text.length) continue;
      const part = text.slice(start, i);
      const run = {
        text: part,
        size: parseFloat(sheet.fontSize) || 16,
        lineHeight: sheet.lineHeight,
        w: advance(part, font) + spacing * part.length,
        // The spaces at its end, which may hang past the edge of a line.
        hang: part.endsWith(" ") ? advance(" ", font) : 0,
      };
      items.push(run);
      if (caret < 0) before = run;
      else after = after || run;
      start = i;
    }
  };
  // A block too large to walk through in a key press is given up on.
  const walk = (node) => {
    if (++visited > 5000) throw new Error("too large");
    if (node.nodeType === 3) {
      if (node === focus) {
        runs(node, 0, sel.focusOffset);
        mark();
        runs(node, sel.focusOffset, node.length);
      } else {
        runs(node, 0, node.length);
      }
      return;
    }
    if (node.nodeType !== 1) return;
    if (node.tagName === "BR") {
      items.push({ br: true });
      return;
    }
    const display = node === block ? "inline" : style(node).display;
    if (display === "none") return;
    if (!INLINE.test(display)) {
      const rect = node.getBoundingClientRect();
      items.push(ATOMIC.test(node.tagName) || display.startsWith("inline-") ? { w: rect.width } : { h: rect.height });
      return;
    }
    const kids = node.childNodes;
    for (let i = 0; i < kids.length; i++) {
      if (node === focus && i === sel.focusOffset) mark();
      walk(kids[i]);
    }
    if (node === focus) mark();
  };
  try {
    walk(block);
  } catch (_) {
    return null;
  }
  if (caret < 0) return null;
  // A forced break at the very end of a block adds no line.
  if (items.length && items[items.length - 1].br) items.pop();
  const run = before || after || { size: px("fontSize") || 16, lineHeight: sheet.lineHeight };

  // Lay the runs out again, line by line, and see where the caret fell.
  const lines = [0];
  let at;
  let x = 0;
  let down = 0;
  let blocks = 0;
  for (let i = 0; i <= items.length; i++) {
    if (i === caret) at = { line: lines.length - 1, x: x, down: down };
    if (i === items.length) break;
    const item = items[i];
    if (item.br) {
      lines.push(0);
      x = 0;
      continue;
    }
    if (item.h !== undefined) {
      if (x > 0) lines.push(0);
      down += item.h;
      blocks += item.h;
      x = 0;
      continue;
    }
    if (x > 0 && x + item.w - item.hang > width) {
      lines.push(0);
      x = 0;
    }
    // A space that wrapped to the start of its line takes no room.
    if (x > 0 || item.hang < item.w) x += item.w;
    lines[lines.length - 1] = x;
  }

  let lineHeight = parseFloat(run.lineHeight);
  if (!(lineHeight > 0)) {
    // "normal" follows the font: a block that grew to fit its lines says how tall they are.
    lineHeight = (height - blocks) / lines.length;
    if (!(lineHeight >= 0.8 * run.size && lineHeight <= 2 * run.size)) lineHeight = 1.2 * run.size;
  }
  const slack = width - lines[at.line];
  const shift =
    sheet.textAlign === "center" ? slack / 2 : sheet.textAlign === "right" || sheet.textAlign === "end" ? slack : 0;
  const indent = at.line === 0 ? parseFloat(sheet.textIndent) || 0 : 0;
  return [
    frameLeft + box.left + insetX + at.x + indent + shift - block.scrollLeft,
    frameTop + box.top + insetY + at.line * lineHeight + at.down - block.scrollTop,
    lineHeight,
    run.size,
  ];
})()
