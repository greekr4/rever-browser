// Finds text on the page for the find bar: selects one match, scrolls to it and answers
// with [its number from 1, how many there are, where the search stands]. It counts up to
// `limit` + 1 and reaches the first `limit`.
//
// `step` goes on by that many matches from the marked one, back when it is negative.
// With 0 it searches for a new text, from `place` on when that is given: the third number
// of the answer before. Without one it starts at the selection. `null` ends the search.
// `covered` is the height of the page that is hidden at its lower edge.
//
// A long search stops after `piece` milliseconds, so the page can go on, and answers `true`.
// The rest of it waits as `document[Symbol.for(rest)]`: a call of that goes on.
//
// Nothing else is left in the page: the marked match is the selection itself, read again at
// every search, so a page that changed or was loaded again is searched as it is.
(query, step, place, limit, covered, piece, rest) => {
  "use strict";
  const REST = Symbol.for(rest);
  // A search that waits is over once another one starts.
  delete document[REST];
  // Elements drawn as one box. The text in them is no text of the page (a video's
  // fallback, a drawing) or is held elsewhere (a field), and it ends the line of text.
  const BOX = /^(br|hr|img|input|textarea|select|video|audio|canvas|object|embed|svg|meter|progress|iframe)$/;

  // Upper and lower case count the same and so does every white space. The length stays,
  // so a place in the result is the same place in `text`. A capital sigma is lowered by
  // its place in the word, so both small ones count the same too.
  const fold = (text) => {
    const spaced = text.replace(/\s/g, " ");
    let lower = spaced.toLowerCase();
    if (lower.length !== spaced.length) {
      lower = Array.from(spaced, (char) => {
        const low = char.toLowerCase();
        return low.length === char.length ? low : char;
      }).join("");
    }
    return lower.replace(/ς/g, "σ");
  };
  const styleOf = (el) => el.ownerDocument.defaultView.getComputedStyle(el);
  // What every node has. A form gives its field of that name for `form.childNodes`.
  const of = (node, name) => Reflect.get(Object.getPrototypeOf(node), name, node);
  // The element a node is drawn in: its parent, or the host when it is right under a
  // shadow root.
  const holder = (node) => of(node, "parentElement") || node.getRootNode().host;

  // A letter and its marks or the letters of a Korean syllable, one by one, as the name of a
  // file from a Mac has them.
  const APART = /(?:[\u1100-\u1112][\u1161-\u1175][\u11a8-\u11c2]?|[\uac00-\ud7a3][\u11a8-\u11c2])\p{M}*|.\p{M}+/gsu;
  // The text with each of them as one character, and what gives for a place in it the one in
  // `text`. That is asked for one place after the other.
  const compose = (text) => {
    if (text.normalize("NFC") === text) return [text, (index) => index];
    let whole = "";
    let from = 0;
    const joined = [];
    for (const { 0: part, index } of text.matchAll(APART)) {
      const one = part.normalize("NFC");
      if (one === part) continue;
      whole += text.slice(from, index);
      from = index + part.length;
      joined.push({ start: whole.length, end: whole.length + one.length, after: from });
      whole += one;
    }
    whole += text.slice(from);
    // What is left to change are single characters that have another one for the same.
    const same = whole.normalize("NFC");
    let next = 0;
    return [same.length === whole.length ? same : whole, (index) => {
      while (next < joined.length && joined[next].start < index) next++;
      if (!next) return index;
      const { end, after } = joined[next - 1];
      // A match that ends inside of a character ends behind it.
      return after + Math.max(index - end, 0);
    }];
  };

  const wanted = fold(query.normalize("NFC").replace(/\s+/g, " "));

  if (step === null) {
    // The mark goes and its place stays, for the caret and for the next search. A
    // selection of another text is the user's own.
    const bare = (text) => text.replace(/\s/g, "");
    const end = (doc) => {
      const selection = doc?.getSelection();
      if (selection?.rangeCount &&
        bare(fold(String(selection).normalize("NFC"))) === bare(wanted)) {
        selection.collapseToStart();
      }
      for (const frame of doc?.getElementsByTagName("iframe") ?? []) end(frame.contentDocument);
    };
    end(document);
    return null;
  }

  // The documents searched, the page and its frames of the same origin, each with the
  // frame it is in.
  const docs = new Map();
  // Whether a document is still shown. The page goes on between two pieces.
  const isShown = (doc) => {
    const frame = docs.get(doc);
    return docs.has(doc) && (!frame ||
      frame.isConnected && frame.contentDocument === doc && isShown(frame.ownerDocument));
  };
  const GONE = "gone";
  let until;
  const found = [];
  // Places are counted in the characters of the text walked through. `here` is the one
  // where the selection starts, `held` its node and offset.
  let walked = 0;
  let held;
  let here;

  // The text since the last break, white space collapsed as the page draws it, and the
  // pieces of text nodes it was put together from: `text` from `at` on is `node` from
  // `from` on, and `data` was the whole text of `node`.
  let text = "";
  let pieces = [];
  const add = (node) => {
    const data = node.data;
    const spaced = !text || /\s/.test(text[text.length - 1]);
    let from = spaced ? data.search(/\S|$/) : 0;
    if (node === held?.node) here = walked + text.length;
    const gap = /\s{2,}/g;
    while (from < data.length) {
      gap.lastIndex = from;
      const run = gap.exec(data);
      const to = run ? run.index + 1 : data.length;
      if (node === held?.node && held.offset >= from) {
        here = walked + text.length + Math.min(held.offset, to) - from;
      }
      pieces.push({ node, data, from, at: text.length });
      text += data.slice(from, to);
      from = run ? gap.lastIndex : data.length;
    }
  };

  // Whether the text right in an element is drawn, asked once for each.
  const drawn = new Map();
  const isDrawn = (el) => {
    if (!drawn.has(el)) {
      const style = styleOf(el);
      drawn.set(el, style.visibility === "visible" &&
        (style.display === "contents" || el.getClientRects().length > 0));
    }
    return drawn.get(el);
  };
  const isSeen = ({ node }) => node.isConnected && isDrawn(holder(node));

  // The end of a line of text: its matches are taken and the next line starts.
  const endLine = () => {
    const [composed, inText] = compose(text);
    const line = fold(composed);
    let piece = 0;
    const spot = (index) => {
      while (piece + 1 < pieces.length && pieces[piece + 1].at <= index) piece++;
      const { node, from, at } = pieces[piece];
      return { node, offset: from + index - at };
    };
    let at = line.indexOf(wanted);
    while (at >= 0 && found.length <= limit) {
      const from = inText(at);
      const start = spot(from);
      const first = piece;
      const end = spot(inText(at + wanted.length) - 1);
      end.offset++;
      const parts = pieces.slice(first, piece + 1);
      if (parts.every(isSeen)) found.push({ start, end, at: walked + from, parts });
      at = line.indexOf(wanted, at + wanted.length);
    }
    walked += text.length;
    text = "";
    pieces = [];
  };

  const visit = function* (el) {
    if (performance.now() >= until) {
      yield;
      // It may be out of the page by now, or in one that is not searched.
      if (!el.isConnected || !docs.has(el.ownerDocument)) return;
      if (!isShown(el.ownerDocument)) throw GONE;
    }
    const display = styleOf(el).display;
    if (display === "none") return;
    const tag = of(el, "localName");
    const inline = (display === "inline" || display === "contents") && !BOX.test(tag);
    if (!inline) endLine();
    if (tag === "iframe") {
      if (el.clientWidth && el.clientHeight) yield* search(el.contentDocument, el);
    } else if (!BOX.test(tag)) {
      const slotted = tag === "slot" ? el.assignedNodes({ flatten: true }) : [];
      const closed = tag === "details" && !el.open;
      const root = of(el, "shadowRoot") || el;
      let index = 0;
      // A list of its own: the page may take nodes out between two pieces.
      for (const node of slotted.length ? slotted : [...of(root, "childNodes")]) {
        if (found.length > limit) return;
        if (el === held?.node && index++ === held.offset) here = walked + text.length;
        if (!node.isConnected || !slotted.length && of(node, "parentNode") !== root) continue;
        if (closed && of(node, "localName") !== "summary") continue;
        const type = of(node, "nodeType");
        if (type === 3 || type === 4) add(node);
        else if (type === 1) yield* visit(node);
      }
      if (el === held?.node) here ??= walked + text.length;
    }
    if (!inline) endLine();
  };
  // `null` is a frame of another origin.
  const search = function* (doc, frame) {
    if (!doc?.documentElement) return;
    docs.set(doc, frame);
    const selection = doc.getSelection();
    if (!held && selection?.rangeCount) {
      const range = selection.getRangeAt(0);
      held = { node: range.startContainer, offset: range.startOffset };
    }
    try {
      yield* visit(doc.documentElement);
    } catch (error) {
      // The frame went away or shows another page. The text that was read last is of it.
      if (error !== GONE) throw error;
      text = "";
      pieces = [];
      if (frame && !isShown(frame.ownerDocument)) throw GONE;
    }
  };

  // Brings a match on the screen when it is not, in every box that scrolls around it and
  // out through the frames. Servo has no rect for a piece of text, so the place in a text
  // of many lines is estimated from the text before it.
  // shortcut: a line that does not wrap counts 0.6 em for each character, use the rect of
  // the match when Servo has one.
  const reveal = ({ node, offset }) => {
    let el = holder(node);
    let view = el.ownerDocument.defaultView;
    const style = styleOf(el);
    const box = el.getBoundingClientRect();
    const scrolls = el !== el.ownerDocument.scrollingElement &&
      el.clientHeight > 0 && el.scrollHeight > el.clientHeight;
    const height = scrolls ? el.scrollHeight : box.height;
    const over = scrolls ? el.scrollTop : 0;
    // From the corner of `el` to the match.
    let x = Math.min(box.width, view.innerWidth) / 2;
    let y = height / 2 - over;
    const size = parseFloat(style.fontSize) || 16;
    const kept = /^(pre|break-spaces)/.test(style.whiteSpace);
    const unwrapped = style.whiteSpace === "pre";
    if (height > 3 * size || unwrapped) {
      // The text on one side of the node up to the nearest element with a box, and that.
      const beside = (way) => {
        let more = "";
        let next = node[way];
        for (; next; next = next[way]) {
          if (next.nodeType === 1 && next.getClientRects().length) break;
          const data = next.nodeType === 3 ? next.data : next.localName === "br" ? "\n" : "";
          more = way === "nextSibling" ? more + data : data + more;
        }
        return [more, next?.getBoundingClientRect()];
      };
      const [before, above] = beside("previousSibling");
      const [after, below] = beside("nextSibling");
      const lead = before + node.data.slice(0, offset);
      const all = before + node.data + after;
      const columns = unwrapped ? Infinity : (el.clientWidth || box.width) / (0.6 * size);
      // How many lines a text takes, or its length where white space says nothing.
      const rows = (part) => kept
        ? part.split("\n").reduce((sum, line) => sum + Math.max(1, Math.ceil(line.length / columns)), 0)
        : part.length + 1;
      const top = above ? above.bottom - box.top : -over;
      const bottom = below ? below.top - box.top : height - over;
      if (bottom > top) y = top + (bottom - top) * (rows(lead) - (kept ? 0.5 : 0)) / rows(all);
      if (unwrapped) {
        const row = lead.length - lead.lastIndexOf("\n") - 1;
        const left = above && row === lead.length ? above.right - box.left : -el.scrollLeft;
        x = left + 0.6 * size * row;
      }
    }
    while (el) {
      const root = el.ownerDocument.scrollingElement;
      for (let at = el; at; at = holder(at)) {
        const overflow = at === root ? "scroll" : styleOf(at).overflow;
        if (!/auto|scroll|hidden/.test(overflow)) continue;
        const corner = at === root ? { left: 0, top: 0 } : at.getBoundingClientRect();
        // From the top of this box to where the screen ends.
        const free = view.innerHeight - (view === view.parent ? covered : 0) - corner.top;
        const width = at === root ? view.innerWidth : at.clientWidth;
        const tall = at === root ? Math.max(free, 100)
          : free > 0 ? Math.min(at.clientHeight, free) : at.clientHeight;
        const now = el.getBoundingClientRect();
        const left = now.left + x - corner.left;
        const top = now.top + y - corner.top;
        // Room for a bar that stays at the top while the rest scrolls.
        const edge = /auto|scroll/.test(overflow) ? Math.min(80, tall / 4) : 0;
        const was = [at.scrollLeft, at.scrollTop];
        at.scrollBy({
          left: left < 0 || left > width ? left - width / 2 : 0,
          top: top < edge || top > tall - edge ? top - tall / 2 : 0,
          behavior: "instant",
        });
        if (at === el && at !== root) {
          x -= at.scrollLeft - was[0];
          y -= at.scrollTop - was[1];
        }
      }
      // On in the page around the frame. There is none when that is of another origin.
      const now = el.getBoundingClientRect();
      el = view.frameElement;
      if (el) {
        x += now.left + el.clientLeft;
        y += now.top + el.clientTop;
        view = el.ownerDocument.defaultView;
      }
    }
  };

  // What was found is marked in one piece with the last look at the page.
  const work = function* () {
    yield* search(document);
    // The page went on between two pieces: a text that is another one now, that went away
    // or that is hidden is no match any more.
    drawn.clear();
    const isThere = ({ node, data }) =>
      node.data === data && isShown(node.ownerDocument) && isSeen({ node });
    const there = found.filter(({ parts }) => parts.every(isThere));
    const count = Math.min(there.length, limit);
    const matches = there.slice(0, count);

    // The marked text was replaced since the search began: it goes on from where it stood.
    if (held) here ??= place ?? undefined;
    // A page that was loaded again has no selection, and a place in the one before says
    // nothing about it.
    const from = here === undefined ? 0 : place ?? here;
    let index = Math.max(matches.findIndex((match) => match.at >= from), 0);
    if (step !== 0) {
      const next = matches.findIndex((match) => match.at >= (here ?? 0));
      const marked = here !== undefined && matches[next]?.at === here;
      // Without a match right at the selection the next one is one step on.
      index = (next < 0 ? count : next) + (step > 0 && !marked ? step - 1 : step);
    }
    const match = matches[((index % count) + count) % count];
    for (const doc of docs.keys()) {
      if (!isShown(doc)) continue;
      const selection = doc.getSelection();
      // Without a match nothing is marked, and the place stays.
      if (!match && selection?.rangeCount) selection.collapseToStart();
      else if (doc !== match?.start.node.ownerDocument) selection?.removeAllRanges();
    }
    if (!match) return [0, 0, from];
    const { start, end } = match;
    start.node.ownerDocument.getSelection()
      .setBaseAndExtent(start.node, start.offset, end.node, end.offset);
    reveal(start);
    return [matches.indexOf(match) + 1, there.length, step ? match.at : from];
  }();

  const goOn = () => {
    delete document[REST];
    until = performance.now() + piece;
    const { done, value } = work.next();
    if (done) return value;
    document[REST] = goOn;
    return true;
  };
  return goOn();
}
