// Page-side half of the snapshot; the Rust half is snapshot.rs.
//
// Evaluated in the top document as `(<this file>)(command, argument)`. It replaces what
// the Electron app read over the Chrome DevTools Protocol: the accessibility tree
// (Accessibility.getFullAXTree), the layout capture (DOMSnapshot.captureSnapshot), the
// click scan and the per-frame trees, and it reports them in those payload shapes so the
// Rust side builds the outline with the same code paths.
//
// Everything is synchronous and the result is a JSON string: an engine's evaluate does
// not have to await promises or convert deep objects for this to work.
function (command, arg) {
  'use strict'

  const KEY = '__reverSnapshot'
  let state = window[KEY]
  if (!state) {
    // ids: one stable number per node for as long as the node lives, which is what a
    // backendNodeId was. Held weakly, so a snapshot does not keep removed elements alive.
    // refs: the elements the current snapshot gave a ref to.
    // crossFrames: the <iframe> elements of another origin the last capture met, by
    // id. The script cannot read their documents; the engine goes into them by element.
    state = { ids: new WeakMap(), next: 1, last: null, refs: new Map(), crossFrames: new Map() }
    // Non-enumerable, so a page that lists its own globals does not see it.
    Object.defineProperty(window, KEY, { value: state, configurable: true })
    // The page can come back as it was. The refs of that time then name other elements
    // than the snapshot the caller read last, so they go when the page is left. Not by
    // `window`, which is the next page's by then.
    window.addEventListener('pagehide', () => {
      state.last = null
      state.refs = new Map()
      state.crossFrames = new Map()
    })
  }

  const idOf = (node) => {
    let id = state.ids.get(node)
    if (id === undefined) {
      id = state.next++
      state.ids.set(node, id)
    }
    return id
  }
  const viewOf = (el) => (el.ownerDocument && el.ownerDocument.defaultView) || window
  const styleOf = (el) => viewOf(el).getComputedStyle(el)
  // The window takes over the overflow of the root element, and that of body when the
  // root has none: the window clips the page then, not their own boxes.
  const windowTakesOverflow = (el, tag) => {
    if (tag === 'HTML') return el.parentNode === el.ownerDocument
    if (tag !== 'BODY' || el.parentNode !== el.ownerDocument.documentElement) return false
    const root = styleOf(el.parentNode)
    return root.overflowX === 'visible' && root.overflowY === 'visible'
  }
  const num = (v) => parseFloat(v) || 0
  const attr = (el, name) => (el.getAttribute(name) || '').trim()
  // HTML whitespace only: a no-break space is content, not layout.
  const squash = (s) => s.replace(/[ \t\n\r\f]+/g, ' ')

  // ---- accessibility facts ------------------------------------------------

  const SKIP_TAGS = new Set(['SCRIPT', 'STYLE', 'TEMPLATE', 'NOSCRIPT', 'HEAD'])
  const ARIA_ROLES = new Set(
    ('alert alertdialog application article banner blockquote button caption cell checkbox code ' +
      'columnheader combobox complementary contentinfo definition deletion dialog directory document ' +
      'emphasis feed figure form generic grid gridcell group heading img image insertion link list ' +
      'listbox listitem log main marquee math menu menubar menuitem menuitemcheckbox menuitemradio ' +
      'meter navigation none note option paragraph presentation progressbar radio radiogroup region ' +
      'row rowgroup rowheader scrollbar search searchbox separator slider spinbutton status strong ' +
      'subscript superscript switch tab table tablist tabpanel term textbox time timer toolbar ' +
      'tooltip tree treegrid treeitem').split(' ')
  )
  // Role names are the ones Chrome reports over CDP, because the outline prints them.
  const TAG_ROLES = new Map(Object.entries({
    BUTTON: 'button', TEXTAREA: 'textbox', OPTION: 'option', OPTGROUP: 'group',
    H1: 'heading', H2: 'heading', H3: 'heading', H4: 'heading', H5: 'heading', H6: 'heading',
    P: 'paragraph', UL: 'list', OL: 'list', MENU: 'list', LI: 'listitem',
    DL: 'DescriptionList', DT: 'term', DD: 'definition',
    NAV: 'navigation', MAIN: 'main', ASIDE: 'complementary', ARTICLE: 'article', FORM: 'form',
    FIELDSET: 'group', LEGEND: 'Legend', LABEL: 'LabelText',
    TABLE: 'table', THEAD: 'rowgroup', TFOOT: 'rowgroup', TR: 'row', TD: 'cell',
    CAPTION: 'caption', HR: 'separator', DIALOG: 'dialog', FIGURE: 'figure', FIGCAPTION: 'Figcaption',
    BLOCKQUOTE: 'blockquote', CODE: 'code', STRONG: 'strong', EM: 'emphasis', MARK: 'mark',
    TIME: 'time', ABBR: 'Abbr', SUB: 'subscript', SUP: 'superscript', DEL: 'deletion',
    INS: 'insertion', ADDRESS: 'group', OUTPUT: 'status', PROGRESS: 'progressbar', METER: 'meter',
    IFRAME: 'Iframe', FRAME: 'Iframe', CANVAS: 'Canvas', VIDEO: 'Video', AUDIO: 'Audio',
    EMBED: 'EmbeddedObject', OBJECT: 'PluginObject', BR: 'LineBreak',
    SUMMARY: 'DisclosureTriangle', DETAILS: 'group', HGROUP: 'group', SEARCH: 'search',
    SVG: 'image', MATH: 'MathMLMath'
  }))
  const INPUT_ROLES = new Map(Object.entries({
    button: 'button', submit: 'button', reset: 'button', image: 'button', file: 'button',
    checkbox: 'checkbox', radio: 'radio', range: 'slider', number: 'spinbutton',
    search: 'searchbox', color: 'ColorWell', date: 'Date', 'datetime-local': 'DateTime',
    month: 'DateTime', week: 'DateTime', time: 'InputTime'
  }))
  const NAME_FROM_CONTENT = new Set([
    'button', 'link', 'heading', 'option', 'menuitem', 'menuitemcheckbox', 'menuitemradio', 'tab',
    'checkbox', 'radio', 'switch', 'treeitem', 'cell', 'gridcell', 'columnheader',
    'rowheader', 'tooltip', 'term', 'DisclosureTriangle'
  ])
  const CHECKABLE = new Set(['checkbox', 'radio', 'switch', 'menuitemcheckbox', 'menuitemradio'])
  const VALUE_FROM_ARIA = new Set(['slider', 'spinbutton', 'progressbar', 'scrollbar', 'meter'])
  const NO_VALUE_INPUTS = new Set(['checkbox', 'radio', 'button', 'submit', 'reset', 'image', 'hidden'])
  // Inputs whose value is text typed into the field itself.
  const TEXT_INPUTS = new Set(['text', 'search', 'tel', 'url', 'email', 'password', 'number'])

  const inputType = (el) => String(el.type || 'text').toLowerCase()
  // Nobody can type into it, also when a fieldset around it is disabled.
  const keepsText = (el) => el.readOnly === true || el.matches(':disabled')

  // A field an outside agent may neither type into nor read: 'password', 'otp',
  // 'card', or '' for any other element. Keep in step with SECRET_KIND_JS in
  // rever-tools-browser/src/browser.rs.
  const secretKind = (el) => {
    if (!el || el.nodeType !== 1) return ''
    const type = el.tagName.toUpperCase() === 'INPUT' ? inputType(el) : ''
    const auto = String(el.getAttribute('autocomplete') || '').toLowerCase().split(/\s+/)
    if (type === 'password' || auto.includes('current-password') || auto.includes('new-password')) return 'password'
    if (auto.includes('one-time-code')) return 'otp'
    if (auto.some((token) => token.startsWith('cc-'))) return 'card'
    return ''
  }
  // Set by each capture: whether secret field values are hidden beyond passwords.
  let maskSecrets = false

  // The element that receives keys: the focused element, followed into open shadow
  // roots and same-origin frames. A frame of another origin is returned as is.
  // shortcut: a closed shadow root hides its focus; its host is returned.
  const focusLeaf = () => {
    let el = document.activeElement
    for (let i = 0; el && i < 64; i++) {
      if (el.shadowRoot && el.shadowRoot.activeElement) {
        el = el.shadowRoot.activeElement
        continue
      }
      const tag = el.tagName.toUpperCase()
      if (tag === 'IFRAME' || tag === 'FRAME') {
        let doc = null
        try { doc = el.contentDocument } catch (e) { /* another origin */ }
        if (doc && doc.activeElement) {
          el = doc.activeElement
          continue
        }
      }
      break
    }
    return el
  }

  const roleOf = (el, tag) => {
    // The first role the author listed that exists; an unknown one falls back to the tag.
    const explicit = attr(el, 'role').toLowerCase().split(/\s+/).find((r) => ARIA_ROLES.has(r))
    if (explicit) {
      return explicit === 'presentation' ? 'none' : explicit === 'img' ? 'image' : explicit
    }
    const role = tagRole(el, tag)
    // Chrome reports an element the author made draggable as a group.
    return role === 'generic' && el.getAttribute('draggable') === 'true' ? 'group' : role
  }

  const tagRole = (el, tag) => {
    switch (tag) {
      case 'A':
      case 'AREA':
        return el.hasAttribute('href') ? 'link' : 'generic'
      case 'INPUT':
        return INPUT_ROLES.get(inputType(el)) || (el.hasAttribute('list') ? 'combobox' : 'textbox')
      case 'SELECT':
        return el.multiple || el.size > 1 ? 'listbox' : 'combobox'
      case 'IMG':
        // alt="" is the author saying the image is decoration.
        return el.getAttribute('alt') === '' ? 'none' : 'image'
      case 'TH':
        return attr(el, 'scope') === 'row' ? 'rowheader' : 'columnheader'
      case 'HEADER':
      case 'FOOTER': {
        // Only a page-level header or footer is a landmark.
        const scoped = el.closest('article,aside,main,nav,section')
        if (tag === 'HEADER') return scoped ? 'sectionheader' : 'banner'
        return scoped ? 'sectionfooter' : 'contentinfo'
      }
      case 'SECTION':
        // A section is a landmark only once it is named.
        return el.hasAttribute('aria-label') || el.hasAttribute('aria-labelledby') ? 'region' : 'generic'
    }
    return TAG_ROLES.get(tag) || 'generic'
  }

  // The rendered children: a shadow tree replaces the light children, and a slot shows
  // what was assigned to it.
  const flatKids = (el) => {
    if (el.shadowRoot) return el.shadowRoot.childNodes
    if (el.localName === 'slot' && el.assignedNodes) {
      const assigned = el.assignedNodes({ flatten: true })
      if (assigned.length) return assigned
    }
    return el.childNodes
  }

  // Text an element contributes to a name computed from content.
  const textOf = (el) => {
    let out = ''
    const kids = flatKids(el)
    for (let i = 0; i < kids.length; i++) {
      const c = kids[i]
      if (c.nodeType === 3) {
        out += c.data
        continue
      }
      if (c.nodeType !== 1) continue
      const tag = c.tagName.toUpperCase()
      // A control inside a label contributes its value, not its option list.
      if (SKIP_TAGS.has(tag) || tag === 'SELECT' || tag === 'TEXTAREA') continue
      if (c.getAttribute('aria-hidden') === 'true') continue
      const cs = styleOf(c)
      if (!cs || cs.display === 'none' || cs.visibility !== 'visible') continue
      const inner = attr(c, 'aria-label') || (tag === 'IMG' ? attr(c, 'alt') : '') || textOf(c)
      out += String(cs.display).indexOf('inline') === 0 ? inner : ' ' + inner + ' '
    }
    return out
  }
  const contentName = (el) => squash(textOf(el)).trim()

  const firstChild = (el, tag) => {
    for (let i = 0; i < el.children.length; i++) {
      if (el.children[i].tagName.toUpperCase() === tag) return el.children[i]
    }
    return null
  }

  const nameOf = (el, tag, role) => {
    const by = attr(el, 'aria-labelledby')
    if (by) {
      const parts = by.split(/\s+/).map((id) => {
        const target = el.ownerDocument.getElementById(id)
        return target ? textOf(target) : ''
      })
      const name = squash(parts.join(' ')).trim()
      if (name) return name
    }
    const label = squash(attr(el, 'aria-label'))
    if (label) return label

    if (tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA') {
      if (el.labels && el.labels.length) {
        const name = squash(Array.prototype.map.call(el.labels, textOf).join(' ')).trim()
        if (name) return name
      }
      if (tag === 'INPUT') {
        const type = inputType(el)
        if (type === 'submit' || type === 'reset' || type === 'button') {
          const name = el.value || (type === 'submit' ? 'Submit' : type === 'reset' ? 'Reset' : '')
          if (name) return name
        }
        if (type === 'image' && attr(el, 'alt')) return attr(el, 'alt')
        // The label of the browser's own button, as Chrome words it.
        if (type === 'file') return 'Choose File'
      }
      if (attr(el, 'placeholder')) return attr(el, 'placeholder')
    }
    if (tag === 'OPTGROUP' && attr(el, 'label')) return attr(el, 'label')
    if ((tag === 'IMG' || tag === 'AREA') && attr(el, 'alt')) return attr(el, 'alt')
    const caption =
      tag === 'FIELDSET' ? firstChild(el, 'LEGEND')
      : tag === 'TABLE' ? firstChild(el, 'CAPTION')
      : tag === 'SVG' ? firstChild(el, 'TITLE')
      : null
    if (caption) {
      const name = contentName(caption)
      if (name) return name
    }
    if (NAME_FROM_CONTENT.has(role)) {
      const name = contentName(el)
      if (name) return name
    }
    // On a plain container a title is a tooltip, not a name.
    return role === 'generic' || role === 'none' ? '' : attr(el, 'title')
  }

  const valueOf = (el, tag, role) => {
    if (tag === 'INPUT') {
      const type = inputType(el)
      if (NO_VALUE_INPUTS.has(type)) return ''
      if (type === 'file') return el.files && el.files.length ? el.files[0].name : 'No file chosen'
      const value = String(el.value == null ? '' : el.value)
      // What the user sees, so a typed password never reaches the agent's context.
      // An outside agent does not see one-time codes and card fields either.
      return type === 'password' || (maskSecrets && secretKind(el)) ? '•'.repeat(value.length) : value
    }
    if (tag === 'TEXTAREA') return String(el.value == null ? '' : el.value)
    if (tag === 'SELECT') {
      if (role !== 'combobox') return ''
      const chosen = el.selectedOptions && el.selectedOptions[0]
      return chosen ? squash(chosen.label || chosen.text || '').trim() : ''
    }
    // Chrome keeps these as single-precision floats, and the outline prints what it kept.
    if (tag === 'PROGRESS' || tag === 'METER') return String(Math.fround(el.value))
    if (VALUE_FROM_ARIA.has(role)) return attr(el, 'aria-valuenow')
    // An editable region's value is what has been typed into it. Only the element that
    // starts the region carries it, not what sits inside.
    const host = el.isContentEditable && !(el.parentElement && el.parentElement.isContentEditable)
    if (host && (role === 'textbox' || role === 'searchbox' || role === 'generic')) return contentName(el)
    return ''
  }

  // Name, value and the states the outline prints, in the order Chrome lists them.
  const describe = (el, tag, role, node) => {
    const name = nameOf(el, tag, role)
    if (name) node.name = { value: name }
    const value = valueOf(el, tag, role)
    if (value !== '') node.value = { value: value }

    const props = []
    // A disabled fieldset or optgroup disables what is inside; Chrome flags only those.
    const group = tag === 'FIELDSET' || tag === 'OPTGROUP'
    if ((!group && el.matches && el.matches(':disabled')) || attr(el, 'aria-disabled') === 'true') {
      props.push({ name: 'disabled', value: { value: true } })
    }
    if (el.readOnly === true || attr(el, 'aria-readonly') === 'true') {
      props.push({ name: 'readonly', value: { value: true } })
    }
    if (role === 'heading') {
      const level = parseInt(attr(el, 'aria-level'), 10) || (/^H[1-6]$/.test(tag) ? Number(tag[1]) : 2)
      props.push({ name: 'level', value: { value: level } })
    }
    if (tag === 'LI') {
      // How many lists deep the item sits.
      let level = 0
      for (let p = el.parentElement; p; p = p.parentElement) {
        if (p.tagName === 'UL' || p.tagName === 'OL' || p.tagName === 'MENU') level++
      }
      if (level) props.push({ name: 'level', value: { value: level } })
    }
    if (CHECKABLE.has(role)) {
      // A tristate, reported as a string: "false" is a value here, not an absence.
      let checked
      if (tag === 'INPUT') checked = el.indeterminate ? 'mixed' : el.checked ? 'true' : 'false'
      else {
        const aria = attr(el, 'aria-checked')
        checked = aria === 'true' || aria === 'mixed' ? aria : 'false'
      }
      props.push({ name: 'checked', value: { value: checked } })
    }
    const parent = el.parentElement
    if (attr(el, 'aria-expanded') === 'true' || (tag === 'SUMMARY' && parent && parent.open === true)) {
      props.push({ name: 'expanded', value: { value: true } })
    }
    if (tag === 'OPTION' ? el.selected === true : attr(el, 'aria-selected') === 'true') {
      props.push({ name: 'selected', value: { value: true } })
    }
    if (props.length) node.properties = props
  }

  // Chrome leaves out a label that only repeats the name of its checkbox or radio:
  // the control is named from the label, and the label holds nothing else.
  const redundantLabel = (el) => {
    const input = el.control
    if (!input || input.tagName !== 'INPUT' || (input.type !== 'checkbox' && input.type !== 'radio')) return false
    if (attr(input, 'aria-label') || attr(input, 'aria-labelledby')) return false
    const kids = el.children
    return kids.length === 0 || (kids.length === 1 && kids[0] === input)
  }

  // The bullet or number Chrome reports as a list item's first child.
  // shortcut: bullets and decimal numbers only; other numbering styles (letters, roman)
  // get no marker line. Add them here if an outline needs to match on those lists.
  const BULLETS = { disc: '\u2022', circle: '\u25e6', square: '\u25a0' }
  const listMarker = (el, cs, ordinals) => {
    if (cs.display !== 'list-item' || (cs.listStyleImage && cs.listStyleImage !== 'none')) return ''
    const type = cs.listStyleType
    if (BULLETS[type]) return BULLETS[type]
    const list = el.parentElement
    if (type !== 'decimal' || !list) return ''
    let known = ordinals.get(list)
    if (!known) {
      known = new Map()
      const items = Array.prototype.filter.call(list.children, (c) => c.tagName === 'LI')
      const step = list.reversed ? -1 : 1
      let n = typeof list.start === 'number' && list.hasAttribute('start') ? list.start : step < 0 ? items.length : 1
      for (const item of items) {
        if (item.hasAttribute('value')) n = item.value
        known.set(item, n)
        n += step
      }
      ordinals.set(list, known)
    }
    return known.has(el) ? known.get(el) + '.' : ''
  }

  // ---- click scan ---------------------------------------------------------

  // Natively interactive tags already surface through their role.
  const NATIVE = new Set(['A', 'BUTTON', 'INPUT', 'SELECT', 'TEXTAREA', 'SUMMARY', 'OPTION', 'LABEL'])
  // contextmenu / dblclick / dragstart carry no click listener and no pointer
  // cursor, so a target that only answers a right-click, a double-click or a
  // drag got no ref at all — it was not merely unclickable, it was invisible.
  const EVENTS = ['click', 'mousedown', 'pointerdown', 'keydown', 'contextmenu', 'dblclick', 'dragstart', 'dragover', 'drop']

  const isClickTarget = (el, cs, parentCursor) => {
    try {
      // Console-API only; most engines do not expose it to evaluated code.
      const ls = typeof getEventListeners === 'function' ? getEventListeners(el) : null
      if (ls && EVENTS.some((e) => ls[e] && ls[e].length)) return true
    } catch (e) { /* command line API unavailable */ }

    // What getEventListeners would have listed for a handler set as an attribute or a
    // property. Listeners added with addEventListener stay out of reach from in-page code.
    if (EVENTS.some((e) => typeof el['on' + e] === 'function') || el.hasAttribute('onclick')) return true

    const ti = el.getAttribute('tabindex')
    if (ti !== null && Number(ti) >= 0) return true

    // The cursor property INHERITS, so every descendant of a pointer element
    // reports 'pointer' too. Only the element that originates the change is
    // the real click target; without this test a single button contributes
    // one hit per nested span.
    return cs.cursor === 'pointer' && parentCursor !== 'pointer'
  }

  // ---- capture ------------------------------------------------------------

  // Only these actually scroll; `hidden` clips and `visible` spills.
  const SCROLLING_OVERFLOW = new Set(['auto', 'scroll', 'overlay'])
  const PRESERVES_SPACE = /^(pre|pre-wrap|break-spaces)$/

  function capture(opts) {
    maskSecrets = !!opts.maskSecrets
    const strings = []
    const stringIndex = new Map()
    const intern = (s) => {
      s = String(s)
      let i = stringIndex.get(s)
      if (i === undefined) {
        i = strings.length
        strings.push(s)
        stringIndex.set(s, i)
      }
      return i
    }

    // The flat node table and layout rows of a DOMSnapshot document. Node 0 is the
    // document; a same-origin frame's elements hang under their <iframe>, so a frame's
    // box clips its content the way a scroll container does.
    const dom = { backendNodeId: [idOf(document)], parentIndex: [-1], nodeType: [9] }
    const lay = { nodeIndex: [], styles: [], bounds: [], paintOrders: [], scrollRects: [], clientRects: [], windowOverflow: [] }
    const layers = []
    const frames = []
    const last = new Map()
    const hits = []
    const paths = new Map()
    const ordinals = new Map()
    const unlisted = []
    const cross = new Map()
    let mainCount = 0
    let textSeq = 0

    const rootNode = (doc) => ({
      nodeId: String(idOf(doc)),
      backendDOMNodeId: idOf(doc),
      role: { value: 'RootWebArea' },
      name: { value: String(doc.title || '') },
      childIds: []
    })

    const readable = (el) => {
      try {
        return !!el.contentDocument
      } catch (e) {
        return false
      }
    }

    const enterFrame = (el, id, child, cs) => {
      let doc = null
      try {
        doc = el.contentDocument
      } catch (e) { /* cross-origin */ }
      // A cross-origin document cannot be read from here. The frame keeps its bare
      // Iframe line in the outline and is counted there as not entered.
      if (!doc || !doc.documentElement) return false
      if (child.frameDepth >= opts.maxFrameDepth || frames.length >= opts.maxFrames) return false

      const r = el.getBoundingClientRect()
      const frame = { frameId: 'f' + id, ownerBackendNodeId: id, url: String(doc.URL || ''), nodes: [rootNode(doc)] }
      frames.push(frame)
      child.ax = frame.nodes
      child.frameDepth++
      // The child document starts at the content box, not the border box.
      child.offX += r.left + num(cs.borderLeftWidth) + num(cs.paddingLeft)
      child.offY += r.top + num(cs.borderTopWidth) + num(cs.paddingTop)
      // The click scan stays in the main document, as its paths do.
      child.main = false
      child.shadowDepth = 0
      child.cursor = ''
      visit(doc.documentElement, child, frame.nodes[0].childIds)
      return true
    }

    // axOut: where this element's accessibility node id goes, or null inside a subtree
    // that has no accessibility nodes (aria-hidden, svg internals) but still has boxes.
    const visit = (el, ctx, axOut) => {
      const tag = el.tagName.toUpperCase()
      if (SKIP_TAGS.has(tag)) return
      const cs = styleOf(el)
      // display:none has no box and no accessibility node, and neither has anything under it.
      if (!cs || cs.display === 'none') return

      const id = idOf(el)
      const idx = dom.backendNodeId.length
      dom.backendNodeId.push(id)
      dom.parentIndex.push(ctx.parentIdx)
      dom.nodeType.push(1)
      last.set(id, el)

      // Element-child index path from <html>, counted the way buildElementPaths counts
      // it from the node table above, so the two always agree.
      const k = ctx.count.n++
      const path = ctx.path === null ? '' : (ctx.path === '' ? '' : ctx.path + '.') + k
      const isFrame = tag === 'IFRAME' || tag === 'FRAME'

      // shortcut: paint order is approximated as "positioned boxes above the flow,
      // ordered by z-index, descendants above their positioned ancestor"; nested
      // stacking contexts are flattened. Upgrade if an engine exposes real paint order.
      let layer = ctx.layer
      if (cs.position !== 'static') {
        const z = parseInt(cs.zIndex, 10)
        const own = isNaN(z) ? 1 : z < 0 ? -1 : z + 1
        layer = own < 0 ? own : Math.max(layer, own)
      }

      // A layout row only for an element that generated a box. display:contents has
      // none while its children do, and neither has an option of a closed select;
      // a row of zeros for those would count them as hidden controls.
      if (el.getClientRects().length > 0) {
        const r = el.getBoundingClientRect()
        // An iframe clips its document like overflow does.
        const ox = isFrame ? 'clip' : cs.overflowX
        const oy = isFrame ? 'clip' : cs.overflowY
        const scrolls = SCROLLING_OVERFLOW.has(ox) || SCROLLING_OVERFLOW.has(oy)
        lay.nodeIndex.push(idx)
        if (windowTakesOverflow(el, tag)) lay.windowOverflow.push(idx)
        lay.bounds.push([r.left + ctx.offX, r.top + ctx.offY, r.width, r.height])
        lay.styles.push([
          intern(cs.visibility), intern(cs.opacity), intern(ox), intern(oy),
          intern(cs.position), intern(cs.backgroundColor)
        ])
        // scrollRects/clientRects: the pair that says whether a box really scrolls
        lay.scrollRects.push(scrolls ? [0, 0, el.scrollWidth, el.scrollHeight] : [])
        lay.clientRects.push(scrolls ? [0, 0, el.clientWidth, el.clientHeight] : [])
        layers.push(layer)
      }

      if (ctx.main && ctx.shadowDepth <= opts.maxShadowDepth) {
        mainCount++
        if (!NATIVE.has(tag) && isClickTarget(el, cs, ctx.cursor)) {
          hits.push(el)
          paths.set(el, path)
        }
      }

      const shown = cs.visibility === 'visible'
      const quiet = tag === 'LABEL' && redundantLabel(el)
      let childOut = null
      // aria-hidden removes the element and everything under it from the tree.
      if (axOut && el.getAttribute('aria-hidden') !== 'true') {
        const role = roleOf(el, tag)
        const node = { nodeId: String(id), backendDOMNodeId: id, role: { value: role }, childIds: [] }
        // visibility can be turned back on by a descendant, so the node stays as a
        // silent container instead of taking its subtree with it.
        if (shown && !quiet) describe(el, tag, role, node)
        else node.ignored = true
        // Chrome leaves out a canvas that has neither a name nor fallback content.
        if (tag === 'CANVAS' && !node.name && !el.children.length && !/\S/.test(el.textContent || '')) {
          node.ignored = true
        }
        ctx.ax.push(node)
        axOut.push(node.nodeId)
        // An svg reads as one image; its shapes are still walked for boxes and click targets.
        childOut = tag === 'SVG' ? null : node.childIds

        // Three things Chrome's tree has that the DOM does not: a list item's marker,
        // the text typed into a field as the field's own child, and the popup that
        // holds a closed select's options. All are added so the outline reads the same.
        const marker = shown && tag === 'LI' ? listMarker(el, cs, ordinals) : ''
        if (marker) {
          const mid = 't' + ++textSeq
          ctx.ax.push({ nodeId: mid, role: { value: 'ListMarker' }, name: { value: marker } })
          node.childIds.push(mid)
        }
        const typed = tag === 'TEXTAREA' || (tag === 'INPUT' && TEXT_INPUTS.has(inputType(el)))
        // One text per typed line, as Chrome splits a textarea.
        for (const line of typed && node.value ? node.value.value.split('\n') : []) {
          const tid = 't' + ++textSeq
          ctx.ax.push({ nodeId: tid, role: { value: 'StaticText' }, name: { value: line } })
          node.childIds.push(tid)
        }
        if (tag === 'TEXTAREA') childOut = null
        if (tag === 'SELECT' && role === 'combobox') {
          const popup = { nodeId: 'p' + id, role: { value: 'MenuListPopup' }, childIds: [] }
          ctx.ax.push(popup)
          node.childIds.push(popup.nodeId)
          childOut = popup.childIds
        }
      }

      const child = {
        ax: ctx.ax, parentIdx: idx, path: path, count: { n: 0 }, offX: ctx.offX, offY: ctx.offY,
        shadowDepth: ctx.shadowDepth + (el.shadowRoot ? 1 : 0), frameDepth: ctx.frameDepth,
        cursor: cs.cursor, layer: layer, main: ctx.main
      }
      if (isFrame) {
        // A frame that could not be read and has no line of its own in the outline
        // (it sits under aria-hidden) would otherwise vanish without a word.
        if (!enterFrame(el, id, child, cs)) {
          // shortcut: only a frame that sits in this document itself; one inside a
          // same-origin frame stays not entered until the chain to it is tracked.
          if (tag === 'IFRAME' && el.ownerDocument === document && !readable(el)) cross.set(id, el)
          if (childOut === null) unlisted.push({ frameId: 'f' + id, url: String(el.src || '') })
        }
        return
      }
      // A closed <details> renders its summary and nothing else.
      const kids = tag === 'DETAILS' && !el.open ? [firstChild(el, 'SUMMARY')].filter(Boolean) : flatKids(el)
      for (let i = 0; i < kids.length; i++) {
        const c = kids[i]
        if (c.nodeType === 1) visit(c, child, childOut)
        else if (c.nodeType === 3 && childOut && shown && !quiet && /[^ \t\n\r\f]/.test(c.data)) {
          const tid = 't' + ++textSeq
          // Text reads as rendered: whitespace collapses unless the element preserves it.
          const text = PRESERVES_SPACE.test(cs.whiteSpace) ? c.data : squash(c.data)
          ctx.ax.push({ nodeId: tid, role: { value: 'StaticText' }, name: { value: text } })
          childOut.push(tid)
        }
      }
    }

    const nodes = [rootNode(document)]
    if (document.documentElement) {
      visit(
        document.documentElement,
        {
          ax: nodes, parentIdx: 0, path: null, count: { n: 0 }, offX: window.scrollX, offY: window.scrollY,
          shadowDepth: 0, frameDepth: 0, cursor: '', layer: 0, main: true
        },
        nodes[0].childIds
      )
    }

    const rows = layers.length + 1
    for (let i = 0; i < layers.length; i++) lay.paintOrders.push(layers[i] * rows + i)

    let click
    if (mainCount > opts.maxScannedElements) {
      click = { paths: [], scanned: mainCount, skipped: true }
    } else {
      // Innermost candidate wins. A delegation root (React 17+ attaches ONE
      // listener at the app container) is itself a hit, and preferring the outer
      // element would collapse an entire app into a single ref and hide every
      // button inside it. Nested inheritance is already handled by the cursor
      // origin test above, so nothing needs the outer element to win.
      const hitSet = new Set(hits)
      const hasInnerHit = new Set()
      for (const el of hits) {
        let p = el.parentElement
        while (p) {
          if (hitSet.has(p)) hasInnerHit.add(p)
          p = p.parentElement
        }
      }
      const out = []
      for (const el of hits) {
        if (hasInnerHit.has(el)) continue
        const path = paths.get(el)
        if (path !== '') out.push(path)
      }
      click = { paths: out, scanned: mainCount, skipped: false }
    }

    state.last = last
    state.crossFrames = cross
    return {
      meta: {
        url: String(location.href), title: String(document.title || ''),
        scrollX: window.scrollX, scrollY: window.scrollY,
        innerWidth: window.innerWidth, innerHeight: window.innerHeight
      },
      nodes: nodes,
      frames: frames,
      unlistedFrames: unlisted,
      crossFrames: Array.from(cross.keys(), (id) => ({ ownerBackendNodeId: id })),
      layout: { documents: [{ nodes: dom, layout: lay }], strings: strings },
      click: click
    }
  }

  // ---- refs and actions ---------------------------------------------------

  // Keep the elements that got a ref, and let go of every other element of the capture.
  function setRefs(map) {
    const refs = new Map()
    for (const ref of Object.keys(map)) {
      const el = state.last && state.last.get(map[ref])
      if (el) refs.set(ref, el)
    }
    state.refs = refs
    state.last = null
    return refs.size
  }

  // Where a frame's content starts in the top viewport, measured now.
  //
  // Coordinates from getBoundingClientRect inside a frame are relative to THAT
  // frame, while mouse events are dispatched in page space, so the frames'
  // positions have to be added back. They are measured at click time rather
  // than stored from the snapshot: scrollIntoView moves the page under the
  // frame, and a stored offset is wrong by exactly that scroll. The symptom is
  // not an error — the click lands on whatever is now at those coordinates.
  const frameOffset = (el) => {
    let x = 0
    let y = 0
    let view = viewOf(el)
    while (view && view !== window) {
      let owner = null
      try {
        owner = view.frameElement
      } catch (e) { /* cross-origin parent */ }
      if (!owner) break
      const r = owner.getBoundingClientRect()
      const s = styleOf(owner)
      x += r.left + num(s.borderLeftWidth) + num(s.paddingLeft)
      y += r.top + num(s.borderTopWidth) + num(s.paddingTop)
      view = viewOf(owner)
    }
    return { x: x, y: y }
  }

  // Bring the element into view before measuring it. It only scrolls when the
  // element is actually outside the viewport — centring on every click made the
  // page jump on targets that were already visible. The jump is instant, because
  // the caller measures straight afterwards and a still-animating page yields a
  // stale point.
  const scrollIntoViewIfNeeded = (el) => {
    const margin = 8
    const outside = (r, view) =>
      r.top < margin || r.left < margin ||
      r.bottom > view.innerHeight - margin || r.right > view.innerWidth - margin
    const r = el.getBoundingClientRect()
    const off = frameOffset(el)
    const inPage = { top: r.top + off.y, left: r.left + off.x, bottom: r.bottom + off.y, right: r.right + off.x }
    if (outside(r, viewOf(el)) || outside(inPage, window)) {
      el.scrollIntoView({ block: 'center', inline: 'nearest', behavior: 'instant' })
      return true
    }
  }

  // ---- selectors ----------------------------------------------------------

  // One grammar for every selector tool:
  //   r12 or @r12                 a ref of the last snapshot
  //   text=Save                   visible text, case-insensitive substring
  //   text="Save"                 visible text, exact
  //   role=button[name="Save"]    role as the outline prints it; name quoted is exact,
  //                               unquoted a case-insensitive substring
  //   xpath=//button              XPath, in the top document
  //   css=.buy or .buy            CSS, in the top document and its open shadow roots
  // It must name exactly one element that is shown. Otherwise the error lists up to
  // five candidates by ref, role and name, never by a field's value.
  // shortcut: frames are not searched; a target inside a frame needs its ref from a snapshot.
  // The page can rewrite every built-in this code calls, so the Rust side cuts the
  // error text again; the limits here keep an honest page fast.

  // Keep in step with MAX_SELECTOR_CHARS in snapshot.rs.
  const MAX_SELECTOR = 500
  // Elements one search may visit before it gives up.
  const MAX_VISITED = 20000
  const MAX_CANDIDATES = 5
  const TOO_BIG = { tooBig: true }
  // Roles a click or keys are meant for. text= lands on the nearest of these above
  // the text, so the text inside a button's span names the button.
  const ACTIONABLE_ROLES = new Set([
    'button', 'link', 'checkbox', 'radio', 'switch', 'tab', 'menuitem', 'menuitemcheckbox',
    'menuitemradio', 'option', 'treeitem', 'textbox', 'searchbox', 'combobox', 'listbox',
    'slider', 'spinbutton', 'DisclosureTriangle', 'LabelText'
  ])
  // Inputs whose value is the label printed on them, not something typed.
  const LABEL_INPUTS = new Set(['button', 'submit', 'reset'])

  // Any whitespace, a no-break space included: a typed space matches a page's &nbsp;.
  const normalize = (s) => String(s).replace(/\s+/g, ' ').trim()
  // The start of a text, cut between characters rather than inside a surrogate pair.
  const cut = (s, max) => {
    const chars = Array.from(s)
    return chars.length > max ? chars.slice(0, max).join('') + '…' : s
  }
  const unquote = (s) => {
    const q = s[0]
    if (s.length < 2 || (q !== '"' && q !== "'") || s[s.length - 1] !== q) return null
    return s.slice(1, -1).replace(/\\(.)/g, '$1')
  }
  // Quoted: the whole text, exactly. Unquoted: anywhere in it, in any case.
  const textTest = (raw) => {
    const exact = unquote(raw.trim())
    if (exact !== null) {
      const want = normalize(exact)
      return (text) => text === want
    }
    const want = normalize(raw).toLowerCase()
    return (text) => text.toLowerCase().includes(want)
  }

  const parentOf = (el) => el.parentElement || (el.parentNode && el.parentNode.host) || null
  // Shown: a box that is not empty, not hidden and not fully transparent. It can
  // still be scrolled out of view or covered; `point` checks for a cover.
  const shownEl = (el) => {
    if (!el.getClientRects || el.getClientRects().length === 0) return false
    const r = el.getBoundingClientRect()
    if (!(r.width > 0 && r.height > 0)) return false
    const cs = styleOf(el)
    if (!cs || cs.visibility !== 'visible') return false
    for (let p = el, i = 0; p && i < 64; p = parentOf(p), i++) {
      const ps = styleOf(p)
      if (ps && parseFloat(ps.opacity) === 0) return false
    }
    return true
  }
  const actionableOf = (el) => {
    for (let p = el, i = 0; p && i < 32; p = parentOf(p), i++) {
      if (ACTIONABLE_ROLES.has(roleOf(p, p.tagName.toUpperCase()))) return p
    }
    return el
  }

  // Every rendered element, open shadow roots and slotted children included.
  const eachRendered = (fn) => {
    let visited = 0
    const walk = (el) => {
      if (++visited > MAX_VISITED) throw TOO_BIG
      const tag = el.tagName.toUpperCase()
      if (SKIP_TAGS.has(tag)) return
      const cs = styleOf(el)
      if (!cs || cs.display === 'none') return
      fn(el, tag)
      const kids = flatKids(el)
      for (let i = 0; i < kids.length; i++) if (kids[i].nodeType === 1) walk(kids[i])
    }
    if (document.documentElement) walk(document.documentElement)
  }

  // The innermost elements whose visible text passes `test`: a button whose span
  // matches is found through the span, not again as the button. Field values never
  // count, so text= cannot tell what is typed in a field.
  const byText = (test) => {
    const found = []
    let visited = 0
    const walk = (el) => {
      if (++visited > MAX_VISITED) throw TOO_BIG
      const tag = el.tagName.toUpperCase()
      if (SKIP_TAGS.has(tag) || tag === 'SELECT' || tag === 'TEXTAREA') return ''
      const cs = styleOf(el)
      if (!cs || cs.display === 'none') return ''
      const before = found.length
      let text = ''
      if (tag === 'INPUT' && LABEL_INPUTS.has(inputType(el))) text = String(el.value || '')
      const kids = flatKids(el)
      for (let i = 0; i < kids.length; i++) {
        const c = kids[i]
        if (c.nodeType === 3 && cs.visibility === 'visible') text += c.data
        else if (c.nodeType === 1) text += walk(c)
      }
      const norm = normalize(text)
      if (found.length === before && norm && test(norm)) found.push(el)
      // A block keeps its text apart from its neighbours'.
      return String(cs.display).indexOf('inline') === 0 ? text : ' ' + text + ' '
    }
    if (document.documentElement) walk(document.documentElement)
    return found.map(actionableOf)
  }

  const byRole = (role, test) => {
    const found = []
    const want = role.toLowerCase()
    eachRendered((el, tag) => {
      const r = roleOf(el, tag)
      if (r.toLowerCase() !== want) return
      if (!test || test(normalize(nameOf(el, tag, r)))) found.push(el)
    })
    return found
  }

  const byCss = (css) => {
    const roots = [document]
    eachRendered((el) => {
      if (el.shadowRoot) roots.push(el.shadowRoot)
    })
    const found = []
    for (const root of roots) {
      const hits = root.querySelectorAll(css)
      for (let i = 0; i < hits.length; i++) found.push(hits[i])
    }
    return found
  }

  const byXpath = (expr) => {
    if (typeof document.evaluate !== 'function') throw new Error('xpath is not available on this page')
    // 7: ORDERED_NODE_SNAPSHOT_TYPE.
    const result = document.evaluate(expr, document, null, 7, null)
    const found = []
    for (let i = 0; i < result.snapshotLength && i < MAX_VISITED; i++) {
      const node = result.snapshotItem(i)
      if (node && node.nodeType === 1) found.push(node)
    }
    return found
  }

  // A candidate as one line: its ref when the last snapshot gave it one, its role and
  // name. A ref key is page-owned state, so only the shape a snapshot gives is printed.
  const candidateLine = (el, refOf) => {
    const tag = el.tagName.toUpperCase()
    const role = roleOf(el, tag)
    const name = cut(normalize(nameOf(el, tag, role)), 40)
    const ref = refOf.get(el)
    const shown = typeof ref === 'string' && /^r\d{1,9}$/.test(ref) ? ref : 'no ref'
    return shown + ' ' + role + (name ? ' ' + JSON.stringify(name) : '')
  }
  const refsByElement = () => {
    const refOf = new Map()
    for (const [ref, node] of state.refs) refOf.set(node, ref)
    return refOf
  }
  const describeCandidates = (els) => {
    const refOf = refsByElement()
    const lines = els.slice(0, MAX_CANDIDATES).map((el) => candidateLine(el, refOf))
    if (els.length > MAX_CANDIDATES) lines.push('and ' + (els.length - MAX_CANDIDATES) + ' more')
    return lines.join('\n')
  }

  // What is on top at the centre of `r` when that is not `el`, something inside it,
  // something it sits in, or its own label. null when the engine cannot tell.
  const coverOf = (el, r) => {
    const root = el.getRootNode ? el.getRootNode() : el.ownerDocument
    const probe = root && typeof root.elementFromPoint === 'function' ? root : el.ownerDocument
    if (!probe || typeof probe.elementFromPoint !== 'function') return null
    const top = probe.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)
    if (!top || top === el || (el.contains && el.contains(top))) return null
    for (let p = el, i = 0; p && i < 64; p = parentOf(p), i++) if (p === top) return null
    for (let p = top, i = 0; p && i < 64; p = parentOf(p), i++) {
      if (p.tagName && p.tagName.toUpperCase() === 'LABEL' && p.control === el) return null
    }
    return top
  }

  // For an outside caller's selector that tests the value of one of `names`: refuse
  // when a password, one-time code or card field, an element around it or one inside
  // it, has one of those attributes. The answer depends only on which
  // attributes are there, never on the value the selector guesses, so a page that
  // mirrors typed text into an attribute answers no guesses about it.
  const guardRefusal = (names) => {
    if (!Array.isArray(names) || names.length === 0) return null
    const secrets = []
    let visited = 0
    // Every element, hidden ones and open shadow roots included.
    const visit = (el) => {
      if (++visited > MAX_VISITED) throw TOO_BIG
      if (secretKind(el)) secrets.push(el)
      if (el.shadowRoot) kidsOf(el.shadowRoot)
      kidsOf(el)
    }
    const kidsOf = (node) => {
      const kids = node.childNodes || []
      for (let i = 0; i < kids.length; i++) if (kids[i].nodeType === 1) visit(kids[i])
    }
    const carried = (el) => {
      for (const name of names) {
        // By name alone: whether the attribute has a value would answer a guess.
        if (el.hasAttribute && el.hasAttribute(String(name))) return String(name)
      }
      return null
    }
    const inside = (el) => {
      const kids = el.childNodes || []
      for (let i = 0; i < kids.length; i++) {
        const kid = kids[i]
        if (kid.nodeType !== 1) continue
        if (++visited > MAX_VISITED) throw TOO_BIG
        const hit = carried(kid) || inside(kid)
        if (hit) return hit
      }
      return null
    }
    try {
      if (document.documentElement) visit(document.documentElement)
      for (const field of secrets) {
        let hit = inside(field)
        for (let p = field, i = 0; !hit && p && i < 64; p = parentOf(p), i++) hit = carried(p)
        if (hit) {
          return 'Refused: on this page a selector from outside Rever may not test the ' + cut(hit, 40) +
            ' attribute, because a password, one-time code or card field carries it. Use text=, role= or a ref.'
        }
      }
    } catch (e) {
      if (e === TOO_BIG) return 'the page is too big to check this selector (over 20,000 elements). Use a ref from browser_snapshot.'
      throw e
    }
    return null
  }

  // For an outside caller's selector that tests a part of an attribute in `g.attrs`
  // (any attribute), or more than one whole address: refuse when an element of the page (open
  // shadow roots and template contents included) has one of those attributes with
  // a credential in its address. Snapshots show such a value as ****, and a partial
  // test would read it back. A page without one answers as before. The parameter
  // name lists come from rever-core (is_secret_param), so both sides judge alike.
  const JWT = /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/
  const TOKEN_STEP = /^(token|tokens|reset|verify|verification|confirm|magic|invite|activate|auth|login|session|key)$/i
  const urlGuardRefusal = (g) => {
    if (!g || !Array.isArray(g.attrs) || g.attrs.length === 0) return null
    const exact = new Set(g.exactNames || [])
    const parts = g.parts || []
    const words = g.cursorWords || []
    const cursor = (lower) => {
      let rest = lower.replace(/[_.$-]/g, '')
      let paging = false
      for (const word of words) {
        paging = paging || (word !== 'token' && rest.includes(word))
        rest = rest.split(word).join('')
      }
      return paging && rest === ''
    }
    const secretName = (lower, names) => {
      if (exact.has(lower) || parts.some((part) => lower.includes(part))) return true
      if (lower.includes('token') && !cursor(lower)) return true
      return (lower === 'code' || lower === 'auth_code' || lower === 'authcode') && names.includes('state')
    }
    const params = (text) => text.split('&').map((pair) => {
      const at = pair.indexOf('=')
      let name = at < 0 ? pair : pair.slice(0, at)
      try { name = decodeURIComponent(name.replace(/\+/g, ' ')) } catch (e) {}
      return [name.toLowerCase(), at < 0 ? '' : pair.slice(at + 1)]
    })
    // A step after one that names a token or a reset. Record ids, slugs and hex ids
    // are ordinary links, so a long step alone is not one, and a token has a digit
    // (a word slug such as /auth/password-recovery is a page).
    const tokenStep = (step, before) =>
      /^[A-Za-z0-9_-]{16,}$/.test(step) && /\d/.test(step) && TOKEN_STEP.test(before || '')
    const carries = (value) => {
      const text = String(value)
      if (JWT.test(text)) return true
      // Every address of a srcset list too.
      for (const piece of text.split(/[\s,]+/)) {
        if (!piece) continue
        const hash = piece.indexOf('#')
        const before = hash < 0 ? piece : piece.slice(0, hash)
        const query = before.indexOf('?')
        const path = query < 0 ? before : before.slice(0, query)
        for (const part of [query < 0 ? '' : before.slice(query + 1), hash < 0 ? '' : piece.slice(hash + 1)]) {
          if (!part) continue
          const pairs = params(part)
          const names = pairs.map((pair) => pair[0])
          if (pairs.some(([name, v]) => v !== '' && secretName(name, names))) return true
        }
        if (/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*@/i.test(path)) return true
        const steps = path.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]*/i, '').split('/')
        for (let i = 0; i < steps.length; i++) if (tokenStep(steps[i], steps[i - 1])) return true
      }
      return false
    }
    let visited = 0
    let hit = null
    const visit = (el) => {
      if (hit) return
      if (++visited > MAX_VISITED) throw TOO_BIG
      for (const name of g.attrs) {
        const v = el.getAttribute ? el.getAttribute(String(name)) : null
        if (v != null && carries(v)) { hit = String(name); return }
      }
      if (el.shadowRoot) kidsOf(el.shadowRoot)
      if (el.content && el.content.nodeType === 11) kidsOf(el.content)
      kidsOf(el)
    }
    const kidsOf = (node) => {
      const kids = node.childNodes || []
      for (let i = 0; i < kids.length && !hit; i++) if (kids[i].nodeType === 1) visit(kids[i])
    }
    try {
      if (document.documentElement) visit(document.documentElement)
    } catch (e) {
      if (e === TOO_BIG) return 'the page is too big to check this selector (over 20,000 elements). Use a ref from browser_snapshot.'
      throw e
    }
    if (!hit) return null
    return 'Refused: on this page a selector from outside Rever may not test part of the ' + cut(hit, 40) +
      ' attribute, because an address there carries a credential. Test one whole value with =, or use text=, role= or a ref.'
  }

  // Every element the selector of `a` names, hidden ones too, after the guard above:
  // for a list extraction, where many matches are the point. Not JSON: the caller's
  // own script reads the elements.
  function selectAll(a) {
    const refusal = guardRefusal(a.guardAttrs) || urlGuardRefusal(a.urlGuard)
    if (refusal) return { error: refusal }
    const found = selectorMatches(String(a.selector))
    if (found.error) return { error: found.error }
    return { els: found.el ? [found.el] : found.matches }
  }

  // The one element the selector of `a` names, after the guard above.
  const pickSelector = (a) => {
    const refusal = guardRefusal(a.guardAttrs) || urlGuardRefusal(a.urlGuard)
    return refusal ? { error: refusal } : resolveSelector(String(a.selector))
  }

  // The one element a selector names, or an error that says why there is not exactly one.
  // Every element a selector names, hidden ones too ({ matches, near }), the one
  // element a ref names ({ el }), or an error that says why the selector cannot run.
  function selectorMatches(selector) {
    if (selector.length > MAX_SELECTOR) {
      return { error: 'the selector is too long (' + selector.length + ' characters, at most ' + MAX_SELECTOR + ')' }
    }
    // Errors repeat only the start of the selector.
    const said = cut(selector, 80)
    const s = selector.trim()
    const ref = /^@?(r\d+)$/.exec(s)
    if (ref) {
      const el = state.refs.get(ref[1])
      if (!el || !el.isConnected) {
        return { error: 'ref "' + cut(ref[1], 12) + '" is not on the page. Call browser_snapshot again. A ref inside a frame works only with the ref tools.' }
      }
      return { el: el }
    }
    const prefix = /^(text|role|xpath|css)=/.exec(s)
    const kind = prefix ? prefix[1] : 'css'
    const body = prefix ? s.slice(prefix[0].length) : s
    let matches
    // Looser matches to offer when nothing matched: text without its quotes, or the role by any name.
    let near = () => []
    try {
      if (kind === 'text') {
        if (!normalize(body)) return { error: 'text= needs some text' }
        matches = byText(textTest(body))
        if (unquote(body.trim()) !== null) near = () => byText(textTest(unquote(body.trim())))
      } else if (kind === 'role') {
        // Linear: no two adjacent parts can take the same characters. A quoted name
        // may hold a ].
        const m = /^([A-Za-z]+)\s*(?:\[\s*name\s*=(\s*"(?:[^"\\]|\\.)*"\s*|\s*'(?:[^'\\]|\\.)*'\s*|[^\]]*)\])?\s*$/.exec(body)
        if (!m) return { error: 'role selector not understood: ' + said + '. Write role=button or role=button[name="Save"]' }
        const name = m[2] === undefined ? undefined : m[2].trim()
        matches = byRole(m[1], name === undefined ? null : textTest(name))
        if (name !== undefined) near = () => byRole(m[1], null)
      } else if (kind === 'xpath') {
        matches = byXpath(body)
      } else {
        matches = byCss(body)
      }
    } catch (e) {
      if (e === TOO_BIG) return { error: 'the page is too big to search (over 20,000 elements). Use a ref from browser_snapshot.' }
      const why = e && e.message && /not available/.test(e.message) ? e.message : 'the selector is not valid ' + kind
      // Servo 0.9 does not parse :has() yet.
      const has = kind === 'css' && /:has\(/i.test(body)
        ? '. The browser does not support :has() yet. Use xpath with a predicate such as xpath=//li[a], or role= or text='
        : ''
      return { error: why + ': ' + said + has }
    }
    return { matches: Array.from(new Set(matches)), near }
  }

  // The one element a selector names, or an error that says why there is not exactly
  // one. `pending`: none or several shown match now, which a wait reads as "not yet".
  function resolveSelector(selector) {
    const found = selectorMatches(selector)
    if (found.error || found.el) return found
    const said = cut(selector, 80)
    const unique = found.matches
    const shown = unique.filter(shownEl)
    if (shown.length === 1) return { el: shown[0] }
    if (shown.length > 1) {
      return {
        error: shown.length + ' elements match selector: ' + said + '. It must match exactly one. Pick a ref below or narrow the selector.\n' +
          describeCandidates(shown),
        pending: true
      }
    }
    const hidden = unique.length ? ' (' + unique.length + ' hidden)' : ''
    let others = []
    try {
      others = Array.from(new Set(found.near())).filter(shownEl)
    } catch (e) { /* too big for a second pass: no close matches */ }
    return {
      error: 'no element matches selector: ' + said + hidden +
        (others.length ? '\nClose matches:\n' + describeCandidates(others) : ''),
      pending: true
    }
  }

  // Put text into an editor at its caret, or at its end when the caret is elsewhere.
  const insertIntoEditor = (host, text) => {
    const doc = host.ownerDocument
    const sel = doc.getSelection ? doc.getSelection() : null
    let range = sel && sel.rangeCount ? sel.getRangeAt(0) : null
    if (!range || !host.contains(range.commonAncestorContainer)) {
      range = doc.createRange()
      range.selectNodeContents(host)
      range.collapse(false)
    }
    range.deleteContents()
    const frag = doc.createDocumentFragment()
    text.split(/\r\n|\r|\n/).forEach((line, i) => {
      if (i) frag.appendChild(doc.createElement('br'))
      if (line) frag.appendChild(doc.createTextNode(line))
    })
    const last = frag.lastChild
    range.insertNode(frag)
    if (last && sel) {
      range.setStartAfter(last)
      range.collapse(true)
      sel.removeAllRanges()
      sel.addRange(range)
    }
  }

  // Whether `cover`, on top of `el`, is another layer of the page (a dialog, a
  // banner, a fixed overlay) rather than part of the same field, such as the
  // placeholder of a custom select laid over its input.
  const isOtherLayer = (cover, el) => {
    const around = new Set()
    for (let p = el, i = 0; p && i < 64; p = parentOf(p), i++) around.add(p)
    for (let p = cover, i = 0; p && i < 64 && !around.has(p); p = parentOf(p), i++) {
      const tag = p.tagName.toUpperCase()
      const role = attr(p, 'role').toLowerCase()
      const cs = styleOf(p)
      if (tag === 'DIALOG' || role === 'dialog' || role === 'alertdialog' ||
        attr(p, 'aria-modal') === 'true' || (cs && cs.position === 'fixed')) return true
    }
    return false
  }

  // Whether `cover`, on top of the field `el`, is part of the field: inside the
  // field's wrapper (its parent or grandparent), within the field's box and not a
  // control of its own, such as the placeholder of a custom select or a floating
  // label. A sticky header, a banner or a dialog over the field is not, and the
  // press that starts typing would land on it.
  const partOfField = (cover, el) => {
    if (isOtherLayer(cover, el)) return false
    const wrapper = parentOf(el) && (parentOf(parentOf(el)) || parentOf(el))
    const f = el.getBoundingClientRect()
    const inField = (node) => {
      const c = node.getBoundingClientRect()
      return c.left >= f.left - 4 && c.top >= f.top - 4 &&
        c.left + c.width <= f.left + f.width + 4 && c.top + c.height <= f.top + f.height + 4
    }
    // A label of the field focuses it. Any other label works its own control.
    const ownLabel = (label) => {
      for (let p = el; p; p = parentOf(p)) if (p === label) return true
      const id = attr(label, 'for')
      return !!id && id === attr(el, 'id')
    }
    let p = cover
    for (let i = 0; p && p !== wrapper && i < 64; p = parentOf(p), i++) {
      // Every box from the cover up to the wrapper sits in the field's box, so a
      // small piece of a header or banner around the field does not pass.
      if (!inField(p)) return false
      const tag = p.tagName.toUpperCase()
      const role = attr(p, 'role').toLowerCase()
      if (/^(A|BUTTON|INPUT|SELECT|TEXTAREA)$/.test(tag)) return false
      if (tag === 'LABEL' && !ownLabel(p)) return false
      if (/^(button|link|checkbox|radio|switch|tab|menuitem|menuitemcheckbox|menuitemradio|option)$/.test(role)) return false
    }
    return !!wrapper && p === wrapper
  }


  // Commit text into the editable `el` names in one step, as an IME commit or a paste
  // does: no key events, and the system clipboard is never read or written. With
  // `guard` (an outside caller) a secret field is refused, judged on the element named,
  // on the element that has the focus, and again after the page's paste and
  // beforeinput handlers ran, right before the commit. Answers '' when the text went
  // in, or the kind of secret field that refused it. Never answers a field's value.
  // shortcut: a field the page turns into a secret one inside its input handler has
  // the text already; that handler runs after the commit.
  function insertText(el, a, bySelector) {
    const text = String(a.text == null ? '' : a.text)
    const inside = (node) => {
      for (let p = node; p; p = p.parentNode || p.host) if (p === el) return true
      return false
    }
    if (a.guard && secretKind(el)) return { ok: secretKind(el) }
    // A selector names an element as a person sees it: not one under a dialog.
    if (bySelector) {
      const cover = coverOf(el, el.getBoundingClientRect())
      if (cover && isOtherLayer(cover, el)) {
        const line = candidateLine(cover, refsByElement())
        const what = line.indexOf('no ref ') === 0 ? line.slice(7) : line
        return { error: 'the element is covered by ' + what + '. Close that first or pick another element.' }
      }
    }
    if (!inside(focusLeaf()) && el.focus) el.focus()
    const leaf = focusLeaf()
    if (!leaf) return { error: 'the element did not take the focus' }
    const tag = leaf.tagName.toUpperCase()
    if (tag === 'IFRAME' || tag === 'FRAME') {
      return { error: 'the focus is in a frame of another origin. Use a ref from a snapshot of that frame.' }
    }
    // The page may move the focus while it is given: the commit goes to the focus.
    if (a.guard && secretKind(leaf)) return { ok: secretKind(leaf) }
    if (!inside(leaf)) return { error: 'the focus moved to another element. Call browser_snapshot and try again.' }
    const field = tag === 'TEXTAREA' || (tag === 'INPUT' && TEXT_INPUTS.has(inputType(leaf)))
    if (!field && !leaf.isContentEditable) {
      return { error: 'the element is a <' + tag.toLowerCase() + '>, not a text field or editor' }
    }
    if (field && keepsText(leaf)) return { error: 'the field is read only' }
    const view = viewOf(leaf)
    // True when a handler of the page called preventDefault: the page took the text.
    const fire = (Kind, type, init) => {
      let ev = null
      try { if (typeof Kind === 'function') ev = new Kind(type, init) } catch (e) { ev = null }
      if (!ev) {
        ev = new view.Event(type, init)
        for (const key of Object.keys(init)) {
          if (!(key in ev)) Object.defineProperty(ev, key, { value: init[key] })
        }
      }
      leaf.dispatchEvent(ev)
      return ev.defaultPrevented === true
    }
    let data = null
    if (a.paste) {
      try {
        data = new view.DataTransfer()
        data.setData('text/plain', text)
      } catch (e) { data = null }
      if (!data) {
        data = {
          types: ['text/plain'], files: [], items: [],
          getData: (type) => /^text(\/plain)?$/i.test(String(type)) ? text : ''
        }
      }
      const paste = { bubbles: true, cancelable: true, composed: true, clipboardData: data }
      if (fire(view.ClipboardEvent, 'paste', paste)) return { ok: '' }
    }
    const kind = a.paste ? 'insertFromPaste' : 'insertText'
    // A paste into an editor carries the text in dataTransfer only; a field gets data.
    const carry = a.paste && !field
    const init = {
      bubbles: true, cancelable: true, composed: true, inputType: kind,
      data: carry ? null : text, dataTransfer: carry ? data : null
    }
    if (fire(view.InputEvent, 'beforeinput', init)) return { ok: '' }
    // The handlers above may have turned the field into a secret one.
    if (a.guard && secretKind(leaf)) return { ok: secretKind(leaf) }
    if (field) {
      const before = String(leaf.value == null ? '' : leaf.value)
      let start = null
      let end = null
      try {
        start = leaf.selectionStart
        end = leaf.selectionEnd
      } catch (e) { /* a type with no caret, such as number */ }
      if (typeof start === 'number' && typeof end === 'number' && typeof leaf.setRangeText === 'function') {
        leaf.setRangeText(text, start, end, 'end')
      } else {
        // Through the prototype's setter, as setValue does, so React sees it.
        const proto = view[tag === 'INPUT' ? 'HTMLInputElement' : 'HTMLTextAreaElement']
        const desc = proto && Object.getOwnPropertyDescriptor(proto.prototype, 'value')
        const next = String(leaf.value == null ? '' : leaf.value) + text
        if (desc && desc.set) desc.set.call(leaf, next)
        else leaf.value = next
      }
      // A number field empties itself on text it cannot hold, and maxlength cuts it:
      // put the old value back rather than report text that is not there.
      const want = tag === 'INPUT' ? text.replace(/[\r\n]/g, '') : text.replace(/\r\n?/g, '\n')
      if (String(leaf.value == null ? '' : leaf.value).indexOf(want) < 0) {
        const proto = view[tag === 'INPUT' ? 'HTMLInputElement' : 'HTMLTextAreaElement']
        const desc = proto && Object.getOwnPropertyDescriptor(proto.prototype, 'value')
        if (desc && desc.set) desc.set.call(leaf, before)
        else leaf.value = before
        return { error: 'the field did not take the text. It may hold only numbers or fewer characters.' }
      }
    } else {
      insertIntoEditor(leaf, text)
    }
    fire(view.InputEvent, 'input', {
      bubbles: true, composed: true, inputType: kind, data: carry ? null : text, dataTransfer: carry ? data : null
    })
    return { ok: '' }
  }

  function act(a) {
    // Where the document of an other-origin frame starts in this document's viewport:
    // what a point measured inside that frame has to be moved by.
    if (a.action === 'frameOrigin') {
      const frame = state.crossFrames && state.crossFrames.get(a.frame)
      if (!frame || !frame.isConnected) {
        return { error: 'the frame is no longer on the page — call browser_snapshot again' }
      }
      const scrolled = a.value !== false && scrollIntoViewIfNeeded(frame)
      const r = frame.getBoundingClientRect()
      const s = styleOf(frame)
      const off = frameOffset(frame)
      return {
        ok: {
          scrolled,
          x: r.left + num(s.borderLeftWidth) + num(s.paddingLeft) + off.x,
          y: r.top + num(s.borderTopWidth) + num(s.paddingTop) + off.y
        }
      }
    }
    // The kind of secret field that has keyboard focus, or 'frame' when focus is in
    // a frame of another origin, which the caller checks from inside that frame.
    if (a.action === 'focusSecret') {
      // With a selector: focus that element first, in this same call.
      if (a.selector != null) {
        const found = pickSelector(a)
        if (found.error) return { error: found.error }
        if (found.el.focus) found.el.focus()
      }
      const leaf = focusLeaf()
      if (!leaf) return { ok: '' }
      const tag = leaf.tagName.toUpperCase()
      return { ok: tag === 'IFRAME' || tag === 'FRAME' ? 'frame' : secretKind(leaf) }
    }
    let el
    if (a.selector != null) {
      const found = pickSelector(a)
      if (found.error) return found.pending ? { error: found.error, pending: true } : { error: found.error }
      el = found.el
    } else {
      el = state.refs.get(a.ref)
      // The ref can outlive its element: the page re-rendered or navigated since the snapshot.
      if (!el || !el.isConnected) {
        return { error: 'ref "' + a.ref + '" is no longer on the page — call browser_snapshot again' }
      }
    }
    const tag = el.tagName.toUpperCase()

    switch (a.action) {
      case 'point': {
        const scrolled = a.value !== false && scrollIntoViewIfNeeded(el)
        const r = el.getBoundingClientRect()
        const off = frameOffset(el)
        if (a.selector != null) {
          // A selector names an element, not a place: a click at a covered centre
          // would land on the cover. Typing focuses the field itself afterwards, so
          // there a cover that is part of the field (a placeholder) may take the press.
          const cover = coverOf(el, r)
          if (cover && (a.cover !== 'layer' || !partOfField(cover, el))) {
            const line = candidateLine(cover, refsByElement())
            const what = line.indexOf('no ref ') === 0 ? line.slice(7) : line
            return { covered: true, error: 'the element is covered by ' + what + ' at its centre. Close that first or pick another element.' }
          }
          // picked: what the overlay flash reads back once. The caller clears it.
          state.picked = el
        }
        return {
          ok: {
            scrolled,
            x: r.left + r.width / 2 + off.x, y: r.top + r.height / 2 + off.y,
            left: r.left + off.x, top: r.top + off.y, width: r.width, height: r.height
          }
        }
      }
      case 'focus':
        if (el.focus) el.focus()
        return { ok: true }
      case 'click':
        scrollIntoViewIfNeeded(el)
        el.click()
        return { ok: true }
      case 'submit': {
        const form = el.form || el.closest('form')
        if (!form) return { error: 'ref is not inside a <form>. Click its submit button instead' }
        form.requestSubmit()
        return { ok: true }
      }
      case 'setValue': {
        if (keepsText(el)) return { error: 'the field is read only' }
        const view = viewOf(el)
        const fire = (type) => el.dispatchEvent(new view.Event(type, { bubbles: true }))
        if (tag === 'INPUT' || tag === 'TEXTAREA') {
          if (el.focus) el.focus()
          // Through the prototype's setter: frameworks that track the value (React)
          // replace the instance property and would not see a plain assignment.
          const proto = view[tag === 'INPUT' ? 'HTMLInputElement' : 'HTMLTextAreaElement']
          const desc = proto && Object.getOwnPropertyDescriptor(proto.prototype, 'value')
          if (desc && desc.set) desc.set.call(el, a.value)
          else el.value = a.value
        } else if (el.isContentEditable) {
          if (el.focus) el.focus()
          el.textContent = a.value
        } else {
          return { error: 'ref is a <' + tag.toLowerCase() + '>, not a text field' }
        }
        fire('input')
        fire('change')
        return { ok: true }
      }
      case 'text': {
        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return { ok: String(el.value == null ? '' : el.value) }
        const text = el.innerText != null ? el.innerText : el.textContent
        return { ok: String(text == null ? '' : text) }
      }
      case 'select': {
        if (tag !== 'SELECT') return { error: 'ref is a <' + tag.toLowerCase() + '>, not a <select>' }
        const wanted = new Set(a.value)
        const picked = []
        for (const opt of el.options) {
          const label = (opt.label || opt.text || '').trim()
          const on = wanted.has(opt.value) || wanted.has(label)
          opt.selected = on
          if (on) picked.push(label || opt.value)
        }
        if (picked.length === 0) {
          return {
            error: 'no option matched',
            options: Array.from(el.options).map((o) => (o.label || o.text || '').trim())
          }
        }
        const view = viewOf(el)
        el.dispatchEvent(new view.Event('input', { bubbles: true }))
        el.dispatchEvent(new view.Event('change', { bubbles: true }))
        return { ok: picked }
      }
      case 'insertText':
        return insertText(el, a.value || {}, a.selector != null)
      // A wait: the selector names exactly one shown element now.
      case 'find':
        return { ok: true }
      case 'secret':
        return { ok: secretKind(el) }
      case 'scrollState':
        return { ok: { canScroll: el.scrollHeight > el.clientHeight, scrollTop: el.scrollTop } }
    }
    return { error: 'unknown action: ' + a.action }
  }

  // An element, not JSON: what the engine follows into a frame of another origin.
  if (command === 'focusLeaf') return focusLeaf()
  if (command === 'selectAll') return selectAll(arg)
  const out = command === 'capture' ? capture(arg) : command === 'setRefs' ? setRefs(arg) : act(arg)
  return JSON.stringify(out)
}
