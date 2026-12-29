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
function (command, arg, taken) {
  'use strict'

  const KEY = '__reverSnapshot'
  let state = window[KEY]
  if (!state) {
    // ids: one stable number per node for as long as the node lives, which is what a
    // backendNodeId was. Held weakly, so a snapshot does not keep removed elements alive.
    // refs: the elements the current snapshot gave a ref to. taken: its number, which no
    // other snapshot has, of whatever tab.
    // crossFrames: the <iframe> elements of another origin the last capture met, by
    // id. The script cannot read their documents; the engine goes into them by element.
    // edited: fields whose text was changed since the page got their last `change`, with
    // the text of that time. typed: by field, the text an agent or the user put there last
    // and the one before their first. put: the same of what the script here wrote
    // for an agent alone, without the text in a secret field. key: the last key that writes,
    // until its text is there. pressed, keyed: the press and the Enter key that wait for
    // their second half. before: what had the focus before the last press.
    // errors: what the scripts of the page threw and nobody caught, the newest 20.
    state = {
      ids: new WeakMap(), next: 1, last: null, refs: new Map(), crossFrames: new Map(),
      edited: new WeakMap(), typed: new WeakMap(), put: new WeakMap(), key: null,
      pressed: null, keyed: null, before: null,
      errors: []
    }
    // Non-enumerable, so a page that lists its own globals does not see it.
    Object.defineProperty(window, KEY, { value: state, configurable: true })
    const errors = state.errors
    const threw = (what, place) => {
      let text = ''
      try { text = String(what && what.message ? (what.name || 'Error') + ': ' + what.message : what) } catch (e) { /* the page's own object */ }
      // What an address has behind its path can be a secret.
      text = (text + (place ? ' (' + place + ')' : '')).replace(/\s+/g, ' ').replace(/[?#][^\s"')]*=[^\s"')]*/g, '?...')
      errors.push({ at: Date.now(), text: Array.from(text).slice(0, 200).join('') })
      if (errors.length > 20) errors.shift()
    }
    window.addEventListener('error', (event) => {
      const file = String(event.filename || '').split(/[?#]/)[0].split('/').pop()
      if (event.message) threw(event.message, event.lineno ? (file || 'page') + ':' + event.lineno : '')
    })
    window.addEventListener('unhandledrejection', (event) => threw(event.reason, ''))
    // What comes by key, from the user or from an agent in the selected tab. A page can put
    // another text into a field that has the focus and says nothing of it, so a text is a
    // typed one only when the key made it out of the text right before it. The next key can
    // come before the `input` of the last one.
    // shortcut: not in a frame. A text typed there makes another row of the one it is in.
    const byKey = (event) => {
      const el = event.isTrusted && event.composedPath()[0]
      if (!el || el.nodeType !== 1) return
      // The text of an agent in it that was not kept is not all there is any more.
      if ((state.put.get(el) || {}).text === null) state.put.delete(el)
      if (secretKind(el)) return
      const key = state.key
      state.key = null
      // The page can stop a key and says nothing of it, so none is waited for longer.
      const soon = key && key.el === el && event.timeStamp - key.at < 1000
      if (soon && madeBy(key, textIn(el))) noteTyped(el, key.before)
      if (event.type !== 'beforeinput') return
      const data = event.data == null && !/^insert/.test(event.inputType) ? '' : event.data
      state.key = { el: el, before: textIn(el), data: data, at: event.timeStamp }
    }
    window.addEventListener('beforeinput', byKey, true)
    window.addEventListener('input', byKey, true)
    // The page can come back as it was. The refs of that time then name other elements
    // than the snapshot the caller read last, so they go when the page is left. Not by
    // `window`, which is the next page's by then.
    window.addEventListener('pagehide', () => {
      state.last = null
      state.refs = new Map()
      state.crossFrames = new Map()
      state.pressed = null
      state.keyed = null
      state.before = null
      state.hovered = null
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
  // A form gives its field with that name for `form.children` or `form.tagName`, as the
  // standard has it. `its(el)` reads what every element has from the interface, so a form
  // answers as any other one. Used for the names a field can have in earnest, for the
  // attributes, and for the way up and down the tree, which would lead in a circle. Nobody
  // calls a field getBoundingClientRect. Not for comparing: `el` itself is the element.
  const FORM = {
    get: (form, name) => {
      const value = Reflect.get(Object.getPrototypeOf(form), name, form)
      return typeof value === 'function' ? value.bind(form) : value
    }
  }
  const its = (el) => {
    const name = el.localName
    return name == null || (typeof name === 'string' && name !== 'form') ? el : new Proxy(el, FORM)
  }
  const tagOf = (el) => its(el).tagName.toUpperCase()
  const viewOf = (el) => (el.ownerDocument && el.ownerDocument.defaultView) || window
  // An event of `Kind` to send to `el`. Servo forgets `composed` of a pointer, a keyboard
  // and an input event, so the page around a component would not hear of it. There, and
  // where the engine has no such kind, a plainer event carries the rest by itself.
  // shortcut: `instanceof` fails on it, drop this when the engine keeps `composed`.
  const eventFor = (el, Kind, type, init) => {
    const view = viewOf(el)
    let made = null
    try { if (typeof Kind === 'function') made = new Kind(type, init) } catch (e) { /* no such kind */ }
    if (made && (made.composed || !init.composed || !el.getRootNode || el.getRootNode() === el.ownerDocument)) return made
    // Only a mouse event of the type click does what a click does.
    const Base = Kind && Kind === view.PointerEvent ? view.MouseEvent : view.Event
    const ev = new Base(type, init)
    for (const from of [made, init]) {
      for (const key in from) {
        if (key in ev) continue
        const value = from[key]
        Object.defineProperty(ev, key, { value: typeof value === 'function' ? value.bind(from) : value })
      }
    }
    return ev
  }
  const styleOf = (el) => viewOf(el).getComputedStyle(el)
  // The window takes over the overflow of the root element, and that of body when the
  // root has none: the window clips the page then, not their own boxes.
  const windowTakesOverflow = (el, tag) => {
    if (tag === 'HTML') return its(el).parentNode === el.ownerDocument
    if (tag !== 'BODY' || its(el).parentNode !== el.ownerDocument.documentElement) return false
    const root = styleOf(its(el).parentNode)
    return root.overflowX === 'visible' && root.overflowY === 'visible'
  }
  const num = (v) => parseFloat(v) || 0
  const attr = (el, name) => (its(el).getAttribute(name) || '').trim()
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
  // An input that is ticked, pressed or filled another way than with text.
  const takesNoText = (el) => tagOf(el) === 'INPUT' &&
    (NO_VALUE_INPUTS.has(inputType(el)) || inputType(el) === 'file')
  // Nobody can type into it, also when a fieldset around it is disabled.
  const keepsText = (el) => el.readOnly === true || its(el).matches(':disabled')
  // Why no text can go into `el`, or ''.
  const refusesText = (el) => {
    if (keepsText(el)) return 'the field is read only'
    return takesNoText(el) ? 'the element is an input of the type ' + inputType(el) + ', not a text field' : ''
  }

  // A field an outside agent may neither type into nor read: 'password', 'otp',
  // 'card', or '' for any other element. Keep in step with SECRET_KIND_JS in
  // rever-tools-browser/src/browser.rs.
  const secretKind = (el) => {
    if (!el || its(el).nodeType !== 1) return ''
    const type = tagOf(el) === 'INPUT' ? inputType(el) : ''
    const auto = String(its(el).getAttribute('autocomplete') || '').toLowerCase().split(/\s+/)
    if (type === 'password' || auto.includes('current-password') || auto.includes('new-password')) return 'password'
    if (auto.includes('one-time-code')) return 'otp'
    if (auto.some((token) => token.startsWith('cc-'))) return 'card'
    return ''
  }
  // Set by each capture: whether secret field values are hidden beyond passwords.
  let maskSecrets = false

  // The shadow root of an element, a closed one too where a tab of a scan keeps those
  // (`closed_roots.js`).
  const rootOf = (el) => {
    if (el.shadowRoot) return el.shadowRoot
    const kept = window.__reverRoots && viewOf(el).__reverRoots
    return (kept && kept.get(el)) || null
  }

  // The element that receives keys: the focused element of the page, or of `doc`, followed
  // into open shadow roots and same-origin frames. A frame of another origin is returned as is.
  // shortcut: a closed shadow root that nobody kept hides its focus; its host is returned.
  const focusLeaf = (doc) => {
    let el = (doc || document).activeElement
    for (let i = 0; el && i < 64; i++) {
      if (rootOf(el) && rootOf(el).activeElement) {
        el = rootOf(el).activeElement
        continue
      }
      const tag = tagOf(el)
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

  // Whether `node` is `el` or in it, also in a component or a frame of `el`.
  const outward = (p) => p.assignedSlot || its(p).parentNode || p.host || (p !== document && p.defaultView && p.defaultView.frameElement)
  const isInside = (node, el) => {
    for (let p = node; p; p = outward(p)) if (p === el) return true
    return false
  }

  const roleOf = (el, tag) => {
    // The first role the author listed that exists; an unknown one falls back to the tag.
    const explicit = attr(el, 'role').toLowerCase().split(/\s+/).find((r) => ARIA_ROLES.has(r))
    if (explicit) {
      return explicit === 'presentation' ? 'none' : explicit === 'img' ? 'image' : explicit
    }
    const role = tagRole(el, tag)
    // Chrome reports an element the author made draggable as a group.
    return role === 'generic' && its(el).getAttribute('draggable') === 'true' ? 'group' : role
  }

  const tagRole = (el, tag) => {
    switch (tag) {
      case 'A':
      case 'AREA':
        return its(el).hasAttribute('href') ? 'link' : 'generic'
      case 'INPUT':
        return INPUT_ROLES.get(inputType(el)) || (its(el).hasAttribute('list') ? 'combobox' : 'textbox')
      case 'SELECT':
        return el.multiple || el.size > 1 ? 'listbox' : 'combobox'
      case 'IMG':
        // alt="" is the author saying the image is decoration.
        return its(el).getAttribute('alt') === '' ? 'none' : 'image'
      case 'TH':
        return attr(el, 'scope') === 'row' ? 'rowheader' : 'columnheader'
      case 'HEADER':
      case 'FOOTER': {
        // Only a page-level header or footer is a landmark.
        const scoped = its(el).closest('article,aside,main,nav,section')
        if (tag === 'HEADER') return scoped ? 'sectionheader' : 'banner'
        return scoped ? 'sectionfooter' : 'contentinfo'
      }
      case 'SECTION':
        // A section is a landmark only once it is named.
        return its(el).hasAttribute('aria-label') || its(el).hasAttribute('aria-labelledby') ? 'region' : 'generic'
    }
    return TAG_ROLES.get(tag) || 'generic'
  }

  // The rendered children: a shadow tree replaces the light children, and a slot shows
  // what was assigned to it.
  const flatKids = (el) => {
    if (rootOf(el)) return rootOf(el).childNodes
    if (its(el).localName === 'slot' && el.assignedNodes) {
      const assigned = el.assignedNodes({ flatten: true })
      if (assigned.length) return assigned
    }
    return its(el).childNodes
  }

  // Text an element contributes to a name computed from content.
  const textOf = (el) => {
    let out = ''
    const kids = flatKids(el)
    for (let i = 0; i < kids.length; i++) {
      const c = kids[i]
      if (its(c).nodeType === 3) {
        out += c.data
        continue
      }
      if (its(c).nodeType !== 1) continue
      const tag = tagOf(c)
      // A control inside a label contributes its value, not its option list.
      if (SKIP_TAGS.has(tag) || tag === 'SELECT' || tag === 'TEXTAREA') continue
      if (its(c).getAttribute('aria-hidden') === 'true') continue
      const cs = styleOf(c)
      if (!cs || cs.display === 'none' || cs.visibility !== 'visible') continue
      const inner = attr(c, 'aria-label') || (tag === 'IMG' ? attr(c, 'alt') : '') || textOf(c)
      out += String(cs.display).indexOf('inline') === 0 ? inner : ' ' + inner + ' '
    }
    return out
  }
  const contentName = (el) => squash(textOf(el)).trim()

  const firstChild = (el, tag) => {
    for (let i = 0; i < its(el).children.length; i++) {
      if (tagOf(its(el).children[i]) === tag) return its(el).children[i]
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
      if (its(el).labels && its(el).labels.length) {
        const name = squash(Array.prototype.map.call(its(el).labels, textOf).join(' ')).trim()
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
    const host = el.isContentEditable && !(its(el).parentElement && its(el).parentElement.isContentEditable)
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
    if ((!group && its(el).matches && its(el).matches(':disabled')) || attr(el, 'aria-disabled') === 'true') {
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
      for (let p = its(el).parentElement; p; p = its(p).parentElement) {
        if (its(p).tagName === 'UL' || its(p).tagName === 'OL' || its(p).tagName === 'MENU') level++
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
    const parent = its(el).parentElement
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
    const input = its(el).control
    if (!input || input.tagName !== 'INPUT' || (input.type !== 'checkbox' && input.type !== 'radio')) return false
    if (attr(input, 'aria-label') || attr(input, 'aria-labelledby')) return false
    const kids = its(el).children
    return kids.length === 0 || (kids.length === 1 && kids[0] === input)
  }

  // A checkbox, a radio or a field for a file: what sites hide and draw anew.
  const isDrawnAnew = (el) => tagOf(el) === 'INPUT' && /^(checkbox|radio|file)$/.test(inputType(el))

  // Whether `el` has a box that a press can go to: not one pixel, as `sr-only` of Tailwind has,
  // and not one that is cut to nothing, as `btn-check` of Bootstrap.
  const hasSize = (el, cs) => {
    const r = el.getBoundingClientRect()
    const cut = /^rect\(0(px)?(,? 0(px)?){3}\)$/.test(cs.clip || '') || /^inset\((50|100)%/.test(cs.clipPath || '')
    return r.width > 1 && r.height > 1 && !cut
  }

  // What a person sees and presses for the control `el` that only its own style hides: its label,
  // or the drawing it lies over with no opacity, as the switch of Material UI. null when it is
  // shown as it is, or when nothing stands for it.
  const drawnAs = (el, tag, cs) => {
    if (tag !== 'INPUT' || !isDrawnAnew(el) || cs.visibility !== 'visible') return null
    const size = hasSize(el, cs)
    if (size && parseFloat(cs.opacity) !== 0) return null
    const label = Array.from(el.labels || []).find(shownEl)
    if (label) return label
    // A trap for programs has no label and is left out of the order of the Tab key.
    const pressed = size && cs.pointerEvents !== 'none' && attr(el, 'tabindex') !== '-1'
    return pressed && hits(el, el.getBoundingClientRect()) !== false ? el : null
  }

  // The control without any box, as with `hidden peer` of Tailwind, that the label `el` is shown
  // for: the label is the control then.
  const standsFor = (el) => {
    const control = its(el).control
    if (!control || !isDrawnAnew(control) || control.getClientRects().length > 0) return null
    const cs = styleOf(control)
    if (!cs || cs.display !== 'none') return null
    return Array.from(control.labels || []).find(shownEl) === el ? control : null
  }

  // The bullet or number Chrome reports as a list item's first child.
  // shortcut: bullets and decimal numbers only; other numbering styles (letters, roman)
  // get no marker line. Add them here if an outline needs to match on those lists.
  const BULLETS = { disc: '\u2022', circle: '\u25e6', square: '\u25a0' }
  const listMarker = (el, cs, ordinals) => {
    if (cs.display !== 'list-item' || (cs.listStyleImage && cs.listStyleImage !== 'none')) return ''
    const type = cs.listStyleType
    if (BULLETS[type]) return BULLETS[type]
    const list = its(el).parentElement
    if (type !== 'decimal' || !list) return ''
    let known = ordinals.get(list)
    if (!known) {
      known = new Map()
      const items = Array.prototype.filter.call(its(list).children, (c) => its(c).tagName === 'LI')
      const step = list.reversed ? -1 : 1
      let n = typeof list.start === 'number' && its(list).hasAttribute('start') ? list.start : step < 0 ? items.length : 1
      for (const item of items) {
        if (its(item).hasAttribute('value')) n = item.value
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
    if (EVENTS.some((e) => typeof el['on' + e] === 'function') || its(el).hasAttribute('onclick')) return true

    const ti = its(el).getAttribute('tabindex')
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

  // With `only`, an element or a document, it reads the nodes of that alone and leaves the
  // refs as they are.
  function capture(opts, only) {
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
      const tag = tagOf(el)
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
        const drawn = drawnAs(el, tag, cs)
        // Where a person sees and presses it, when it has no size of its own.
        const at = drawn && drawn !== el && !hasSize(el, cs) ? drawn.getBoundingClientRect() : r
        // An iframe clips its document like overflow does.
        const ox = isFrame ? 'clip' : cs.overflowX
        const oy = isFrame ? 'clip' : cs.overflowY
        const scrolls = SCROLLING_OVERFLOW.has(ox) || SCROLLING_OVERFLOW.has(oy)
        lay.nodeIndex.push(idx)
        if (windowTakesOverflow(el, tag)) lay.windowOverflow.push(idx)
        lay.bounds.push([at.left + ctx.offX, at.top + ctx.offY, at.width, at.height])
        lay.styles.push([
          intern(cs.visibility), intern(drawn ? '1' : cs.opacity), intern(ox), intern(oy),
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
      if (axOut && its(el).getAttribute('aria-hidden') !== 'true') {
        const control = shown && tag === 'LABEL' ? standsFor(el) : null
        const role = control ? roleOf(control, 'INPUT') : roleOf(el, tag)
        const node = { nodeId: String(id), backendDOMNodeId: id, role: { value: role }, childIds: [] }
        // visibility can be turned back on by a descendant, so the node stays as a
        // silent container instead of taking its subtree with it.
        if (control) describe(control, 'INPUT', role, node)
        else if (shown && !quiet) describe(el, tag, role, node)
        else node.ignored = true
        // What an agent or the user typed makes no other row of the one the field is in:
        // rows are compared by the text before it.
        const field = control || el
        const put = state.typed.get(field)
        const now = node.value ? node.value.value : ''
        if (put && secretKind(field)) letGo(field)
        else if (put && sameText(put.text, now)) node.before = { value: put.first }
        // A point in time stays the same however the page words it ("3 s ago"), but one of
        // this minute may be a clock.
        const when = tag === 'TIME' ? Date.parse(attr(el, 'datetime')) : NaN
        if (when) {
          node.before = { value: attr(el, 'datetime') }
          node.moves = Math.abs(when - Date.now()) < 60000
        }
        // Chrome leaves out a canvas that has neither a name nor fallback content.
        if (tag === 'CANVAS' && !node.name && !its(el).children.length && !/\S/.test(its(el).textContent || '')) {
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
        shadowDepth: ctx.shadowDepth + (rootOf(el) ? 1 : 0), frameDepth: ctx.frameDepth,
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
        if (its(c).nodeType === 1) visit(c, child, childOut)
        else if (its(c).nodeType === 3 && childOut && shown && !quiet && /[^ \t\n\r\f]/.test(c.data)) {
          const tid = 't' + ++textSeq
          // Text reads as rendered: whitespace collapses unless the element preserves it.
          const text = PRESERVES_SPACE.test(cs.whiteSpace) ? c.data : squash(c.data)
          ctx.ax.push({ nodeId: tid, role: { value: 'StaticText' }, name: { value: text } })
          childOut.push(tid)
        }
      }
    }

    const nodes = [rootNode(document)]
    const top = !only ? document.documentElement : its(only).nodeType === 9 ? only.documentElement : only
    if (top) {
      visit(
        top,
        {
          ax: nodes, parentIdx: 0, path: null, count: { n: 0 }, offX: window.scrollX, offY: window.scrollY,
          shadowDepth: 0, frameDepth: 0, cursor: '', layer: 0, main: !only
        },
        nodes[0].childIds
      )
    }
    if (only) return nodes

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
        let p = its(el).parentElement
        while (p) {
          if (hitSet.has(p)) hasInnerHit.add(p)
          p = its(p).parentElement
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
        innerWidth: window.innerWidth, innerHeight: window.innerHeight, errors: state.errors,
        taken: state.taken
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
  function setRefs(map, taken) {
    const refs = new Map()
    for (const ref of Object.keys(map)) {
      const el = state.last && state.last.get(map[ref])
      if (el) refs.set(ref, el)
    }
    state.refs = refs
    state.taken = taken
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

  const parentOf = (el) => its(el).parentElement || (its(el).parentNode && its(el).parentNode.host) || null
  // Shown: a box that is not empty, not hidden and not fully transparent. It can
  // still be scrolled out of view or covered; `point` checks for a cover.
  const shownEl = (el) => {
    if (!el.getClientRects || el.getClientRects().length === 0) return false
    const cs = styleOf(el)
    if (!cs || cs.visibility !== 'visible') return false
    const drawn = drawnAs(el, tagOf(el), cs)
    if (drawn && drawn !== el) return true
    const r = el.getBoundingClientRect()
    if (!(r.width > 0 && r.height > 0)) return false
    for (let p = drawn ? parentOf(el) : el, i = 0; p && i < 64; p = parentOf(p), i++) {
      const ps = styleOf(p)
      if (ps && parseFloat(ps.opacity) === 0) return false
    }
    return true
  }
  const actionableOf = (el) => {
    for (let p = el, i = 0; p && i < 32; p = parentOf(p), i++) {
      if (ACTIONABLE_ROLES.has(roleOf(p, tagOf(p)))) return p
    }
    return el
  }

  // Every rendered element, open shadow roots and slotted children included.
  const eachRendered = (fn) => {
    let visited = 0
    const walk = (el) => {
      if (++visited > MAX_VISITED) throw TOO_BIG
      const tag = tagOf(el)
      if (SKIP_TAGS.has(tag)) return
      const cs = styleOf(el)
      if (!cs || cs.display === 'none') return
      fn(el, tag)
      const kids = flatKids(el)
      for (let i = 0; i < kids.length; i++) if (its(kids[i]).nodeType === 1) walk(kids[i])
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
      const tag = tagOf(el)
      if (SKIP_TAGS.has(tag) || tag === 'SELECT' || tag === 'TEXTAREA') return ''
      const cs = styleOf(el)
      if (!cs || cs.display === 'none') return ''
      const before = found.length
      let text = ''
      if (tag === 'INPUT' && LABEL_INPUTS.has(inputType(el))) text = String(el.value || '')
      const kids = flatKids(el)
      for (let i = 0; i < kids.length; i++) {
        const c = kids[i]
        if (its(c).nodeType === 3 && cs.visibility === 'visible') text += c.data
        else if (its(c).nodeType === 1) text += walk(c)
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
      if (rootOf(el)) roots.push(rootOf(el))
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
      if (node && its(node).nodeType === 1) found.push(node)
    }
    return found
  }

  // A candidate as one line: its ref when the last snapshot gave it one, its role and
  // name. A ref key is page-owned state, so only the shape a snapshot gives is printed.
  const candidateLine = (el, refOf) => {
    const tag = tagOf(el)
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

  // What is on top at the centre of `r`, a box of `el`. null when the engine cannot tell.
  const topAt = (el, r) => {
    const root = el.getRootNode ? el.getRootNode() : el.ownerDocument
    const probe = root && typeof root.elementFromPoint === 'function' ? root : el.ownerDocument
    if (!probe || typeof probe.elementFromPoint !== 'function') return null
    return probe.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)
  }

  const inLabelOf = (node, el) => {
    for (let p = node, i = 0; p && i < 64; p = parentOf(p), i++) {
      if (its(p).tagName && tagOf(p) === 'LABEL' && its(p).control === el) return true
    }
    return false
  }

  // Whether a press at the centre of `r` lands on `el`. null when the engine cannot tell.
  const hits = (el, r) => {
    const top = topAt(el, r)
    if (!top) return null
    if (its(el).contains(top) || inLabelOf(top, el)) return true
    // As it is drawn: what a component shows in a slot is in the box around the slot.
    for (let p = top, i = 0; p && i < 64; p = p.assignedSlot || parentOf(p), i++) if (p === el) return true
    return false
  }

  const quarters = (r) => [[0, 0], [1, 0], [0, 1], [1, 1]].map(([x, y]) => (
    { left: r.left + x * r.width / 2, top: r.top + y * r.height / 2, width: r.width / 2, height: r.height / 2 }))

  // The box of `el` whose centre a press goes to: the whole one or, when something else is
  // there, also another control in `el`, one where `el` is on top. That is a line of a link that goes on in the next one,
  // the part beside a badge, or something in `el` that stands outside its box. For a checkbox
  // that is drawn as something else it is the label.
  const pressedBox = (el) => {
    const whole = el.getBoundingClientRect()
    const nested = (r) => boxesOver(topAt(el, r), el).some((p) =>
      /^(button|link|menuitem|option|tab|treeitem)$/.test(roleOf(p, tagOf(p))))
    const over = hits(el, whole)
    if (over === null || (over && !nested(whole))) return whole
    const boxOf = (node) => node.getBoundingClientRect()
    const own = [
      ...Array.from(el.getClientRects()), ...quarters(whole),
      ...Array.from(el.querySelectorAll('*')).slice(0, 64).map(boxOf)
    ].find((r) => hits(el, r) && !nested(r))
    if (own || over) return own || whole
    for (const label of Array.from(its(el).labels || [])) {
      const free = [boxOf(label), ...quarters(boxOf(label)), ...Array.from(label.children).map(boxOf)].find((r) => {
        const top = topAt(label, r)
        // Not on a link in the label, as to the terms one agrees to.
        return top && label.contains(top) && !boxesOver(top, label).some(isControl)
      })
      if (free) return free
    }
    return whole
  }

  // Whether a list that scrolls or a box that is shut keeps the centre of `r` out of sight.
  const isClipped = (el, r) => {
    const x = r.left + r.width / 2
    const y = r.top + r.height / 2
    for (let p = parentOf(el), i = 0; p && !/^(BODY|HTML)$/i.test(its(p).tagName) && i < 64; p = parentOf(p), i++) {
      const cs = styleOf(p)
      const c = p.getBoundingClientRect()
      if (cs && cs.overflow && cs.overflow !== 'visible' &&
        (x < c.left || y < c.top || x > c.left + c.width || y > c.top + c.height)) return true
    }
    return false
  }

  // `topAt` when that is not `el`, something inside it, something it sits in, or its own
  // label.
  const coverOf = (el, r) => {
    if (hits(el, r) !== false) return null
    const top = topAt(el, r)
    for (let p = el, i = 0; p && i < 64; p = parentOf(p), i++) if (p === top) return null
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
      if (rootOf(el)) kidsOf(rootOf(el))
      kidsOf(el)
    }
    const kidsOf = (node) => {
      const kids = its(node).childNodes || []
      for (let i = 0; i < kids.length; i++) if (its(kids[i]).nodeType === 1) visit(kids[i])
    }
    const carried = (el) => {
      for (const name of names) {
        // By name alone: whether the attribute has a value would answer a guess.
        if (its(el).hasAttribute && its(el).hasAttribute(String(name))) return String(name)
      }
      return null
    }
    const inside = (el) => {
      const kids = its(el).childNodes || []
      for (let i = 0; i < kids.length; i++) {
        const kid = kids[i]
        if (its(kid).nodeType !== 1) continue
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
        const v = its(el).getAttribute ? its(el).getAttribute(String(name)) : null
        if (v != null && carries(v)) { hit = String(name); return }
      }
      if (rootOf(el)) kidsOf(rootOf(el))
      if (el.content && el.content.nodeType === 11) kidsOf(el.content)
      kidsOf(el)
    }
    const kidsOf = (node) => {
      const kids = its(node).childNodes || []
      for (let i = 0; i < kids.length && !hit; i++) if (its(kids[i]).nodeType === 1) visit(kids[i])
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
  // own script reads the elements, a form among them through `its`.
  function selectAll(a) {
    const refusal = guardRefusal(a.guardAttrs) || urlGuardRefusal(a.urlGuard)
    if (refusal) return { error: refusal }
    const found = selectorMatches(String(a.selector))
    if (found.error) return { error: found.error }
    return { els: found.el ? [found.el] : found.matches, its }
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
    if (!range || !its(host).contains(range.commonAncestorContainer)) {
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

  // `cover` and what is around it, up to the first box that holds `el` as well.
  const boxesOver = (cover, el) => {
    const around = new Set()
    for (let p = el, i = 0; p && i < 64; p = parentOf(p), i++) around.add(p)
    const boxes = []
    for (let p = cover, i = 0; p && i < 64 && !around.has(p); p = parentOf(p), i++) boxes.push(p)
    return boxes
  }

  // Whether `cover`, on top of `el`, is another layer of the page (a dialog, a
  // banner, a fixed overlay) rather than part of the same field, such as the
  // placeholder of a custom select laid over its input.
  const isOtherLayer = (cover, el) => boxesOver(cover, el).some((p) => {
    const tag = tagOf(p)
    const role = attr(p, 'role').toLowerCase()
    const cs = styleOf(p)
    return tag === 'DIALOG' || role === 'dialog' || role === 'alertdialog' ||
      attr(p, 'aria-modal') === 'true' || (cs && cs.position === 'fixed')
  })

  const reachesOver = (box, el) => {
    const c = box.getBoundingClientRect()
    const f = el.getBoundingClientRect()
    return c.left < f.left - 4 || c.top < f.top - 4 ||
      c.left + c.width > f.left + f.width + 4 || c.top + c.height > f.top + f.height + 4
  }

  // Whether a press on `p` does something of its own.
  const isControl = (p) => {
    const above = parentOf(p) && styleOf(parentOf(p))
    return ACTIONABLE_ROLES.has(roleOf(p, tagOf(p))) ||
      isClickTarget(p, styleOf(p) || {}, above ? above.cursor : '')
  }

  // Whether a press on `cover`, on top of `el` at the centre of `r`, stays away from `el`:
  // another layer, a bar that stays while the page scrolls, or a control that is no part of
  // `el`, as the entry of an open list. A placeholder or an icon drawn over a field hands the
  // press on. Any other control gets none through a control or something larger than itself.
  const takesThePress = (cover, el, r) => {
    // Of a banner in a component the page sees only the element that holds it.
    for (let i = 0; rootOf(cover) && i < 64; i++) {
      const inner = rootOf(cover).elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)
      if (!inner || inner === cover) break
      cover = inner
    }
    const tag = tagOf(el)
    const button = roleOf(el, tag) === 'button' ||
      (!/^(INPUT|TEXTAREA|SELECT|LABEL|CANVAS)$/.test(tag) && !el.isContentEditable && isControl(el))
    return isOtherLayer(cover, el) || boxesOver(cover, el).some((p) => {
      const cs = styleOf(p)
      if (cs && cs.position === 'sticky') return true
      // Nobody sees it, so it is there for the press, as a file input over its button.
      if (cs && cs.opacity === '0') return false
      return button ? isControl(p) || reachesOver(p, el) : isControl(p) && reachesOver(p, el)
    })
  }

  // Whether `cover`, on top of the field `el`, is part of the field: inside the
  // field's wrapper (its parent or grandparent), within the field's box and not a
  // control of its own, such as the placeholder of a custom select or a floating
  // label. A sticky header, a banner or a dialog over the field is not, and the
  // press that starts typing would land on it.
  const partOfField = (cover, el) => {
    if (isOtherLayer(cover, el)) return false
    const wrapper = parentOf(el) && (parentOf(parentOf(el)) || parentOf(el))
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
      if (reachesOver(p, el)) return false
      const tag = tagOf(p)
      const role = attr(p, 'role').toLowerCase()
      if (/^(A|BUTTON|INPUT|SELECT|TEXTAREA)$/.test(tag)) return false
      if (tag === 'LABEL' && !ownLabel(p)) return false
      if (/^(button|link|checkbox|radio|switch|tab|menuitem|menuitemcheckbox|menuitemradio|option)$/.test(role)) return false
    }
    return !!wrapper && p === wrapper
  }


  const NO_OPTION = 'a press does not reach the option of a closed select. Use browser_select_option with the ref of the select.'
  const NOT_TAKEN = 'the field did not take the text. It may hold only numbers or fewer characters.'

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
    if (!isInside(focusLeaf(), el) && its(el).focus) {
      sendChange(focusLeaf())
      its(el).focus()
    }
    // As in `takeFocus`.
    const leaf = focusLeaf(el.ownerDocument)
    if (!leaf) return { error: 'the element did not take the focus' }
    const tag = tagOf(leaf)
    if (tag === 'IFRAME' || tag === 'FRAME') {
      return { error: 'the focus is in a frame of another origin. Use a ref from a snapshot of that frame.' }
    }
    // The page may move the focus while it is given: the commit goes to the focus.
    if (a.guard && secretKind(leaf)) return { ok: secretKind(leaf) }
    if (!isInside(leaf, el)) return { error: 'the focus moved to another element. Call browser_snapshot and try again.' }
    const field = tag === 'TEXTAREA' || (tag === 'INPUT' && TEXT_INPUTS.has(inputType(leaf)))
    if (!field && !leaf.isContentEditable) {
      return { error: 'the element is a <' + tag.toLowerCase() + '>, not a text field or editor' }
    }
    if (field && keepsText(leaf)) return { error: 'the field is read only' }
    const view = viewOf(leaf)
    // True when a handler of the page called preventDefault: the page took the text.
    const fire = (Kind, type, init) => {
      const ev = eventFor(leaf, Kind, type, init)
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
      if (!state.edited.has(leaf)) state.edited.set(leaf, before)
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
        return { error: NOT_TAKEN }
      }
      notePut(leaf, before)
    } else {
      insertIntoEditor(leaf, text)
    }
    fire(view.InputEvent, 'input', {
      bubbles: true, composed: true, inputType: kind, data: carry ? null : text, dataTransfer: carry ? data : null
    })
    return { ok: '' }
  }

  // ---- a press and an Enter key, as a person makes them ---------------------
  //
  // For a tab in the background, where the engine's own mouse and keyboard do not reach.
  // The events are untrusted, so the engine adds nothing to them but what a click does:
  // the focus, `change` and the submit of a form are done here.

  // The inputs of one line of text: Enter submits their form, and a second one in a form
  // without a button keeps it from that.
  const ONE_LINE = new Set([...TEXT_INPUTS, 'date', 'month', 'week', 'time', 'datetime-local'])
  const oneLine = (el) => tagOf(el) === 'INPUT' && ONE_LINE.has(inputType(el))

  const isDisabled = (el) => {
    const control = its(el).closest('button, input, select, textarea, option')
    return !!control && control.matches(':disabled')
  }

  // `change` for a field left with another text than the page was told. The engine sends
  // it for the keys of a person only.
  const sendChange = (el) => {
    const told = state.edited.get(el)
    state.edited.delete(el)
    if (told !== undefined && el.value !== told) {
      const view = viewOf(el)
      el.dispatchEvent(new view.Event('change', { bubbles: true }))
    }
  }

  // Whether the keys of `leaf` are those for `el`, which takes no focus itself: the list of
  // a combobox, or the option it marks by now. A key for another option acts on the marked one.
  const marksIn = (leaf, el) => {
    const named = (name) => attr(leaf, name).split(/\s+/).map((id) => id && leaf.getRootNode().getElementById(id)).filter(Boolean)
    const marked = named('aria-activedescendant')
    if (marked.some((option) => isInside(option, el) || isInside(el, option))) return true
    return roleOf(leaf, tagOf(leaf)) === 'combobox' &&
      named('aria-controls').concat(named('aria-owns')).some((list) => isInside(list, el))
  }

  // Give `el` the focus for keys. An error when they would go to something else.
  // `typing`: they are a text, and a press came before it. A field that is read only until it
  // has the focus is none by now.
  const takeFocus = (el, typing) => {
    const before = state.before
    state.before = null
    if (typing) {
      const leaf = focusLeaf()
      const field = leaf && (/^(INPUT|TEXTAREA)$/.test(tagOf(leaf)) || leaf.isContentEditable)
      // The press opened a field of its own, as a button that shows the search box does.
      // Or it gave the focus back to one that takes the keys for `el`, as in a grid. Not when
      // `el` is a field too: then the other one only refused to let go.
      const own = /^(INPUT|TEXTAREA)$/i.test(its(el).tagName) || el.isContentEditable
      const cell = /^(TD|TH|CANVAS)$/i.test(its(el).tagName) || /^(grid)?cell$/.test(attr(el, 'role'))
      const moved = before && (leaf !== before.leaf || (!own && (before.left || cell)))
      if (moved && field && !refusesText(leaf)) return { ok: true }
    }
    // A key for a row that can have the focus is not one for the field in it.
    const itself = !typing && takesPress(el) && !delegates(el) && tagOf(el) !== 'IFRAME'
    if ((itself || !isInside(focusLeaf(), el)) && its(el).focus) its(el).focus()
    // Of its own document: the page around a frame hears later that the focus went there.
    const leaf = focusLeaf(el.ownerDocument)
    // A paragraph of an editor, or the label of a field, stands for what has the focus.
    const stands = isInside(leaf, el) || (leaf && (leaf === its(el).control ||
      (leaf.isContentEditable && isInside(el, leaf)) || (!typing && marksIn(leaf, el))))
    const error = stands ? typing && refusesText(leaf) : 'the element did not take the focus, so no key was sent'
    return error ? { error } : { ok: true }
  }

  // Whether a press can give `el` the focus. A box that only scrolls gets it from the
  // keyboard and from a script, but not from a press.
  const takesPress = (el) => {
    const tag = tagOf(el)
    if (/^-?\d/.test(attr(el, 'tabindex'))) return true
    if (tag === 'A' || tag === 'AREA') return its(el).hasAttribute('href')
    return /^(INPUT|BUTTON|SELECT|TEXTAREA|IFRAME|SUMMARY)$/.test(tag) || delegates(el) || el.isContentEditable === true
  }
  const delegates = (el) => !!rootOf(el) && rootOf(el).delegatesFocus === true

  // The focus goes to the first element from `el` up that takes it. When there is none
  // the field that had it loses it.
  const focusByPress = (el) => {
    const from = focusLeaf()
    if (from !== el) sendChange(from)
    for (let p = el; p; p = parentOf(p)) {
      if (!takesPress(p)) continue
      its(p).focus({ preventScroll: true })
      const to = focusLeaf()
      if (to === p || to !== from || delegates(p)) return
    }
    if (from && typeof from.blur === 'function') from.blur()
  }

  // One event of a press at (x, y), or of a move there when `other`, the element on its other
  // end, is given or null. False when the page prevented it.
  const mouse = (el, type, x, y, other) => {
    const view = viewOf(el)
    const down = type.endsWith('down')
    const pointer = type.startsWith('pointer')
    const moves = other !== undefined
    const alone = /(enter|leave)$/.test(type)
    const Kind = pointer || type === 'click' ? view.PointerEvent : view.MouseEvent
    return el.dispatchEvent(eventFor(el, Kind, type, {
      bubbles: !alone, cancelable: !alone, composed: !alone, view, clientX: x, clientY: y,
      button: pointer && moves ? -1 : 0, buttons: down ? 1 : 0, detail: pointer || moves ? 0 : 1,
      pointerType: 'mouse', isPrimary: true, pressure: down ? 0.5 : 0, relatedTarget: other || null
    }))
  }

  // `el` and what is around it as it is drawn, the innermost first.
  const around = (el) => {
    const all = []
    for (let p = el; p; p = p.assignedSlot || parentOf(p) || (viewOf(p) !== window && viewOf(p).frameElement)) all.push(p)
    return all
  }

  // The pointer comes to `el`, from where the last hover or press left it or from outside of the page.
  // The events and their order are the engine's. A script cannot give an element `:hover`:
  // what only a style shows then stays closed.
  // shortcut: around a frame the place is still that in the frame.
  const hover = (el) => {
    scrollIntoViewIfNeeded(el)
    const r = pressedBox(el)
    const [x, y] = [r.left + r.width / 2, r.top + r.height / 2]
    // What the pointer meets: a part of `el` can be what listens.
    const top = topAt(el, r)
    const to = top && isInside(top, el) ? top : el
    const entered = around(to)
    const last = state.hovered || []
    const left = last.filter((p) => p.isConnected)
    const from = left[0] === last[0] && last[0] || null
    state.hovered = entered
    const both = (el, type, other) => { for (const kind of ['pointer', 'mouse']) mouse(el, kind + type, x, y, other) }
    if (from !== to) {
      if (from) both(from, 'out', to)
      for (const p of left) if (!entered.includes(p)) both(p, 'leave', to)
      both(to, 'over', from)
      for (const p of entered.slice().reverse()) if (!left.includes(p)) both(p, 'enter', from)
    }
    both(to, 'move', null)
    return { ok: true }
  }

  // The first half of a click. The page runs before the second one (`release`), as it does
  // while a person holds the button.
  const press = (el) => {
    if (isDisabled(el)) return { error: 'the element is disabled, so it was not pressed' }
    if (tagOf(el) === 'OPTION' && el.getClientRects().length === 0) return { error: NO_OPTION }
    scrollIntoViewIfNeeded(el)
    const r = pressedBox(el)
    const held = { el, x: r.left + r.width / 2, y: r.top + r.height / 2, mouse: true, left: false }
    state.pressed = held
    // The pointer is here now: the next hover leaves this element.
    state.hovered = around(el)
    // A page that prevents pointerdown gets no mouse events of this press, and with them
    // goes the move of the focus.
    held.mouse = mouse(el, 'pointerdown', held.x, held.y)
    if (held.mouse && mouse(el, 'mousedown', held.x, held.y)) {
      const from = focusLeaf()
      // What the page takes away before the focus moves goes because of the press itself.
      const there = el.isConnected && !isDisabled(el)
      focusByPress(el)
      held.left = there && !!from && from !== from.ownerDocument.body && focusLeaf() !== from
    }
    return { ok: true }
  }

  const release = () => {
    const held = state.pressed
    state.pressed = null
    // The press led to another page: there is nothing left to click.
    if (!held) return { ok: true }
    const { el, x, y } = held
    const doc = el.ownerDocument
    // The button goes up over the page also when it took the element away: a drag waits
    // for that. Only the element that was pressed gets the click.
    const under = el.isConnected ? el : doc.elementFromPoint(x, y) || doc.documentElement
    const clicks = el.isConnected && !isDisabled(el)
    mouse(under, 'pointerup', x, y)
    if (held.mouse) mouse(under, 'mouseup', x, y)
    if (clicks) {
      if (el.isConnected && !isDisabled(el)) mouse(el, 'click', x, y)
    } else if (held.left) {
      // A field that saves when it loses the focus can draw its list again. Without that
      // the press itself did it, as an entry of a list that is chosen on mousedown.
      return { error: 'the page took the element away or disabled it while it was pressed, so it got no click. Call browser_snapshot and see what changed before you press again.' }
    }
    return { ok: true }
  }

  // The controls of a form in page order. `elements` leaves its image buttons out.
  const controlsOf = (form) => Array.from(form.getRootNode().querySelectorAll('button, input, textarea'))
    .filter((control) => control.form === form)
  // The button an Enter in a field of the form presses.
  const defaultButton = (controls) => controls.find((control) =>
    control.tagName.toUpperCase() !== 'TEXTAREA' && /^(submit|image)$/.test(control.type))
  // Words the author gave a button that shows none, such as one with an icon.
  const hintsOf = (el) => ['id', 'name', 'class', 'data-testid', 'src'].map((name) => cut(attr(el, name), 80))
    .join(' ').replace(/([a-z])([A-Z])/g, '$1 $2').replace(/_/g, ' ')
  const buttonName = (el) => cut(normalize(nameOf(el, tagOf(el), 'button') || hintsOf(el)), 80)

  // Whether something other than a field does more on a click than open another page.
  const isButton = (el, tag, role) => {
    if (tag === 'BUTTON' || role === 'button' || (tag === 'INPUT' && /^(submit|button|image|reset)$/.test(inputType(el)))) return true
    if (tag === 'INPUT' || tag === 'SELECT' || tag === 'OPTION' || tag === 'LABEL') return false
    const cs = styleOf(el)
    const above = parentOf(el)
    const aboveStyle = above && styleOf(above)
    const goes = tag === 'A' && /^(?!#|javascript:)./i.test(attr(el, 'href')) && !its(el).hasAttribute('onclick')
    if (goes || !cs || !(tag === 'A' || isClickTarget(el, cs, aboveStyle ? aboveStyle.cursor : ''))) return false
    // A whole row that can be pressed is no button.
    return contentName(el).length <= 30
  }

  // Adds the buttons and the fields of `box` to `out`, open shadow roots included.
  const gather = (box, out) => {
    const stack = [box]
    while (stack.length && out.left > 0) {
      const el = stack.pop()
      if (out.seen.has(el)) continue
      out.seen.add(el)
      out.left--
      const tag = tagOf(el)
      if (!its(el).contains(out.field)) {
        const role = roleOf(el, tag)
        if (oneLine(el)) out.lines.push(el)
        else if (tag === 'TEXTAREA' || el.isContentEditable === true || role === 'textbox') out.editors.push(el)
        else if (isButton(el, tag, role)) {
          out.buttons.push(buttonName(el))
          continue
        }
      }
      stack.push(...Array.from(flatKids(el)).filter((kid) => its(kid).nodeType === 1).reverse())
    }
    return out
  }
  const gathered = (field) => ({ field, seen: new Set([field]), left: 3000, buttons: [], lines: [], editors: [] })

  const textIn = (el) => String((el.value == null ? el.isContentEditable && its(el).textContent : el.value) || '')
  const noteTyped = (el, before) => {
    const was = state.typed.get(el)
    // Another text than the last one typed is the page's, of another row maybe.
    const goesOn = was && sameText(was.text, before)
    state.typed.set(el, { text: textIn(el), first: goesOn ? was.first : before })
  }
  const notePut = (el, before) => {
    noteTyped(el, before)
    const was = state.put.get(el)
    state.put.set(el, { text: textIn(el), first: was ? was.first : before })
  }

  // A field that showed its password hides it again: no text of it is kept. That an agent wrote
  // it stays known, or a scan would take its own password for one of the user.
  const letGo = (el) => {
    state.typed.delete(el)
    if (state.key && state.key.el === el) state.key = null
    const put = state.put.get(el)
    if (put) state.put.set(el, { text: null, first: put.first && '\u2022' })
  }

  // Whether `text` is the one before `key` with one part taken out or replaced by what the
  // key brought. For a break or in an editor the engine does not say what that was: there
  // nothing may be missing. An editor also writes a space at the end as a hard one until the
  // next letter comes.
  const madeBy = (key, text) => {
    const plain = (text) => text.replace(/\u00a0/g, ' ')
    const was = plain(key.before)
    const now = plain(text)
    const most = Math.min(was.length, now.length)
    let head = 0
    while (head < most && was[head] === now[head]) head++
    let tail = 0
    while (tail < most - head && was[was.length - 1 - tail] === now[now.length - 1 - tail]) tail++
    if (key.data == null) return head + tail === was.length
    const data = plain(key.data)
    const came = now.slice(head, now.length - tail)
    if (data === '' || came === '' ? data === came : data.includes(came)) return true
    // What came can begin as the text behind it does: "ab" before "a" also reads as "ba" behind it.
    for (let at = head; at >= Math.max(0, head - data.length); at--) {
      const rest = now.slice(at + data.length)
      if (rest.length <= was.length - at && now.startsWith(data, at) && was.endsWith(rest)) return true
    }
    return false
  }

  // The page may write a text in another form, also when the field is left: 010-1234 for
  // 0101234. Two texts of signs alone are compared as they are.
  const sameText = (a, b) => {
    const bare = (text) => text.replace(/[^\p{L}\p{N}]+/gu, '').toLowerCase()
    return a === b || (bare(a) !== '' && bare(a) === bare(b))
  }

  // What the caller weighs before it gives the field `el` an Enter key.
  const enterFacts = (el) => {
    const tag = tagOf(el)
    // As `submit` finds it: an editor has no `form` of its own.
    const form = its(el).form || its(el).closest('form') || null
    const controls = form ? controlsOf(form) : []
    const inForm = form ? gather(form, gathered(el)) : gathered(el)
    const others = inForm.buttons.length + inForm.lines.length + inForm.editors.length > 0 ||
      controls.some((control) => control !== el && (oneLine(control) || isButton(control, control.tagName.toUpperCase(), '')))
    // A form around the component the field is a part of, which may send it on Enter.
    let outer = false
    const around = []
    let heading = null
    const beside = gathered(el)
    let i = 0
    for (let p = el; p && tagOf(p) !== 'BODY'; p = parentOf(p), i++) {
      if (tagOf(p) === 'FORM') outer = true
      if (i > 6) continue
      for (const name of ['id', 'class', 'name', 'aria-label', 'data-testid', 'action']) around.push(attr(p, name))
      if (!heading) heading = p.querySelector('h1, h2, h3, h4, h5, h6, legend, [role=heading]')
      // Three boxes, and more as long as there is no button at all.
      if (i > 0 && (i <= 3 || !beside.buttons.length)) gather(p, beside)
    }
    const plain = tag === 'INPUT' && /^(text|search|url|tel|number)$/.test(inputType(el))
    const button = defaultButton(controls)
    const put = state.put.get(el)
    const text = textIn(el)
    return {
      ok: {
        line: oneLine(el),
        form: !!form,
        alone: plain && !(form ? others : outer) && !beside.editors.length,
        bare: form
          ? !inForm.buttons.length && !controls.some((control) => isButton(control, control.tagName.toUpperCase(), ''))
          : !outer && !beside.buttons.length,
        filled: put ? put.first !== '' : text !== '',
        theirs: text !== '' && !(put && (put.text === null || sameText(put.text, text))),
        named: normalize([nameOf(el, tag, roleOf(el, tag)), attr(el, 'placeholder'), attr(el, 'title')].join(' ')),
        around: cut(normalize(around.concat(heading ? contentName(heading) : '').join(' ')), 1500),
        buttons: beside.buttons.slice(0, 200),
        submits: button ? buttonName(button) : ''
      }
    }
  }

  // The first half of an Enter key. What the page does on it is done before the second
  // half (`enter`), also what React puts off to the end of the event.
  const keyDown = (el) => {
    if (isDisabled(el)) return { error: 'the field is disabled, so Enter was not pressed' }
    if (focusLeaf() !== el) {
      sendChange(focusLeaf())
      its(el).focus()
    }
    if (focusLeaf() !== el) return { error: 'the field did not take the focus, so Enter was not pressed' }
    state.keyed = { el, goes: key(el, 'keydown') }
    return { ok: true }
  }

  const key = (el, type) => {
    const view = viewOf(el)
    return el.dispatchEvent(eventFor(el, view.KeyboardEvent, type, {
      bubbles: true, cancelable: true, composed: true, view, key: 'Enter', code: 'Enter',
      keyCode: 13, which: 13, charCode: type === 'keypress' ? 13 : 0
    }))
  }

  const enter = () => {
    const keyed = state.keyed
    state.keyed = null
    // The key led to another page.
    if (!keyed) return { ok: true }
    const { el } = keyed
    const view = viewOf(el)
    // As with a person's key in the engine: keypress goes where keydown went and keyup to
    // what has the focus by then. Only the field the key began in is sent.
    const stays = () => el.isConnected && focusLeaf() === el
    const goes = keyed.goes && key(el, 'keypress') && stays() &&
      el.dispatchEvent(eventFor(el, view.InputEvent, 'beforeinput', {
        bubbles: true, cancelable: true, composed: true, view, inputType: 'insertLineBreak'
      }))
    if (goes && stays()) {
      sendChange(el)
      const form = el.form
      const controls = form ? controlsOf(form) : []
      const button = defaultButton(controls)
      if (button) {
        // Does nothing on a disabled one, as the key.
        button.click()
      } else if (form && controls.filter(oneLine).length === 1) {
        form.requestSubmit()
      }
    }
    key(focusLeaf() || el.ownerDocument.documentElement, 'keyup')
    return { ok: true }
  }

  function act(a) {
    // The ref may be gone by now, and with it what `press` keeps.
    if (a.action === 'click') return release()
    if (a.action === 'enter') return enter()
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
        const taken = takeFocus(found.el, true)
        if (taken.error) return taken
      }
      const leaf = focusLeaf()
      if (!leaf) return { ok: '' }
      const tag = tagOf(leaf)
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
      // Every snapshot names its refs from r1, so the same name is another element here.
      if (a.taken !== state.taken) {
        return { error: 'ref "' + a.ref + '" is from another tab or an older snapshot than the last one of this page. Nothing was done. Call browser_snapshot and use a ref from it.' }
      }
    }
    const tag = tagOf(el)

    switch (a.action) {
      case 'point': {
        // null: the pointer goes there, 'text': and keys after it. true and false measure
        // for a mark alone, and false leaves the page where it is.
        const typing = a.value === 'text' || a.cover === 'layer'
        if (typing && (takesNoText(el) || its(el).matches(':disabled'))) return { error: refusesText(el) }
        let scrolled = a.value !== false && scrollIntoViewIfNeeded(el)
        let at = null
        if (a.value == null || typing) {
          const before = { leaf: focusLeaf(), left: false }
          state.before = before
          if (before.leaf) before.leaf.addEventListener('blur', () => { before.left = true }, { once: true })
          // A target is an element, not a place: a click at a covered centre would land
          // on the cover. Typing focuses the field itself afterwards, so there a cover
          // that is part of the field (a placeholder) may take the press.
          const inTheWay = a.selector == null ? takesThePress : a.cover === 'layer' ? (c) => !partOfField(c, el) : () => true
          const look = () => {
            at = pressedBox(el)
            const cover = coverOf(el, at)
            return cover && inTheWay(cover, el, at) ? cover : null
          }
          // A field a component hides in a box of no size, under what it draws for it.
          const wrapper = /^(INPUT|TEXTAREA|SELECT)$/.test(tag) && parentOf(el) && parentOf(parentOf(el))
          const missed = () => {
            const top = topAt(el, at)
            return hits(el, at) === false && !(wrapper && its(wrapper).contains(top) && !boxesOver(top, el).some(isControl))
          }
          const clipped = () => missed() && isClipped(el, at)
          let cover = look()
          if (cover || clipped()) {
            // Under a bar, or below the edge of its list: in the middle it is often free.
            el.scrollIntoView({ block: 'center', inline: 'nearest', behavior: 'instant' })
            scrolled = true
            cover = look()
          }
          if (at.width === 0 && at.height === 0 && missed()) {
            return {
              error: tag === 'OPTION'
                ? NO_OPTION
                : 'the element is not shown now, so nothing was pressed. Call browser_snapshot to see what is.'
            }
          }
          if (clipped() && !cover) {
            return { covered: true, error: 'the element is out of sight in the box around it. Scroll or open that first.' }
          }
          if (cover) {
            const line = candidateLine(cover, refsByElement())
            const what = line.indexOf('no ref ') === 0 ? line.slice(7) : line
            return { covered: true, error: 'the element is covered by ' + what + ' at its centre. Close that first or pick another element.' }
          }
          // picked: what the overlay flash reads back once. The caller clears it.
          if (a.selector != null) state.picked = el
        }
        const r = el.getBoundingClientRect()
        const off = frameOffset(el)
        at = at || r
        return {
          ok: {
            scrolled,
            x: at.left + at.width / 2 + off.x, y: at.top + at.height / 2 + off.y,
            left: r.left + off.x, top: r.top + off.y, width: r.width, height: r.height
          }
        }
      }
      case 'focus':
        return takeFocus(el, a.value === true)
      case 'press':
        return press(el)
      case 'hover':
        return hover(el)
      case 'field':
        return enterFacts(el)
      case 'keydown':
        return keyDown(el)
      case 'submit': {
        const form = its(el).form || its(el).closest('form')
        if (!form) return { error: 'ref is not inside a <form>. Click its submit button instead' }
        form.requestSubmit()
        return { ok: true }
      }
      case 'setValue': {
        if (takesNoText(el) || its(el).matches(':disabled')) return { error: refusesText(el) }
        const view = viewOf(el)
        const fire = (type) => el.dispatchEvent(new view.Event(type, { bubbles: true, composed: type === 'input' }))
        const from = focusLeaf()
        if (from !== el) sendChange(from)
        const before = textIn(el)
        if (tag === 'INPUT' || tag === 'TEXTAREA') {
          if (its(el).focus) its(el).focus()
          // Now: some fields are read only until they have the focus.
          if (keepsText(el)) return { error: refusesText(el) }
          // Through the prototype's setter: frameworks that track the value (React)
          // replace the instance property and would not see a plain assignment.
          const proto = view[tag === 'INPUT' ? 'HTMLInputElement' : 'HTMLTextAreaElement']
          const desc = proto && Object.getOwnPropertyDescriptor(proto.prototype, 'value')
          const put = (text) => {
            if (desc && desc.set) desc.set.call(el, text)
            else el.value = text
          }
          put(a.value)
          // A number field empties itself on a text it cannot hold, and a slider moves to a
          // value of its own.
          const now = textIn(el)
          const other = /^(range|color)$/.test(inputType(el)) && now !== a.value.toLowerCase()
          if (a.value !== '' && (now === '' || other)) {
            put(before)
            return { error: NOT_TAKEN }
          }
        } else if (el.isContentEditable) {
          if (its(el).focus) its(el).focus()
          el.textContent = a.value
        } else {
          return { error: 'ref is a <' + tag.toLowerCase() + '>, not a text field' }
        }
        notePut(el, before)
        fire('input')
        // A field for digits throws letters away, and one for names makes a chip of the text.
        if (tag === 'INPUT' && a.value !== '' && textIn(el) === '' && el.isConnected) {
          return { error: 'the field is empty after the text: the page threw it away or took it already. Call browser_snapshot to see which.' }
        }
        fire('change')
        state.edited.delete(el)
        // Again: what the page made of the text is no text of the user.
        state.typed.get(el).text = state.put.get(el).text = textIn(el)
        return { ok: true }
      }
      case 'text': {
        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return { ok: String(el.value == null ? '' : el.value) }
        const text = its(el).innerText != null ? its(el).innerText : its(el).textContent
        return { ok: String(text == null ? '' : text) }
      }
      case 'select': {
        if (tag !== 'SELECT') return { error: 'ref is a <' + tag.toLowerCase() + '>, not a <select>' }
        if (its(el).matches(':disabled')) return { error: 'the select is disabled' }
        const options = Array.from(el.options)
        const labelOf = (opt) => (opt.label || opt.text || '').trim()
        const wanted = new Set(a.value)
        const chosen = options.filter((opt) => wanted.has(opt.value) || wanted.has(labelOf(opt)))
        if (chosen.length === 0) return { error: 'no option matched', options: options.map(labelOf) }
        for (const opt of options) opt.selected = chosen.includes(opt)
        const view = viewOf(el)
        el.dispatchEvent(new view.Event('input', { bubbles: true }))
        el.dispatchEvent(new view.Event('change', { bubbles: true }))
        return { ok: chosen.map((opt) => labelOf(opt) || opt.value) }
      }
      case 'insertText':
        return insertText(el, a.value || {}, a.selector != null)
      // A wait: the selector names exactly one shown element now.
      case 'find':
        return { ok: true }
      case 'secret':
        return { ok: secretKind(el) }
      // What the row of the element says now, to be compared with what it said.
      case 'look': {
        let row = el
        while (row && state.ids.get(row) !== a.value.row) row = outward(row)
        return row ? { ok: capture(a.value.limits, row) } : { error: 'the element is in another row' }
      }
      case 'scrollState':
        return { ok: { canScroll: el.scrollHeight > el.clientHeight, scrollTop: el.scrollTop } }
    }
    return { error: 'unknown action: ' + a.action }
  }

  // An element, not JSON: what the engine follows into a frame of another origin.
  if (command === 'focusLeaf') return focusLeaf()
  if (command === 'selectAll') return selectAll(arg)
  const out = command === 'capture' ? capture(arg) : command === 'setRefs' ? setRefs(arg, taken) : act(arg)
  return JSON.stringify(out)
}
