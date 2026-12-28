(kind, nth) => {
  // What people do on a page beside a press: a right press, a double press, a stay of the
  // pointer, a drag. Tried on the first item of each list. Says what it was tried on, null when
  // the page has nothing for it or did not take it, false when nothing came of it.
  const shown = (el) => { const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0 }
  const name = (el) => (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 40)
  const away = /delete|trash|remove|\uc0ad\uc81c|\ud734\uc9c0\ud1b5/i
  // Whether a gesture may touch `el`: not in a part of the page that says it cannot be undone, and
  // not on a control whose name sends, pays, signs out or deletes. The walk presses that last, if
  // it may at all, and a finger on it can do the same.
  const asked = everywhere('input,textarea').slice(0, 200).filter(asksForWord)
  const warns = asked.length > 0 || roots().some((root) => saysForGood(plain(textOf(root.body || root))))
  const judged = new Map()
  const names = (el) => {
    const control = el.closest('a,button,label,summary,input,[role=button],[role=link],[role=menuitem],[onclick]')
    if (!control) return ''
    const says = ['aria-label', 'title', 'value'].map((name) => control.getAttribute(name) || '')
    // The text of a whole card is no name.
    const text = plain(textOf(control))
    return plain([...says, text.length > 40 ? '' : text].join(' ')).toLowerCase()
  }
  const never = (says) => forGood.never.parts.some((part) => says.includes(part)) ||
    says.split(/[^\p{L}\p{N}]+/u).some((word) => forGood.never.words.includes(word))
  const may = (el) => {
    // The page and its window are no controls.
    if (!el || !el.closest) return true
    if (!judged.has(el)) judged.set(el, !never(names(el)) && !(warns && noWayBack(el, asked)))
    return judged.get(el)
  }
  // Every event of a gesture goes out here. As if nobody had held it back when it does not.
  const deliver = (el, event) => !may(el) || el.dispatchEvent(event)
  const fire = (el, type, init) => {
    const Kind = /^pointer/.test(type) && window.PointerEvent ? window.PointerEvent : window.MouseEvent
    const r = el.getBoundingClientRect()
    const event = new Kind(type, Object.assign({
      bubbles: !/enter$|leave$/.test(type) || /^drag/.test(type), cancelable: true, composed: true, view: window,
      clientX: r.left + Math.min(r.width / 2, 40), clientY: r.top + r.height / 2
    }, init))
    if (init && init.data) Object.defineProperty(event, 'dataTransfer', { value: init.data })
    return deliver(el, event)
  }
  // The innermost part of an item that is no control of its own.
  const inner = (el) => {
    for (let depth = 0; depth < 6; depth++) {
      const next = childrenOf(el).find((e) => shown(e) && !e.closest('a,button,input,select,textarea'))
      if (!next) break
      el = next
    }
    return el
  }
  const all = (what) => everywhere(what).slice(0, 2000).filter(shown)
  const lists = new Set()
  const items = []
  const found = all('tbody tr,li,article,[role=row],[role=listitem],[role=option],[role=treeitem],[draggable=true]')
  for (const el of found.concat(all('main div,body > div div'))) {
    const list = el.parentElement
    if (!list || lists.has(list) || items.length > 11) continue
    const like = childrenOf(list).filter((e) => e.tagName === el.tagName && e.className === el.className)
    if (like.length < (found.includes(el) ? 1 : 4)) continue
    lists.add(list)
    if (!items.some((other) => other.contains(el))) items.push(el)
  }

  // Cards that are links or buttons themselves: a press opens their page, and a finger that stays or
  // the right button opens something else. First comes what listens to that itself.
  const alike = (el) => {
    const of = (one) => childrenOf(one.parentElement).filter((e) => e.tagName === one.tagName && e.className === one.className).length
    return of(el) > 3 || (childrenOf(el.parentElement).length === 1 && of(el.parentElement) > 3)
  }
  const kinds = new Set()
  const one = (el) => {
    const kind = el.tagName + '.' + el.className
    return !kinds.has(kind) && kinds.add(kind)
  }
  const cards = () => {
    const heard = Array.from(window.__reverHearers || []).filter((el) => el.isConnected && shown(el))
    const own = all('main a,main button,main label,body a[href],body button').filter((el) => !el.closest('nav,header,footer,[role=navigation]') && alike(el))
    return heard.concat(own).filter(one).slice(0, 8)
  }

  const sleep = (time) => new Promise((done) => setTimeout(done, time))
  // Counts what the page does from here on: a call, or a part of it that comes or goes.
  const watch = () => {
    const seen = { count: 0 }
    const note = new MutationObserver((all) => { if (all.some((one) => one.type === 'childList')) seen.count++ })
    for (const root of roots()) note.observe(root, { subtree: true, childList: true })
    const own = window.fetch, sends = XMLHttpRequest.prototype, send = sends.send
    window.fetch = function () { seen.count++; return own.apply(this, arguments) }
    sends.send = function () { seen.count++; return send.apply(this, arguments) }
    seen.end = () => { note.disconnect(); window.fetch = own; sends.send = send }
    return seen
  }
  const type = (el, key, more) => {
    const code = { ArrowRight: 39, ArrowDown: 40, ' ': 32, '/': 191, '?': 191, k: 75 }[key]
    const name = { ' ': 'Space', '/': 'Slash', '?': 'Slash', k: 'KeyK' }[key] || key
    let taken = false
    for (const kind of ['keydown', 'keyup']) {
      const event = new KeyboardEvent(kind, Object.assign({ key, code: name, bubbles: true, cancelable: true, composed: true }, more))
      for (const name of ['keyCode', 'which']) Object.defineProperty(event, name, { value: code })
      taken = !deliver(el, event) || taken
    }
    return taken
  }
  if (kind === 'shortcut') {
    // The keys that open a search or a list of commands on many pages, and nothing else shows.
    const mac = /mac/i.test(navigator.platform || '')
    const [key, more] = [['k', mac ? { metaKey: true } : { ctrlKey: true }], ['/', {}], ['?', { shiftKey: true }]][nth % 3]
    if (document.activeElement && document.activeElement.blur) document.activeElement.blur()
    return (async () => {
      const seen = watch()
      const taken = type(document.body, key, more)
      await sleep(200)
      seen.end()
      return taken || seen.count ? key : false
    })()
  }
  if (kind === 'hold' || kind === 'swipe') {
    // A finger that stays on an item, or pushes it to the side, shows what can be done with it.
    const some = cards().concat(items.map(inner)).filter((el) => !el.closest('[draggable=true]') && may(el))
    if (!some.length) return null
    const touch = (el, type, x) => {
      const r = el.getBoundingClientRect(), at = { clientX: r.left + r.width * 0.7 + x, clientY: r.top + r.height / 2 }
      const [by, touched] = { down: ['pointerdown', 'touchstart'], move: ['pointermove', 'touchmove'], up: ['pointerup', 'touchend'] }[type]
      fire(el, by, Object.assign({ pointerType: 'touch', pointerId: 1, isPrimary: true, buttons: type === 'up' ? 0 : 1 }, at))
      // Not every engine makes the events of a finger.
      const event = new Event(touched, { bubbles: true, cancelable: true, composed: true })
      const finger = Object.assign({ identifier: 1, target: el, pageX: at.clientX, pageY: at.clientY }, at)
      const fingers = type === 'up' ? [] : [finger]
      for (const [name, value] of [['touches', fingers], ['targetTouches', fingers], ['changedTouches', [finger]]]) Object.defineProperty(event, name, { value })
      deliver(el, event)
    }
    return (async () => {
      const seen = watch()
      for (const el of some) touch(el, 'down', 0)
      if (kind === 'hold') await sleep(700)
      for (let n = 1; kind === 'swipe' && n <= 5; n++) {
        for (const el of some) touch(el, 'move', -30 * n)
        await sleep(30)
      }
      for (const el of some) touch(el, 'up', kind === 'swipe' ? -150 : 0)
      await sleep(150)
      seen.end()
      return seen.count ? kind : false
    })()
  }
  if (kind === 'media') {
    // A film or a sound tells the server that somebody plays it.
    const found = all('video,audio').concat(everywhere('audio')).filter(may).slice(0, 3)
    for (const el of new Set(found)) {
      el.muted = true
      for (const type of ['play', 'playing', 'timeupdate', 'pause', 'ended']) deliver(el, new Event(type))
    }
    return found.length ? kind : null
  }
  if (kind === 'wake') {
    // Somebody leaves the page and comes back, and the net was gone for a moment.
    return (async () => {
      const seen = watch(), beacon = navigator.sendBeacon
      if (beacon) navigator.sendBeacon = function () { seen.count++; return beacon.apply(navigator, arguments) }
      let hidden = true
      for (const [name, value] of [['hidden', () => hidden], ['visibilityState', () => hidden ? 'hidden' : 'visible']]) {
        Object.defineProperty(document, name, { configurable: true, get: value })
      }
      const tell = (at, type) => at.dispatchEvent(new Event(type))
      tell(document, 'visibilitychange')
      for (const type of ['blur', 'pagehide', 'offline']) tell(window, type)
      await sleep(100)
      hidden = false
      tell(document, 'visibilitychange')
      for (const type of ['online', 'pageshow', 'focus']) tell(window, type)
      await sleep(200)
      delete document.hidden
      delete document.visibilityState
      if (beacon) navigator.sendBeacon = beacon
      seen.end()
      return seen.count ? kind : false
    })()
  }
  if (kind === 'paste') {
    // A picture that somebody pastes into a text or onto the page.
    const into = all('[contenteditable=true],[contenteditable=""],textarea').slice(0, 2).concat(document.body)
    return (async () => {
      const seen = watch()
      for (const el of into) {
        const data = new DataTransfer()
        data.items.add(new File(['rever test\n'], 'rever test.png', { type: 'image/png' }))
        const event = new Event('paste', { bubbles: true, cancelable: true, composed: true })
        Object.defineProperty(event, 'clipboardData', { value: data })
        deliver(el, event)
      }
      await sleep(200)
      seen.end()
      return seen.count ? kind : false
    })()
  }
  if (kind === 'slide') {
    // A slider that is no field of the browser goes by the keys, and so does the bar between two
    // parts of a page.
    const found = all('[role=slider],[role=separator][tabindex]').filter((el) => !/^INPUT$/i.test(el.tagName) && may(el)).slice(0, 4)
    for (const el of found) {
      if (el.focus) el.focus()
      type(el, 'ArrowRight')
      if (el.blur) el.blur()
    }
    return found.length ? kind : null
  }
  if (kind === 'filedrop') {
    // A place that takes files somebody drops there.
    const says = (el) => [el.getAttribute('id'), el.getAttribute('class'), el.getAttribute('aria-label'), childrenOf(el).length < 6 ? name(el) : ''].join(' ')
    const zone = all('div,section,label,form,p,td').filter((el) => /drop[\s_-]*(zone|area|file|here|your|an?\s)|file[\s_-]*drop|drag (and|&) drop|\ub04c\uc5b4/i.test(says(el)))
    for (const el of zone.reverse().slice(0, 6)) {
      const data = new DataTransfer()
      data.items.add(new File(['name,value\nrever test,1\n'], 'rever test.csv', { type: 'text/csv' }))
      fire(el, 'dragenter', { data })
      if (!fire(el, 'dragover', { data })) {
        fire(el, 'drop', { data })
        return name(el) || kind
      }
    }
    return null
  }
  if (kind === 'pull') {
    // A list whose items are moved with the pointer and not as the browser drags: it hears the
    // pointer down, how far it goes and where it comes up. Some go by the keys as well.
    const handles = all('[aria-roledescription],[class*=handle i],[class*=grip i],[class*=sortable i],[class*=drag i]')
      .concat(all('li,tr,article,div,span,button,svg')).filter((el) => !el.closest('[draggable=true]') && !away.test(name(el)))
    const grab = (el) => /sortable|draggable/i.test(el.getAttribute('aria-roledescription') || '') || /grab|move/.test(getComputedStyle(el).cursor)
    const el = handles.filter(grab).find(may)
    if (!el) return null
    // Its item is the part of a list with others alike.
    let item = el
    while (item.parentElement && !childrenOf(item.parentElement).some((e) => e !== item && e.tagName === item.tagName && shown(e))) item = item.parentElement
    const others = childrenOf(item.parentElement).filter((e) => e !== item && shown(e))
    const next = others.find((e) => item.compareDocumentPosition(e) & 4) || others[0]
    if (!next) return null
    return (async () => {
      // What lies under the pointer is only known inside of the window.
      if (el.scrollIntoView) el.scrollIntoView({ block: 'center' })
      await sleep(60)
      const seen = watch()
      const from = el.getBoundingClientRect(), to = next.getBoundingClientRect()
      const at = (part) => ({
        clientX: from.left + from.width / 2 + (to.left + to.width / 2 - from.left - from.width / 2) * part,
        clientY: from.top + from.height / 2 + (to.top + to.height * 0.8 - from.top - from.height / 2) * part
      })
      const send = (kind, part, buttons) => {
        const spot = at(part)
        const under = kind === 'down' ? el : el.ownerDocument.elementFromPoint(spot.clientX, spot.clientY) || el
        for (const by of ['pointer', 'mouse']) fire(under, by + kind, Object.assign({ button: 0, buttons, pointerId: 1, isPrimary: true }, spot))
      }
      send('down', 0, 1)
      await sleep(300)
      for (let n = 1; n <= 6; n++) {
        send('move', n / 6, 1)
        await sleep(40)
      }
      send('up', 1, 0)
      await sleep(300)
      if (!seen.count && el.focus) {
        el.focus()
        for (const key of [' ', 'ArrowDown', ' ']) {
          type(el, key)
          await sleep(120)
        }
      }
      seen.end()
      return name(item) || kind
    })()
  }
  if (kind === 'surface' || kind === 'keys' || kind === 'stroke') {
    // A drawn surface shows no control. The pointer rests on some points of it and presses each,
    // or the keys move a mark on it, until the page changes or calls something. A stroke draws an
    // area: the pointer moves over the surface while it is down, or it sets the corners one by one.
    const big = (el) => { const r = el.getBoundingClientRect(); return r.width >= 60 && r.height >= 60 }
    const el = all('canvas,[role=application],svg[tabindex],[role=img][tabindex]').filter(big).find(may)
    if (!el) return null
    let called = false
    const view = el.ownerDocument.defaultView || window
    const own = view.fetch, sends = view.XMLHttpRequest.prototype, send = sends.send
    view.fetch = function () { called = true; return own.apply(this, arguments) }
    sends.send = function () { called = true; return send.apply(this, arguments) }
    // A stroke is not over when the page only says where the pointer is.
    const parts = 'dialog,[role=dialog],form,input,textarea,button'
    const asks = (el) => el.nodeType === 1 && (el.matches(parts) || el.querySelector(parts))
    const changes = new MutationObserver((all) => {
      if (kind !== 'stroke' || all.some((one) => Array.from(one.addedNodes).some(asks))) called = true
    })
    for (const root of roots()) changes.observe(root, { subtree: true, childList: true, characterData: true })
    const press = (key) => {
      for (const type of ['keydown', 'keyup']) {
        const event = new KeyboardEvent(type, { key, code: key === ' ' ? 'Space' : key, bubbles: true, cancelable: true, composed: true })
        const code = { ArrowRight: 39, ArrowDown: 40, Enter: 13, ' ': 32 }[key]
        for (const name of ['keyCode', 'which']) Object.defineProperty(event, name, { value: code })
        deliver(el, event)
      }
    }
    const r = el.getBoundingClientRect()
    const spot = (x, y) => ({ clientX: r.left + r.width * x, clientY: r.top + r.height * y })
    const both = (type, at, buttons) => ['pointer', 'mouse'].forEach((by) => fire(el, by + type, Object.assign({ buttons }, at)))
    const draw = () => {
      both('down', spot(0.3, 0.3), 1)
      for (let n = 1; n <= 5; n++) both('move', spot(0.3 + 0.08 * n, 0.3 + 0.07 * n), 1)
      both('up', spot(0.7, 0.65), 0)
      fire(el, 'click', spot(0.7, 0.65))
    }
    const corner = (x, y) => {
      both('move', spot(x, y), 0)
      both('down', spot(x, y), 1)
      both('up', spot(x, y), 0)
      fire(el, 'click', spot(x, y))
    }
    const strokes = [draw, () => corner(0.35, 0.35), () => corner(0.65, 0.35), () => corner(0.5, 0.65),
      () => fire(el, 'dblclick', Object.assign({ detail: 2 }, spot(0.5, 0.65))), () => press('Enter')]
    const steps = kind === 'stroke' ? strokes.map((run) => [() => {}, run]) : kind === 'keys'
      ? ['ArrowRight', 'ArrowDown', 'Enter', ' '].map((key) => [() => {}, () => press(key)])
      : [0, 1, 2, 3, 4].map((col) => {
        const at = { clientX: r.left + r.width * (col + 0.5) / 5, clientY: r.top + r.height * (nth % 5 + 0.5) / 5 }
        return [
          () => ['pointerover', 'mouseover', 'pointermove', 'mousemove'].forEach((type) => fire(el, type, at)),
          () => ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click'].forEach((type) => fire(el, type, at))
        ]
      })
    if (el.focus) el.focus()
    const step = (n) => {
      if (n >= steps.length) {
        view.fetch = own
        sends.send = send
        return changes.disconnect()
      }
      steps[n][0]()
      setTimeout(() => {
        called = false
        steps[n][1]()
        setTimeout(() => step(called ? steps.length : n + 1), 100)
      }, kind === 'stroke' ? 30 : 300)
    }
    step(0)
    return el.getAttribute('aria-label') || kind
  }
  if (kind === 'contextmenu') {
    return (async () => {
      const seen = watch()
      let tried = false
      const own = cards()
      for (const el of own.concat(items, all('[draggable=true]').slice(0, 4))) {
        const at = own.includes(el) ? el : inner(el)
        fire(at, 'pointerdown', { button: 2, buttons: 2 })
        fire(at, 'mousedown', { button: 2, buttons: 2 })
        // A page with a menu of its own holds back that of the browser. One that has none for this
        // item can hold it back too, and then nothing shows.
        const held = !fire(at, 'contextmenu', { button: 2 })
        fire(at, 'mouseup', { button: 2 })
        tried = tried || held
        if (!held) continue
        await sleep(80)
        if (seen.count) {
          seen.end()
          return name(el) || kind
        }
      }
      seen.end()
      return tried ? false : null
    })()
  }
  if (kind === 'dblclick') {
    const el = items[nth], at = el && inner(el)
    if (!el || !may(at)) return null
    for (const detail of [1, 2]) {
      fire(at, 'mousedown', { detail })
      fire(at, 'mouseup', { detail })
    }
    fire(at, 'dblclick', { detail: 2 })
    return name(el) || kind
  }
  if (kind === 'hover') {
    const over = items.concat(all('[aria-haspopup],[data-tooltip],[data-preview]').slice(0, 6))
    for (const el of over) {
      const at = inner(el)
      fire(at, 'pointerover')
      fire(at, 'mouseover')
      for (let e = at; e && e !== document.body; e = e.parentElement) {
        fire(e, 'pointerenter')
        fire(e, 'mouseenter')
      }
      fire(at, 'mousemove')
    }
    // What only shows under the pointer: the buttons of a row, a menu. No event does what the
    // style sheet says for it, so the parts get that style themselves.
    const shows = ['display', 'visibility', 'opacity', 'pointer-events', 'max-height', 'height', 'transform']
    let changed = 0
    const read = (rules) => {
      for (const rule of Array.from(rules || []).slice(0, 5000)) {
        if (rule.cssRules && !rule.selectorText) read(rule.cssRules)
        if (!/:(hover|focus-within)/.test(rule.selectorText || '') || changed > 60) continue
        const wanted = shows.filter((what) => rule.style.getPropertyValue(what))
        if (!wanted.length) continue
        let parts = []
        try { parts = everywhere(rule.selectorText.replace(/:(hover|focus-within)/g, '')) } catch (e) { /* no selector then */ }
        for (const el of parts.slice(0, 6)) {
          const had = getComputedStyle(el)
          const hidden = had.display === 'none' || had.visibility === 'hidden' || had.opacity === '0'
          if (!hidden) continue
          for (const what of wanted) el.style.setProperty(what, rule.style.getPropertyValue(what), 'important')
          changed++
        }
      }
    }
    for (const root of roots()) {
      for (const sheet of Array.from(root.styleSheets || [])) {
        try { read(sheet.cssRules) } catch (e) { /* of another origin */ }
      }
    }
    return over.length || changed ? kind : null
  }
  if (kind === 'drag') {
    const sources = all('[draggable=true]')
    const source = sources[0]
    if (!source || away.test(name(source)) || !may(source)) return null
    const data = new DataTransfer()
    fire(source, 'dragstart', { data })
    const own = source.parentElement
    const boxes = own ? childrenOf(own.parentElement).filter((e) => e !== own) : []
    const inside = boxes.flatMap((box) => [box].concat(childrenOf(box)))
    const others = sources.slice(1, 12)
    const lands = inside.concat(others, others.map((e) => e.parentElement), all('[ondrop],[data-drop],[dropzone]'), own ? [own] : [])
    for (const at of new Set(lands)) {
      if (!at || !shown(at) || at === source || away.test(name(at)) || away.test(at.getAttribute('id') + ' ' + at.getAttribute('class'))) continue
      fire(at, 'dragenter', { data })
      // Where something can land the page takes the event.
      if (!fire(at, 'dragover', { data })) {
        fire(at, 'drop', { data })
        fire(source, 'dragend', { data })
        return name(source) || kind
      }
      fire(at, 'dragleave', { data })
    }
    fire(source, 'dragend', { data })
  }
  return null
}
