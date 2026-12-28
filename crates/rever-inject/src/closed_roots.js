(() => {
  // A component can keep its shadow root to itself (`shadowRootOptions = {mode: 'closed'}` in
  // Lit). In a tab of a scan the root is remembered, so that the outline of the page has what a
  // person sees. The page is told nothing else than before.
  const make = Element.prototype.attachShadow
  if (!make || window.__reverRoots) return
  const kept = new WeakMap()
  Object.defineProperty(window, '__reverRoots', { value: kept })
  const attach = { attachShadow(how) {
    const root = make.apply(this, arguments)
    if (root && root.mode === 'closed') kept.set(this, root)
    return root
  } }
  Object.defineProperty(Element.prototype, 'attachShadow', { value: attach.attachShadow, writable: true, enumerable: true, configurable: true })
  // What the page listens to says which gestures are worth a try.
  const listen = EventTarget.prototype.addEventListener
  const heard = new Set()
  Object.defineProperty(window, '__reverHears', { value: heard })
  // The first elements that listen to a finger that stays or to the right button.
  const hearers = new Set()
  Object.defineProperty(window, '__reverHearers', { value: hearers })
  const add = { addEventListener(type) {
    if (heard.size < 200) heard.add(String(type))
    if (hearers.size < 40 && this instanceof Element && /^(contextmenu|touchstart|pointerdown)$/.test(type)) hearers.add(this)
    return listen.apply(this, arguments)
  } }
  Object.defineProperty(EventTarget.prototype, 'addEventListener', { value: add.addEventListener, writable: true, enumerable: true, configurable: true })
})()
