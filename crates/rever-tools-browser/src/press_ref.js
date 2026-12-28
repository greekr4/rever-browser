(ref, how) => {
  // A press of one control of the last outline with the right button, or with a finger that stays on
  // it for a moment: some pages open a sheet for an item only then.
  const refs = window.__reverSnapshot && window.__reverSnapshot.refs
  const el = refs && refs.get(ref)
  if (!el || !el.isConnected) return false
  el.scrollIntoView({ block: 'center' })
  const view = el.ownerDocument.defaultView || window
  const box = el.getBoundingClientRect()
  const at = { clientX: box.left + box.width / 2, clientY: box.top + box.height / 2 }
  const fire = (type, more) => {
    const Kind = /^pointer/.test(type) && view.PointerEvent ? view.PointerEvent : view.MouseEvent
    return el.dispatchEvent(new Kind(type, Object.assign({ bubbles: true, cancelable: true, composed: true, view }, at, more)))
  }
  if (how === 'right') {
    for (const type of ['pointerdown', 'mousedown']) fire(type, { button: 2, buttons: 2 })
    fire('contextmenu', { button: 2 })
    for (const type of ['pointerup', 'mouseup']) fire(type, { button: 2 })
    return true
  }
  const touch = (type, fingers) => {
    const event = new view.Event(type, { bubbles: true, cancelable: true, composed: true })
    const finger = Object.assign({ identifier: 1, target: el, pageX: at.clientX, pageY: at.clientY }, at)
    for (const name of ['touches', 'targetTouches', 'changedTouches']) {
      Object.defineProperty(event, name, { value: fingers || name === 'changedTouches' ? [finger] : [] })
    }
    el.dispatchEvent(event)
  }
  const finger = { pointerType: 'touch', pointerId: 1, isPrimary: true }
  fire('pointerdown', Object.assign({ buttons: 1 }, finger))
  touch('touchstart', true)
  fire('mousedown', { buttons: 1 })
  return new Promise((done) => setTimeout(() => {
    fire('pointerup', finger)
    touch('touchend', false)
    fire('mouseup', {})
    done(true)
  }, 900))
}
