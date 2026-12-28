(letter) => {
  // Text is put into a field of a scan's tab at once and fires no key. Many pages hear nothing
  // else: they get the keys of the last letter. Says whether the field waits for more letters
  // before it asks the server.
  let field = document.activeElement
  for (let depth = 0; field && depth < 8; depth++) {
    let inner = field.shadowRoot || (window.__reverRoots && window.__reverRoots.get(field))
    try { inner = inner || field.contentDocument } catch (e) { /* another origin */ }
    if (!inner || !inner.activeElement) break
    field = inner.activeElement
  }
  if (!field || !(field.isContentEditable || /^(INPUT|TEXTAREA)$/i.test(field.tagName))) return false
  const view = field.ownerDocument.defaultView || window
  const key = letter.toUpperCase().charCodeAt(0)
  for (const type of ['keydown', 'keypress', 'keyup']) {
    if (!field.isConnected) break
    const code = type === 'keypress' ? letter.charCodeAt(0) : key
    const event = new view.KeyboardEvent(type, {
      key: letter, keyCode: code, charCode: type === 'keypress' ? code : 0, view,
      bubbles: true, cancelable: true, composed: true
    })
    for (const name of ['keyCode', 'which']) {
      if (event[name] !== code) Object.defineProperty(event, name, { value: code })
    }
    field.dispatchEvent(event)
  }
  const says = (name) => (field.getAttribute(name) || '').toLowerCase()
  return field.type === 'search' || !!field.list || says('autocomplete') === 'off' ||
    /^(combobox|searchbox)$/.test(says('role')) ||
    ['aria-autocomplete', 'aria-controls', 'aria-owns', 'aria-haspopup'].some((name) => says(name) !== '')
}
