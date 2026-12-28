  // What querySelectorAll does not reach stands here too: shadow roots, and frames of the page's
  // own origin. The document comes first.
  const rootOf = (el) => el.shadowRoot || (window.__reverRoots && window.__reverRoots.get(el))
  const roots = () => {
    const found = [document]
    for (let n = 0; n < found.length && found.length < 200; n++) {
      for (const el of Array.from(found[n].querySelectorAll('*')).slice(0, 20000)) {
        if (rootOf(el)) found.push(rootOf(el))
        if (!/^I?FRAME$/i.test(el.tagName)) continue
        try { if (el.contentDocument) found.push(el.contentDocument) } catch (e) { /* another origin */ }
      }
    }
    return found
  }
  // A form gives its field with that name for `form.children` or `form.action`. These ask what all
  // elements have, so a form answers as any other element does.
  const getterOf = (kind, name) => Object.getOwnPropertyDescriptor(kind.prototype, name).get
  const childrenOf = (el) => el ? Array.from(getterOf(Element, 'children').call(el)) : []
  const parentOf = (el) => getterOf(Node, 'parentElement').call(el)
  const textOf = (el) => getterOf(Node, 'textContent').call(el)
  const isOne = (el, what) => Element.prototype.matches.call(el, what)
  const holds = (el, other) => Node.prototype.contains.call(el, other)
  const everywhere = (what) => roots().flatMap((root) => Array.from(root.querySelectorAll(what)))
