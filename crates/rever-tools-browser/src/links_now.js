() => {
  // The links a page of a scan shows now and did not before: one that a press brings up can be
  // gone again when the worker of the page ends.
  const told = window.__reverLinksTold || (window.__reverLinksTold = new Set())
  const words = (el) => (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim()
  // A form whose submit the page takes over calls something else than its action.
  const taken = window.__reverForms || (window.__reverForms = [])
  const heard = window.__reverFormsHeard || (window.__reverFormsHeard = new WeakSet())
  for (const root of roots()) {
    // The last one to hear it, behind all listeners of the page.
    const last = root.defaultView || root
    if (heard.has(last)) continue
    heard.add(last)
    last.addEventListener('submit', (event) => {
      const form = event.target
      if (!event.defaultPrevented || !form || !/^FORM$/i.test(form.tagName) || taken.length >= 50) return
      const [action, method] = ['action', 'method'].map((name) => getterOf(HTMLFormElement, name).call(form))
      if (action) taken.push([(method || 'get').toUpperCase(), action])
    })
  }
  const links = []
  for (const link of everywhere('a[href],area[href]')) {
    if (links.length >= 200) break
    const url = link.href
    if (typeof url !== 'string' || !/^https?:/.test(url) || told.has(url)) continue
    told.add(url)
    const icon = link.querySelector('img[alt]')
    const says = link.getAttribute('aria-label') || words(link) || link.title || (icon ? icon.alt : '')
    links.push([url, says.slice(0, 60), link.hasAttribute('download')])
  }
  // What only opens or closes a part of the page, or shows the next page of a list. The page
  // itself says so with an attribute. A press of it changes nothing on the server.
  const others = /^(checkbox|combobox|listbox|menuitemcheckbox|menuitemradio|option|radio|searchbox|slider|spinbutton|switch|textbox)$/
  const shows = (el) => {
    const says = (name) => (el.getAttribute(name) || '').trim().toLowerCase()
    if (/^(INPUT|OPTION|SELECT|TEXTAREA)$/i.test(el.tagName) || others.test(says('role'))) return false
    // It sends the form around it.
    if (/^BUTTON$/i.test(el.tagName) && el.form && el.type === 'submit') return false
    if (/^SUMMARY$/i.test(el.tagName) || says('role') === 'tab') return true
    if (/^(true|menu|dialog|tree|grid)$/.test(says('aria-haspopup'))) return true
    if (/^(true|false)$/.test(says('aria-expanded')) || el.hasAttribute('popovertarget')) return true
    if (/^(modal|collapse|dropdown|tab|pill|offcanvas|popover)$/.test(says('data-bs-toggle') || says('data-toggle'))) return true
    const name = (says('aria-label') || words(el) || says('title')).toLowerCase()
    if (/^((load|show|see|view) )?(more|older)$|^\ub354 ?\ubcf4\uae30$/.test(name)) return true
    const pages = el.closest('nav,[role=navigation],[class*=pagina i],[class*=pager i],[aria-label*=pagina i]')
    return !!pages && /^(next( page)?|older|weiter|suivant|siguiente|\ub2e4\uc74c|[\u203a\u00bb\u2192>])$/.test(name)
  }
  // What tells a control without a name from the others: the name of its picture, the picture
  // itself, or its place. Without it all buttons with an icon are one button.
  const letters = (text) => {
    let sum = 7, out = ''
    for (let n = 0; n < text.length; n++) sum = (sum * 31 + text.charCodeAt(n)) >>> 0
    for (let n = 0; n < 5; n++, sum = Math.floor(sum / 26)) out += String.fromCharCode(97 + sum % 26)
    return out
  }
  const hint = (el) => {
    const says = (name, of) => ((of || el).getAttribute(name) || '').trim()
    if ((el.textContent || '').trim() || /^(INPUT|SELECT|TEXTAREA)$/i.test(el.tagName)) return ''
    if (['aria-label', 'aria-labelledby', 'title', 'alt'].some((name) => says(name))) return ''
    if (el.querySelector('[alt]:not([alt=""]),[aria-label],title')) return ''
    const icon = el.querySelector('use,[data-icon],i[class],img[src],svg[class],span[class]')
    const of = icon ? [says('data-icon', icon), (says('href', icon) || says('xlink:href', icon)).split('#')[1],
      says('src', icon).split('/').pop().split('.')[0], says('class', icon)] : []
    const text = [says('data-testid'), says('data-action'), el.id].concat(of, says('class')).find(Boolean) || ''
    const line = el.querySelector('path,polygon,polyline')
    const drawn = line ? letters(says('d', line) || says('points', line)) : ''
    const place = text || drawn ? '' : 'place ' + String.fromCharCode(97 + childrenOf(el.parentElement).indexOf(el) % 26)
    const bin = /trash|garbage|(^|[-_ ])bin($|[-_ ])/i.test(text) ? 'delete' : ''
    return [bin, text.slice(0, 40), drawn, place].filter(Boolean).join(' ')
  }
  const refs = window.__reverSnapshot && window.__reverSnapshot.refs
  const opens = [], hints = [], nodes = []
  // A ref is a place in one outline. The number of the node says whether it is still the same one.
  const born = window.__reverNodes || (window.__reverNodes = { of: Math.random().toString(36).slice(2, 8), n: 0, ids: new WeakMap(), shown: new Map() })
  // What an outline showed before and the page shows no more.
  const away = Array.from(born.shown).filter(([, el]) => !el.isConnected || !el.getClientRects().length).map(([id]) => id)
  if (refs) refs.forEach((el, ref) => {
    if (!el || !el.getAttribute) return
    if (!born.ids.has(el)) born.ids.set(el, born.of + ++born.n)
    nodes.push([ref, born.ids.get(el)])
    if (born.shown.size < 3000) born.shown.set(born.ids.get(el), el)
    if (shows(el)) opens.push(ref)
    const says = hint(el)
    if (says) hints.push([ref, says])
  })
  // A page can say in a sentence that something opens only for a gesture.
  born.tells = born.tells || []
  born.asked = (born.asked || 0) + 1
  if (!born.tells.length && born.asked < 6 && document.body) {
    const gesture = /\b(hold|long[- ]press|right[- ]click|right button|drag|double[- ]click|swipe)\b|\uae38\uac8c|\uafb9|\uc624\ub978\ucabd|\ub04c\uc5b4|\ub450 \ubc88/i
    born.tells = document.body.innerText.split('\n').map((line) => line.trim()).filter((line) => line.length < 200 && line.includes(' ') && gesture.test(line)).slice(0, 3)
  }
  // What stands in a part of the page that says it cannot be undone. Most pages have no such word.
  const last = []
  const asked = everywhere('input,textarea').slice(0, 200).filter(asksForWord)
  const says = roots().some((root) => saysForGood(plain((root.body || root).textContent)))
  if (refs && (asked.length || says)) refs.forEach((el, ref) => {
    const found = el && el.getAttribute && el.isConnected && noWayBack(el, asked)
    if (found) last.push([ref, found[0], found[1], found[2]])
  })
  return { links, forms: taken.splice(0), lang: document.documentElement.lang || '', opens, hints, last, nodes, away, tells: born.tells, hears: Array.from(window.__reverHears || []) }
}
