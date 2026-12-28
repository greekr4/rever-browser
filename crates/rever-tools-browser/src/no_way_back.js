  // The part of the page around `el` that says it cannot be undone, or that asks for a word to
  // agree: its text, whether it is a layer over the page, and the word that says so. Null when
  // there is none. Text on the page itself counts only in the nearest part around the control: a
  // sentence somewhere below says nothing about a switch above it.
  const plain = (text) => String(text || '').replace(/\s+/g, ' ').trim()
  // `leaving`: the words for leaving an account say what an act is. In a sentence of a page they are
  // no warning.
  const saysForGood = (text, leaving = true) => {
    const spaced = ' ' + text.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim() + ' '
    const squeezed = text.toLowerCase().replace(/\s+/g, '')
    const word = forGood.words.find((word) => spaced.includes(' ' + word)) ||
      forGood.signs.find((sign) => (leaving || !forGood.leaving.includes(sign)) && squeezed.includes(sign))
    return word ? word.trim() : ''
  }
  const asksForWord = (field) => {
    const says = (name) => field.getAttribute(name) || ''
    const root = field.getRootNode()
    const ids = (says('aria-describedby') + ' ' + says('aria-labelledby')).split(/\s+/).filter(Boolean)
    const parts = ids.map((id) => root.getElementById && root.getElementById(id)).concat(Array.from(field.labels || []))
    let near = ''
    for (let at = parentOf(field), n = 0; at && n < 3 && textOf(at).length < 240; n++, at = parentOf(at)) near = textOf(at)
    const text = [says('aria-label'), says('placeholder'), says('title'), near].concat(parts.map((part) => part ? part.textContent : '')).join(' ').toLowerCase()
    const spaced = ' ' + text.replace(/[^\p{L}\p{N}]+/gu, ' ') + ' ', squeezed = text.replace(/\s+/g, '')
    const has = (words, of, before) => words.some((word) => of.includes(before + word))
    return [[forGood.asks[0], spaced, ' '], [forGood.asks[1], squeezed, '']].some(([[verbs, aims, others], of, before]) =>
      has(verbs, of, before) && has(aims, of, before) && !has(others, of, before))
  }
  const layers = 'dialog,[role=dialog],[role=alertdialog],[aria-modal=true],[popover]'
  const parts = 'section,article,fieldset,form,li,tr,[role=group],[role=region],[role=listitem],[role=row]'
  const card = (el) => /(^|[-_ ])(card|panel|box|danger|zone)([-_ ]|$)/i.test(String(el.getAttribute('class') || ''))
  const noWayBack = (el, asked) => {
    let around = false
    for (let at = el, n = 0; at && n < 16; n++) {
      if (/^(BODY|HTML)$/i.test(at.tagName)) break
      const count = (what) => Element.prototype.querySelectorAll.call(at, what).length
      const buttons = count('button,[role=button],input[type=submit],a[href]')
      const fields = count('input:not([type=submit]):not([type=hidden]),select,textarea,[role=switch]')
      const over = !/^(NAV|HEADER|ASIDE|FOOTER)$/i.test(at.tagName) && buttons < 9 && getComputedStyle(at).position === 'fixed'
      const layer = isOne(at, layers) || over
      const text = plain(textOf(at))
      const says = (word) => [text.slice(0, 600), layer, word]
      const small = text.length <= 500 && buttons <= 3
      const word = (layer || small || /^FORM$/i.test(at.tagName)) && asked.some((field) => holds(at, field))
      if (word) return says('a word to agree')
      if (layer || at === el) {
        const word = saysForGood(text)
        if (word) return says(word)
      } else if (!around) {
        const part = isOne(at, parts) || card(at)
        const near = n < 3 && text.length <= 240
        const word = (part || near) && small && buttons + fields <= 3 && saysForGood(text, false)
        if (word) return says(word)
        around = part
      }
      if (layer) break
      const root = Node.prototype.getRootNode.call(at)
      at = parentOf(at) || (root && root.host) || null
    }
    return null
  }
