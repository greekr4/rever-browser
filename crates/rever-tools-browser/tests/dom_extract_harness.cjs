// Runs a dom_extract expression against a small stand-in page and prints its result.
// Usage: node dom_extract_harness.cjs <file with the expression>
// The expression selects with `__page`; the Rust test in src/browser.rs builds it.
'use strict'

const fs = require('fs')

class Text {
  constructor(data) { this.nodeType = 3; this.data = data; this.parentNode = null }
  cloneNode() { return new Text(this.data) }
}

const escape = (text, attribute) => String(text)
  .replace(/&/g, '&amp;')
  .replace(attribute ? /"/g : /[<>]/g, (c) => ({ '"': '&quot;', '<': '&lt;', '>': '&gt;' })[c])

class El {
  constructor(tag, attrs, kids, value) {
    this.nodeType = 1
    this.tagName = tag.toUpperCase()
    this.attributes = Object.entries(attrs || {}).map(([name, value]) => ({ name, value: String(value) }))
    this.childNodes = []
    this.parentNode = null
    if (value !== undefined) this.value = value
    for (const kid of kids || []) this.append(typeof kid === 'string' ? new Text(kid) : kid)
  }
  append(kid) { kid.parentNode = this; this.childNodes.push(kid) }
  getAttribute(name) {
    const found = this.attributes.find((a) => a.name === String(name).toLowerCase())
    return found ? found.value : null
  }
  setAttribute(name, value) {
    const found = this.attributes.find((a) => a.name === name)
    if (found) found.value = String(value)
    else this.attributes.push({ name, value: String(value) })
  }
  get type() { return (this.getAttribute('type') || 'text').toLowerCase() }
  get href() { const h = this.getAttribute('href'); return h && h.startsWith('/') ? 'https://shop.test' + h : h }
  get src() { const s = this.getAttribute('src'); return s && s.startsWith('/') ? 'https://shop.test' + s : s }
  descendants() {
    const out = []
    const walk = (node) => { for (const kid of node.childNodes) if (kid.nodeType === 1) { out.push(kid); walk(kid) } }
    walk(this)
    return out
  }
  querySelectorAll(selector) {
    const tags = selector === '*' ? null : selector.split(',').map((s) => s.trim().toUpperCase())
    return this.descendants().filter((el) => !tags || tags.includes(el.tagName))
  }
  cloneNode() {
    const copy = new El(this.tagName)
    copy.attributes = this.attributes.map((a) => ({ ...a }))
    for (const kid of this.childNodes) copy.append(kid.cloneNode(true))
    return copy
  }
  get textContent() { return this.childNodes.map((k) => k.nodeType === 3 ? k.data : k.textContent).join('') }
  set textContent(text) { this.childNodes = []; this.append(new Text(text)) }
  // Form controls show no text of their own to innerText.
  get innerText() {
    const text = (node) => node.childNodes
      .map((k) => k.nodeType === 3 ? k.data : (k.tagName === 'TEXTAREA' ? '' : text(k)))
      .join('')
    return this.tagName === 'TEXTAREA' ? this.textContent : text(this)
  }
  get innerHTML() {
    return this.childNodes.map((k) => {
      if (k.nodeType === 3) return escape(k.data, false)
      const tag = k.tagName.toLowerCase()
      const attrs = k.attributes.map((a) => ` ${a.name}="${escape(a.value, true)}"`).join('')
      return `<${tag}${attrs}>${k.innerHTML}</${tag}>`
    }).join('')
  }
}

const el = (tag, attrs, kids, value) => new El(tag, attrs, kids, value)

// Every secret is a word the test looks for in the output.
globalThis.__page = el('div', {}, [
  el('form', { action: '/login?next=/home' }, [
    el('div', { class: 'wrap', 'data-value': 'hunter2' }, [
      el('input', { type: 'password', name: 'pw', pattern: 'hunter2', title: 'hunter2', 'data-value': 'hunter2', value: 'hunter2' }, [], 'hunter2'),
    ]),
    el('input', { type: 'hidden', name: 'step', value: 'hiddenvalue1' }, [], 'hiddenvalue1'),
    el('input', { name: 'auth_token', value: 'tokenvalue2' }, [], 'tokenvalue2'),
    el('textarea', { name: 'csrf_blob' }, ['tokenvalue3'], 'tokenvalue3'),
    el('input', { name: 'q', value: 'shoes' }, [], 'shoes'),
  ]),
  el('meta', { name: 'csrf-token', content: 'tokenvalue4' }),
  el('meta', { name: 'description', content: 'A shop' }),
  el('meta', { 'http-equiv': 'refresh', content: '0; url=/next?access_token=urlvalue5' }),
  el('a', { href: '/reset?token=urlvalue6', 'data-url': '/r?token=urlvalue7' }, ['Reset']),
  el('img', { src: '/i.png?token=urlvalue8', srcset: '/a.png?token=urlvalue9 1x, /b.png?token=urlvalue10 2x' }),
  el('script', { nonce: 'noncevalue11' }),
])

const expression = fs.readFileSync(process.argv[2], 'utf8')
process.stdout.write(JSON.stringify((0, eval)(expression)))
