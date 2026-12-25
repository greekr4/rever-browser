// Runs a dom_extract expression against a small stand-in page and prints its result.
// Usage: node dom_extract_harness.cjs <file with the expression>
// The expression selects with `__page`; the Rust test in src/browser.rs builds it.
'use strict'

const fs = require('fs')

class Text {
  constructor(data) { this.nodeType = 3; this.data = data; this.parentNode = null }
  cloneNode() { return new Text(this.data) }
}

// The fields of a form hide what the form has itself: `form.children` is the field with that
// name. `real` is the form without that, for the page's own work and as `__its`.
const real = (el) => el.real || el
const HIDES = {
  get: (form, name, me) => name === 'real' ? form
    : form.descendants().find((el) => el.tagName === 'INPUT' && el.getAttribute('name') === name) ||
      Reflect.get(form, name, me)
}
globalThis.__its = real

const escape = (text, attribute) => String(text)
  .replace(/&/g, '&amp;')
  .replace(attribute ? /"/g : /[<>]/g, (c) => ({ '"': '&quot;', '<': '&lt;', '>': '&gt;' })[c])

// What an element and a fragment (a shadow root or template contents) share.
class Parent {
  append(kid) {
    const node = typeof kid === 'string' ? new Text(kid) : kid
    node.parentNode = this
    this.childNodes.push(node)
  }
  get children() { return this.childNodes.filter((n) => real(n).nodeType === 1) }
  descendants() {
    const out = []
    const walk = (node) => { for (const kid of real(node).children) { out.push(kid); walk(kid) } }
    walk(this)
    return out
  }
  querySelectorAll(selector) {
    const tags = selector === '*' ? null : selector.split(',').map((s) => s.trim().toUpperCase())
    return this.descendants().filter((el) => !tags || tags.includes(real(el).tagName))
  }
  get textContent() { return this.childNodes.map((k) => k.data ?? real(k).textContent).join('') }
  set textContent(text) { this.childNodes = []; this.append(new Text(text)) }
  get innerHTML() {
    return this.childNodes.map(real).map((k) => {
      if (k.nodeType === 3) return escape(k.data, false)
      const tag = k.tagName.toLowerCase()
      const attrs = k.attributes.map((a) => ` ${a.name}="${escape(a.value, true)}"`).join('')
      return `<${tag}${attrs}>${k.innerHTML}</${tag}>`
    }).join('')
  }
}

class Fragment extends Parent {
  constructor(kids) {
    super()
    this.nodeType = 11
    this.childNodes = []
    for (const kid of kids || []) this.append(kid)
  }
  cloneNode() { return new Fragment(this.childNodes.map((k) => k.cloneNode(true))) }
}

class El extends Parent {
  // opts: { shadow: [kids] } for an open shadow root, { content: [kids] } for a template.
  constructor(tag, attrs, kids, value, opts) {
    super()
    this.nodeType = 1
    this.tagName = tag.toUpperCase()
    this.attributes = Object.entries(attrs || {}).map(([name, value]) => ({ name, value: String(value) }))
    this.childNodes = []
    this.parentNode = null
    this.shadowRoot = null
    if (value !== undefined) this.value = value
    const me = this.tagName === 'FORM' ? new Proxy(this, HIDES) : this
    for (const kid of kids || []) me.append(kid)
    if (opts && opts.shadow) this.shadowRoot = new Fragment(opts.shadow)
    if (opts && opts.content) this.content = new Fragment(opts.content)
    return me
  }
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
  cloneNode() {
    const copy = new El(this.tagName)
    copy.attributes = this.attributes.map((a) => ({ ...a }))
    for (const kid of this.childNodes) copy.append(real(kid).cloneNode(true))
    // A deep clone copies template contents, never a shadow root.
    if (this.content) copy.content = this.content.cloneNode(true)
    return copy
  }
  get innerHTML() { return this.content ? this.content.innerHTML : super.innerHTML }
  // Form controls show no text of their own to innerText.
  get innerText() {
    const text = (node) => node.childNodes.map(real)
      .map((k) => k.nodeType === 3 ? k.data : (k.tagName === 'TEXTAREA' ? '' : text(k)))
      .join('')
    return this.tagName === 'TEXTAREA' ? this.textContent : text(this)
  }
}

const el = (tag, attrs, kids, value, opts) => new El(tag, attrs, kids, value, opts)

// Every secret is a word the test looks for in the output.
globalThis.__page = el('div', {}, [
  el('form', { action: '/login?next=/home', 'data-value': 'formvalue20' }, [
    el('div', { class: 'wrap', 'data-value': 'hunter2' }, [
      el('input', { type: 'password', name: 'pw', pattern: 'hunter2', title: 'hunter2', 'data-value': 'hunter2', value: 'hunter2' }, [], 'hunter2'),
      // A sibling and a cousin that mirror what is typed.
      el('span', { 'data-mirror': 'siblingvalue12' }),
    ]),
    el('div', {}, [el('i', { 'data-value': 'cousinvalue13' })]),
    el('input', { type: 'hidden', name: 'step', value: 'hiddenvalue1' }, [], 'hiddenvalue1'),
    el('input', { name: 'auth_token', value: 'tokenvalue2' }, [], 'tokenvalue2'),
    el('textarea', { name: 'csrf_blob' }, ['tokenvalue3'], 'tokenvalue3'),
    // Fields with the names of what every element has, which is how the secrets are found.
    ...['children', 'attributes', 'parentNode', 'nodeType', 'tagName', 'getAttribute', 'setAttribute',
      'textContent', 'innerText', 'innerHTML', 'shadowRoot'].map((name) => el('input', { name })),
  ]),
  // A search field outside the sign-in form stays readable.
  el('input', { name: 'q', value: 'shoes' }, [], 'shoes'),
  el('meta', { name: 'csrf-token', content: 'tokenvalue4' }),
  el('meta', { name: 'description', content: 'A shop' }),
  el('meta', { 'http-equiv': 'refresh', content: '0; url=/next?access_token=urlvalue5' }),
  el('a', { href: '/reset?token=urlvalue6', 'data-url': '/r?token=urlvalue7' }, ['Reset']),
  el('img', { src: '/i.png?token=urlvalue8', srcset: '/a.png?token=urlvalue9 1x, /b.png?token=urlvalue10 2x' }),
  el('script', { nonce: 'noncevalue11' }),
  // Attributes named like a token, on elements far from any field.
  el('div', { 'data-csrf': 'tokenvalue14', 'data-token': 'tokenvalue15', 'data-id': '42' }, ['Card']),
  // A password field in an open shadow root mirrors into its host.
  el('x-login', { 'data-value': 'shadowvalue16' }, [], undefined, {
    shadow: [el('input', { type: 'password', name: 'pw2' }, [], 'shadowvalue16')],
  }),
  // A hidden token and a password field inside template contents.
  el('template', {}, [], undefined, {
    content: [
      el('input', { type: 'hidden', name: 'state', value: 'templatevalue17' }),
      el('label', {}, [
        el('input', { type: 'password', 'data-value': 'templatevalue18' }),
        el('b', { 'data-echo': 'templatevalue19' }),
      ]),
    ],
  }),
])
globalThis.document = { nodeType: 9, children: [globalThis.__page] }

const expression = fs.readFileSync(process.argv[2], 'utf8')
process.stdout.write(JSON.stringify((0, eval)(expression)))
