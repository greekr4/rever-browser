(name, files) => {
  // A field for a file opens its window for a press of a person only. In the tabs of a scan it
  // gets a small file of the scan instead, however the page opens it.
  // The files come once for each page, since they are long.
  if (files) window.__reverFiles = files
  if (!window.__reverFiles) return false
  const kinds = window.__reverFiles.map(([end, type, text]) => [end, type, Uint8Array.from(atob(text), (c) => c.charCodeAt(0))])
  const fits = (accept, [end, type]) => !accept || accept.split(',').some((part) => {
    const wanted = part.trim().toLowerCase()
    return wanted === '.' + end || wanted === '.jpeg' && end === 'jpg' || wanted === type || wanted === type.split('/')[0] + '/*'
  })
  const put = (field, file) => {
    const data = new DataTransfer()
    data.items.add(file)
    field.files = data.files
    for (const type of ['input', 'change']) field.dispatchEvent(new Event(type, { bubbles: true }))
  }
  // What stands around a field, up to the part of the page that holds nothing but it.
  const near = (field) => {
    let at = field
    for (let n = 0; n < 4 && at.parentElement && !/^(BODY|MAIN|HTML)$/.test(at.tagName) && (at.textContent || '').length < 60; n++) at = at.parentElement
    return at
  }
  // A page that wants rows often has a file to download that shows how they look: the import of
  // Odoo links `/product/static/xls/product_template.xls` as "Import Template for Products".
  const sample = (accept) => {
    const words = /example|pattern|sample|template|\uc591\uc2dd|\uc608\uc2dc|\uc608\uc81c|\uc0d8\ud50c|\ud15c\ud50c\ub9bf/i
    const links = everywhere('a[href]').filter((link) => {
      const end = (link.pathname.match(/\.(\w{2,5})$/) || (link.getAttribute('download') || '').match(/\.(\w{2,5})$/) || [])[1]
      const says = link.textContent + ' ' + link.pathname + ' ' + (link.getAttribute('download') || '')
      const rows = /^(csv|tsv|xlsx|xls|json|txt|xml)$/i.test(end || '')
      return rows && link.origin === location.origin && words.test(says) && (!accept || accept.toLowerCase().includes(end.toLowerCase()) || /csv|excel|sheet|json|text/i.test(accept))
    })
    return links[0]
  }
  // `Columns: name, count, price` beside the field: a table with that head and two rows. The
  // import of django-import-export says "will import the following fields: id, name, price".
  const table = (field) => {
    // The lines stay apart: what stands below is no column.
    const text = (near(field).innerText || '').replace(/[^\S\n]+/g, ' ')
    const found = text.match(/(?:columns?|header|fields|\uc5f4|\uceec\ub7fc|\ud56d\ubaa9)[^:\uff1a\n]{0,20}[:\uff1a] ?([\p{L}_][\p{L}\p{N}_ ]{0,24}(?: ?[,;|] ?[\p{L}_][\p{L}\p{N}_ ]{0,24}){1,11})/iu)
    if (!found) return null
    const names = found[1].split(/\s*[,;|]\s*/).map((one) => one.trim())
    const value = (one, n) => /date|day|\ub0a0\uc9dc|\uc77c\uc790/i.test(one) ? '2031-01-1' + n
      : /mail|\uba54\uc77c/i.test(one) ? 'test' + n + '@example.com'
      : /count|qty|quantity|price|amount|number|\uc218\ub7c9|\uac00\uaca9|\uae08\uc561|\uac1c\uc218/i.test(one) ? String(n) : 'rever test ' + n
    return [names.join(','), ...[1, 2].map((n) => names.map((one) => value(one, n)).join(','))].join('\n') + '\n'
  }
  const fill = (field) => {
    if (field.disabled || (field.files && field.files.length)) return
    const accept = field.accept || ''
    // A kind that nobody here can write has the right name at least.
    const end = (accept.match(/\.(\w{1,8})/) || ['', 'txt'])[1]
    const kind = kinds.find((kind) => fits(accept, kind)) || [end, '', 'rever test\n']
    const rows = /csv|tsv|excel|sheet|json|text/i.test(accept) || kind[0] === 'csv'
    const own = (rows || !accept) && table(field)
    const file = own ? new File([own], name + '.csv', { type: 'text/csv' }) : new File([kind[2]], name + '.' + kind[0], { type: kind[1] })
    const link = (rows || !accept) && sample(accept)
    if (!link) return put(field, file)
    fetch(link.href).then((answer) => answer.ok ? answer.blob() : Promise.reject(new Error('no file'))).then((blob) => {
      const last = decodeURIComponent(link.pathname.split('/').pop()) || file.name
      put(field, new File([blob], link.getAttribute('download') || last, { type: blob.type || file.type }))
    }).catch(() => put(field, file))
  }
  const waiting = window.__reverFileFields || (window.__reverFileFields = new WeakSet())
  const later = (field, event) => {
    // The press of a label comes a second time, as the press of its field.
    if (waiting.has(field)) return
    waiting.add(field)
    setTimeout(() => {
      waiting.delete(field)
      if (!event || !event.defaultPrevented) fill(field)
    }, 0)
  }
  // The page, and each frame of its own origin.
  const views = roots().map((root) => root.defaultView).filter((view) => view && !waiting.has(view))
  for (const view of views) {
    waiting.add(view)
    const fields = view.HTMLInputElement.prototype, own = fields.click
    fields.click = function () {
      own.call(this)
      // The listener below hears nothing of a field that is not in the page.
      if (this.type === 'file' && !this.isConnected) later(this)
    }
    view.document.addEventListener('click', (event) => {
      // Inside of a shadow root the target is its host.
      const target = event.composedPath()[0] || event.target
      const at = target && target.closest ? target : null
      const label = at && at.closest('label')
      const field = at && (at.closest('input') || (label && label.control))
      if (field && field.type === 'file') later(field, event)
    }, true)
  }
  return true
}
