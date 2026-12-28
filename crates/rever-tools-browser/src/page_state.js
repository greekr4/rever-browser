() => {
  // Whether something is drawn on the page that a pointer works on, and a mark that is another one
  // when anything on the page changed: its text, a class, how far a box is scrolled.
  const big = (el) => { const r = el.getBoundingClientRect(); return r.width >= 60 && r.height >= 60 }
  const drawn = everywhere('canvas,[role=application],svg[tabindex],[role=img][tabindex]')
  let mark = 5381
  const add = (text) => { for (let n = 0; n < text.length; n++) mark = (mark * 33 ^ text.charCodeAt(n)) | 0 }
  for (const root of roots()) {
    const text = root.body ? root.body.outerHTML : root.innerHTML
    if (text) add(text.slice(0, 1000000))
  }
  for (const el of everywhere('*').slice(0, 5000)) {
    if (el.scrollLeft || el.scrollTop) add(el.scrollLeft + ',' + el.scrollTop)
  }
  return { surface: drawn.some(big), mark }
}
