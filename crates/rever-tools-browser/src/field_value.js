(ref, text) => {
  // The text for a field that says itself what it takes: by its kind, a pattern, a length, its
  // bounds or an example in it. Null when it is no such field.
  const field = window.__reverSnapshot && window.__reverSnapshot.refs.get(ref)
  if (!field || !field.getAttribute) return null
  const says = (name) => (field.getAttribute(name) || '').trim()
  const type = String(field.type || '').toLowerCase()
  const number = type === 'number' || type === 'range' || /^(numeric|decimal)$/.test(says('inputmode'))
  const bound = (name) => says(name) === '' ? null : Number(says(name))
  const [min, max, most, least] = ['min', 'max', 'maxlength', 'minlength'].map(bound)
  let pattern = null
  try { if (says('pattern')) pattern = new RegExp('^(?:' + says('pattern') + ')$', 'u') } catch (e) { /* none */ }
  const fits = (value) => {
    if (most !== null && most > 0 && value.length > most) return false
    if (least !== null && value.length < least) return false
    if (number && !/^-?\d+(\.\d+)?$/.test(value)) return false
    if (number && (min !== null && Number(value) < min || max !== null && Number(value) > max)) return false
    return !pattern || pattern.test(value)
  }
  // `e.g. AB-1204`, an example with a number in it.
  const example = says('placeholder').replace(/^\W*(e\.?\s?g\.?|ex\.?|example|\uc608\uc2dc?)[\s:.)]*/i, '')
  const own = /\d/.test(example) && !/[_#]/.test(example) ? [example] : []
  const numbers = ['1', '2', '5', '10', '100', String(min === null ? 0 : min)]
  const others = ['12', '123', '1234', '12345', '123456', '1234567890', 'A1', 'AB', 'AB12', 'AB-12', 'ABC-123', 'AB-1234',
    'AB1234', 'ABC', 'a', 'abc', 'abcdef', 'test@example.com', 'https://example.com', '2030-01-15', '10:30', '010-0000-0000']
  const cut = most !== null && most > 0 ? [text.slice(0, most).trim()] : []
  const tries = number ? own.concat(/^\d+$/.test(text) ? [text] : [], numbers, others) : own.concat([text], cut, numbers, others)
  return tries.find(fits) || null
}
