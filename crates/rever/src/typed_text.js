// Text somebody types into this document, which is lost with it. Two questions:
//
// note: a key brings text. Remember where it goes: the element that has the focus, weakly.
// True when that is done. lost: the focus has moved since. taken: it was a plain key that the
// page took for itself, no text went in by Servo. A paste is never one.
// Without note, asked before the tab would go to sleep: is text that was typed still here?
// An element that is empty now has none, a message was sent. One that is gone took its text
// with it, a step of a form has it still. What cannot be told apart counts as text.
//
// echoed: the document is the answer to a form, which may have the text in its fields again.
(({ note, lost, taken, echoed }) => {
  const KEY = Symbol.for('rever.typed');
  const EDITORS = '.CodeMirror, .ace_editor, .monaco-editor';
  const FIELDS = /^(text|textarea|search|url|tel|email|password|number|date|month|week|time|datetime-local)$/;
  const says = (text) => /[^\s\u200b\ufeff]/.test(text || '');
  const holds = (element) =>
    FIELDS.test(element.type)
      ? says(element.value)
      : says(element.textContent) || element.querySelector('img[src]') !== null;

  if (note) {
    const typed = (window[KEY] ||= { into: [], unknown: false });
    let active = document.activeElement;
    while (active?.shadowRoot?.activeElement) active = active.shadowRoot.activeElement;
    const box = document.designMode === 'on' ? document.body : active?.closest('[contenteditable]:not([contenteditable=false])');
    const element = FIELDS.test(active?.type) ? active : box;
    // A list only looks for the letter, and a key the page takes while nothing has the focus
    // is a shortcut. Else the text is in a frame, or in a component that keeps its fields to
    // itself. Text that a page draws, with no field for the keys, is not known.
    const nowhere = !active || active === document.body || active === document.documentElement;
    const shortcut = active?.localName === 'select' || (taken && nowhere);
    if (lost || !element) typed.unknown ||= lost || !shortcut;
    else if (!typed.into.some(({ at }) => at.deref() === element)) {
      // An editor that takes the keys from a field nobody can read, and keeps the text.
      let editor = element.closest(EDITORS) !== null;
      // A form gives its field for a name that every element has.
      for (let e = element; e && !editor; e = Reflect.get(Object.getPrototypeOf(e), 'parentElement', e)) {
        const { width, height, right } = e.getBoundingClientRect();
        const { overflow, opacity } = getComputedStyle(e);
        const small = (FIELDS.test(e.type) || overflow !== 'visible') && (width < 16 || height < 6);
        editor = small || opacity < 0.1 || (e === element && right + scrollX <= 0);
      }
      typed.into.push({ at: new WeakRef(element), editor });
    }
    return true;
  }

  // Whether an editor that can be asked says that it is empty, or as it was loaded or saved.
  const isEmpty = (editor) => {
    const [mirror, ace] = [editor?.CodeMirror, editor?.env?.editor];
    if (mirror) return mirror.isClean() || !says(mirror.getValue());
    if (ace) return ace.session.getUndoManager().isClean() || !says(ace.getValue());
    const models = editor?.matches('.monaco-editor') && window.monaco?.editor?.getModels?.();
    return models && models.every((model) => model.getAlternativeVersionId() === 1 || !says(model.getValue()));
  };
  const fields = [...document.querySelectorAll('input, textarea')];
  if (echoed && fields.some((field) => FIELDS.test(field.type) && !field.readOnly && holds(field))) return true;
  const typed = window[KEY] || { into: [], unknown: false };
  return typed.unknown || typed.into.some(({ at, editor }) => {
    const element = at.deref();
    if (!element?.isConnected) return true;
    return editor ? !isEmpty(element.closest(EDITORS)) : holds(element);
  });
})(ASKS);
