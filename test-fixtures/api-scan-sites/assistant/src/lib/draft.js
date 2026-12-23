import { store } from './store.js';

/** What stands in the message box. It stays while the visitor looks at other pages. */
export const draft = store('');

/** Puts the caret into the message box and marks the first blank to fill in. */
export function focusMessage() {
  const box = document.getElementById('message');
  if (!box) return;
  box.focus();
  const blank = /\[[^\]]+\]/.exec(box.value);
  if (blank) box.setSelectionRange(blank.index, blank.index + blank[0].length);
}
