import { useEffect, useRef } from 'preact/hooks';
import { useEscape } from '../lib/hooks.js';
import { Close } from './icons.jsx';

export function Dialog({ title, onClose, wide, children }) {
  const box = useRef(null);
  useEscape(onClose);
  useEffect(() => {
    const before = document.activeElement;
    const first = box.current.querySelector('input:not([type=radio]), .main:enabled');
    (first || box.current).focus();
    document.body.classList.add('still');
    return () => {
      document.body.classList.remove('still');
      if (before && before.focus) before.focus();
    };
  }, []);
  return (
    <div class="veil" onMouseDown={(event) => event.target === event.currentTarget && onClose()}>
      <section class={wide ? 'dialog wide' : 'dialog'} role="dialog" aria-modal="true" aria-label={title} tabIndex={-1} ref={box}>
        <button type="button" class="shut" aria-label="Close" onClick={onClose}><Close /></button>
        {children}
      </section>
    </div>
  );
}
