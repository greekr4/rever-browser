import { useLayoutEffect, useRef } from 'preact/hooks';
import { Cross } from './icons.jsx';

export function Dialog({ title, onClose, children }) {
  const box = useRef(null);
  useLayoutEffect(() => {
    const before = document.activeElement;
    const field = box.current.querySelector('input, textarea, select');
    (field || box.current).focus();
    const key = (event) => {
      if (event.key === 'Escape') onClose();
      if (event.key !== 'Tab') return;
      const all = [...box.current.querySelectorAll('a[href], button:not(:disabled), input, textarea, select')];
      const edge = event.shiftKey ? all[0] : all[all.length - 1];
      if (document.activeElement !== edge) return;
      event.preventDefault();
      (event.shiftKey ? all[all.length - 1] : all[0]).focus();
    };
    addEventListener('keydown', key);
    return () => {
      removeEventListener('keydown', key);
      if (before && before.isConnected) before.focus({ preventScroll: true });
    };
  }, []);
  return (
    <div class="veil" onMouseDown={(event) => event.target === event.currentTarget && onClose()}>
      <section class="dialog" role="dialog" aria-modal="true" aria-label={title} tabIndex={-1} ref={box}>
        <header>
          <h2>{title}</h2>
          <button type="button" class="round" aria-label="Close" onClick={onClose}><Cross /></button>
        </header>
        {children}
      </section>
    </div>
  );
}
