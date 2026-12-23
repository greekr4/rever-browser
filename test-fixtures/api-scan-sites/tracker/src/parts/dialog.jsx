import { useLayoutEffect, useRef } from 'preact/hooks';
import { Icon } from './icons.jsx';

export function Dialog({ title, onClose, children, kind = '' }) {
  const box = useRef(null);
  // Before the first paint. Later it would take the focus from somebody who types already.
  useLayoutEffect(() => {
    const before = document.activeElement;
    (box.current.querySelector('input, textarea, button:not(.close)') || box.current).focus();
    return () => before && before.isConnected && before.focus({ preventScroll: true });
  }, []);
  const press = (event) => {
    if (event.key === 'Escape') { event.stopPropagation(); onClose(); }
    if (event.key !== 'Tab') return;
    const all = [...box.current.querySelectorAll('a[href], button:not(:disabled):not([tabindex="-1"]), input, textarea, select')];
    const edge = event.shiftKey ? all[0] : all[all.length - 1];
    if (document.activeElement !== edge) return;
    event.preventDefault();
    (event.shiftKey ? all[all.length - 1] : all[0]).focus();
  };
  return (
    <div class="veil" onPointerDown={(event) => event.target === event.currentTarget && onClose()}>
      <section class={`dialog ${kind}`} role="dialog" aria-modal="true" aria-label={title} tabIndex={-1} ref={box} onKeyDown={press}>
        {kind !== 'palette' && (
          <header>
            <h2>{title}</h2>
            <button class="close" type="button" aria-label="Close" onClick={onClose}><Icon name="close" /></button>
          </header>
        )}
        {children}
      </section>
    </div>
  );
}

export const Failure = ({ error, again }) => (
  <div class="failure" role="alert">
    <p>{error.message}</p>
    {error.code === 'NOT_FOUND' ? <a class="plain" href="/">Go to the board</a> : again && <button type="button" class="plain" onClick={again}>Try again</button>}
  </div>
);

export const Empty = ({ title, children }) => (
  <div class="empty"><b>{title}</b>{children}</div>
);
