import { useLayoutEffect, useRef, useState } from 'preact/hooks';
import { Icon } from './icons.jsx';

export function Dialog({ title, onClose, children }) {
  const box = useRef(null);
  useLayoutEffect(() => {
    const before = document.activeElement;
    (box.current.querySelector('input, .main') || box.current.querySelector('.buttons button')).focus();
    const key = (event) => {
      if (event.key === 'Escape') onClose();
      if (event.key !== 'Tab') return;
      const stops = [...box.current.querySelectorAll('button:not(:disabled), input, textarea, a')];
      const edge = event.shiftKey ? stops[0] : stops.at(-1);
      if (document.activeElement !== edge) return;
      event.preventDefault();
      (event.shiftKey ? stops.at(-1) : stops[0]).focus();
    };
    addEventListener('keydown', key);
    return () => {
      removeEventListener('keydown', key);
      before?.focus?.();
    };
  }, []);
  return (
    <div class="veil" onMouseDown={(event) => event.target === event.currentTarget && onClose()}>
      <section class="dialog" role="dialog" aria-modal="true" aria-label={title} ref={box}>
        <header>
          <h2>{title}</h2>
          <button class="round" type="button" aria-label="Close" onClick={onClose}><Icon name="close" /></button>
        </header>
        {children}
      </section>
    </div>
  );
}

/** Asks once more before something is gone. `action` gives a promise. */
export function Confirm({ title, text, label, action, onClose, children }) {
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState('');
  const submit = (event) => {
    event.preventDefault();
    setBusy(true);
    setProblem('');
    action(new FormData(event.currentTarget)).then(onClose, (error) => { setProblem(error.message); setBusy(false); });
  };
  return (
    <Dialog title={title} onClose={onClose}>
      <form onSubmit={submit}>
        <p>{text}</p>
        {children}
        {problem && <p class="problem" role="alert">{problem}</p>}
        <div class="buttons">
          <button type="button" class="quiet" onClick={onClose}>Cancel</button>
          <button class="danger" disabled={busy}>{label}</button>
        </div>
      </form>
    </Dialog>
  );
}
