import { useEffect, useRef } from 'preact/hooks';

export function Spark({ values }) {
  if (!values) return <span class="spark blank" />;
  const low = Math.min(...values);
  const span = Math.max(...values) - low || 1;
  const points = values.map((value, i) => `${((i / (values.length - 1)) * 118 + 1).toFixed(1)},${(31 - ((value - low) / span) * 28).toFixed(1)}`);
  return (
    <svg class={`spark ${values[values.length - 1] >= values[0] ? 'up' : 'down'}`} viewBox="0 0 120 34" aria-hidden="true">
      <polyline points={points.join(' ')} fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" />
    </svg>
  );
}

export function Dialog({ title, onClose, children, wide }) {
  const box = useRef(null);
  useEffect(() => {
    const before = document.activeElement;
    const first = box.current.querySelector('input, select, button:not(.close)');
    if (first) first.focus();
    const key = (event) => event.key === 'Escape' && onClose();
    addEventListener('keydown', key);
    return () => {
      removeEventListener('keydown', key);
      if (before && before.focus) before.focus();
    };
  }, []);
  return (
    <div class="veil" onMouseDown={(event) => event.target === event.currentTarget && onClose()}>
      <section class={`dialog${wide ? ' wide' : ''}`} role="dialog" aria-modal="true" aria-label={title} ref={box}>
        <header>
          <h2>{title}</h2>
          <button class="close" type="button" aria-label="Close" onClick={onClose}>
            <svg viewBox="0 0 16 16" width="16" height="16"><path d="M3 3l10 10M13 3L3 13" stroke="currentColor" stroke-width="1.6" /></svg>
          </button>
        </header>
        {children}
      </section>
    </div>
  );
}

export function Failure({ error, again }) {
  return (
    <p class="failure" role="alert">
      {error.message} {again && <button type="button" class="link" onClick={again}>Try again</button>}
    </p>
  );
}

export const Rows = ({ count, columns }) =>
  Array.from({ length: count }, (_, row) => (
    <tr class="ghost" key={row}>{Array.from({ length: columns }, (_, cell) => <td key={cell}><i /></td>)}</tr>
  ));
