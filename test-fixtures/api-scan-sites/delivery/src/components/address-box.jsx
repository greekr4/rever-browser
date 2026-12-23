import { useEffect, useState } from 'preact/hooks';
import { suggestAddresses } from '../services/catalog.js';
import { Pin } from './icons.jsx';

/** A field that offers the addresses we ride to while somebody types. */
export function AddressBox({ onPick, action = 'Find food', ask }) {
  const [text, setText] = useState('');
  const [rows, setRows] = useState(null);
  const [open, setOpen] = useState(false);
  const [at, setAt] = useState(0);
  const [hint, setHint] = useState('');
  useEffect(() => {
    setHint('');
    const typed = text.trim();
    if (typed.length < 2) {
      setRows(null);
      return undefined;
    }
    const stop = new AbortController();
    const timer = setTimeout(async () => {
      try {
        const { addresses } = await suggestAddresses(typed, stop.signal);
        setRows(addresses);
        setAt(0);
        setOpen(true);
      } catch (error) {
        if (error.name !== 'AbortError') setHint(error.message);
      }
    }, 260);
    return () => { clearTimeout(timer); stop.abort(); };
  }, [text]);

  const pick = (row) => {
    if (row) onPick({ line: row.line, area: row.area, areaName: row.areaName });
    else setHint('Type your street and choose it from the list.');
  };
  const press = (event) => {
    if (!rows) return;
    if (event.key === 'Escape' && open) { setOpen(false); event.stopPropagation(); }
    else if (event.key === 'ArrowDown') { setOpen(true); if (open && rows.length) setAt((at + 1) % rows.length); }
    else if (event.key === 'ArrowUp' && open && rows.length) setAt((at + rows.length - 1) % rows.length);
    else return;
    event.preventDefault();
  };
  return (
    <form
      class="address-box" onSubmit={(event) => { event.preventDefault(); pick(rows && rows[at]); }}
      onFocusIn={() => setOpen(true)} onFocusOut={(event) => { if (!event.currentTarget.contains(event.relatedTarget)) setOpen(false); }}
    >
      <div class="field">
        <Pin />
        <input
          type="text" role="combobox" aria-label="Your address" aria-expanded={Boolean(rows && open)} aria-controls="addresses" aria-autocomplete="list"
          aria-activedescendant={rows && open && rows.length ? `address-${at}` : undefined}
          placeholder="Street and house number" autocomplete="off" spellcheck={false} value={text} onInput={(event) => setText(event.target.value)} onKeyDown={press}
        />
        <button class="main">{action}</button>
      </div>
      {rows && open && (
        <ul id="addresses" class="options" role="listbox" aria-label="Addresses" onMouseDown={(event) => event.preventDefault()}>
          {rows.map((row, n) => (
            <li key={row.id} id={`address-${n}`} role="option" aria-selected={n === at} onMouseEnter={() => setAt(n)} onClick={() => pick(row)}>
              <Pin size={18} /><span><b>{row.line}</b><small>{row.areaName}</small></span>
            </li>
          ))}
          {!rows.length && <li class="none">We do not know this street. Check how it is written.</li>}
        </ul>
      )}
      {(hint || ask) && <p class="hint" role="alert">{hint || ask}</p>}
    </form>
  );
}
