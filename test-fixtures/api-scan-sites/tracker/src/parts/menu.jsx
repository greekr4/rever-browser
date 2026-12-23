import { useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';
import { store, useStore } from '../lib/store.js';
import { Icon } from './icons.jsx';

const open = store(null);

/**
 * Opens a list to pick from beside `anchor`. An item is `{ id, name, icon }`. With `many`
 * the list stays open and `onPick` gets all picked ids when it closes.
 */
export const openMenu = (menu) => open.set({ ...menu, key: Math.random() });

export function MenuHost() {
  const menu = useStore(open);
  return menu && <Menu key={menu.key} {...menu} />;
}

function Menu({ anchor, label, items, picked, many, onPick }) {
  const box = useRef(null);
  const [text, setText] = useState('');
  const [chosen, setChosen] = useState(picked);
  const [at, setAt] = useState(Math.max(0, items.findIndex((item) => picked.includes(item.id))));
  const [spot, setSpot] = useState({ opacity: 0 });
  const shown = items.filter((item) => item.name.toLowerCase().includes(text.trim().toLowerCase()));

  useLayoutEffect(() => {
    const from = anchor.getBoundingClientRect();
    const { width, height } = box.current.getBoundingClientRect();
    const under = from.bottom + 5;
    const left = Math.max(8, Math.min(from.left, innerWidth - width - 8));
    const top = under + height > innerHeight - 8 ? Math.min(from.top - height - 5, innerHeight - height - 8) : under;
    setSpot({ left: `${left}px`, top: `${Math.max(8, top)}px` });
    box.current.querySelector('input').focus({ preventScroll: true });
  }, []);

  const close = (ids) => {
    open.set(null);
    anchor.focus({ preventScroll: true });
    const same = ids.length === picked.length && ids.every((id) => picked.includes(id));
    if (!same) onPick(many ? ids : ids[0]);
  };
  const leave = () => close(many ? chosen : picked);
  const take = (item) => {
    if (!many) close([item.id]);
    else setChosen(chosen.includes(item.id) ? chosen.filter((id) => id !== item.id) : [...chosen, item.id]);
  };
  useEffect(() => {
    const press = (event) => { if (!box.current.contains(event.target)) leave(); };
    addEventListener('pointerdown', press, true);
    return () => removeEventListener('pointerdown', press, true);
  });
  const press = (event) => {
    event.stopPropagation();
    if (event.key === 'ArrowDown') setAt(Math.min(at + 1, shown.length - 1));
    else if (event.key === 'ArrowUp') setAt(Math.max(at - 1, 0));
    else if (event.key === 'Enter' && shown[at]) take(shown[at]);
    else if (event.key === 'Escape' || event.key === 'Tab') leave();
    else return;
    event.preventDefault();
  };
  return (
    <div class="menu" role="dialog" aria-label={label} style={spot} ref={box} onKeyDown={press}>
      <input placeholder={label} aria-label={label} value={text} autocomplete="off" onInput={(event) => { setText(event.target.value); setAt(0); }} />
      <div role="listbox" aria-label={label}>
        {shown.map((item, n) => (
          <button key={item.id} type="button" role="option" tabIndex={-1} aria-selected={chosen.includes(item.id)} class={n === at ? 'at' : ''} onPointerMove={() => n !== at && setAt(n)} onClick={() => take(item)}>
            {item.icon}<span>{item.name}</span>{chosen.includes(item.id) && <Icon name="check" size={14} />}
          </button>
        ))}
        {!shown.length && <p>No match</p>}
      </div>
    </div>
  );
}
