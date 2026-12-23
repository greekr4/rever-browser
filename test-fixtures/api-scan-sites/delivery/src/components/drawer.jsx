import { money } from '../lib/format.js';
import { useEscape, useFocus } from '../lib/hooks.js';
import { basket, panel } from '../state/basket.js';
import { Basket } from './basket.jsx';
import { Bag, Close } from './icons.jsx';

function Open() {
  const shut = () => panel.set(null);
  const close = useFocus();
  useEscape(shut);
  return (
    <div class="veil side" onMouseDown={(event) => event.target === event.currentTarget && shut()}>
      <aside class="drawer" role="dialog" aria-modal="true" aria-label="Your basket" onClick={(event) => event.target.closest('a') && shut()}>
        <button type="button" class="shut" aria-label="Close" onClick={shut} ref={close}><Close /></button>
        <Basket />
      </aside>
    </div>
  );
}

/** The basket on a narrow screen and on pages without a column for it. */
export function Drawer({ path }) {
  const open = panel.use();
  const now = basket.use();
  return (
    <>
      {now && now.count > 0 && path.startsWith('/place/') && (
        <button type="button" class="basket-bar" onClick={() => panel.set('basket')}><Bag /><span>See your basket</span><b>{money(now.total)}</b></button>
      )}
      {open && <Open />}
    </>
  );
}
