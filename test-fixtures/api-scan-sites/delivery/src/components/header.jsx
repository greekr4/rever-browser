import { useEffect, useState } from 'preact/hooks';
import { go } from '../lib/router.js';
import { money } from '../lib/format.js';
import { address, session } from '../state/session.js';
import { basket, panel } from '../state/basket.js';
import { AddressBox } from './address-box.jsx';
import { Dialog } from './dialog.jsx';
import { Bag, Logo, Pin } from './icons.jsx';

function Account({ customer }) {
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (!open) return undefined;
    const shut = (event) => (event.type === 'click' || event.key === 'Escape') && setOpen(false);
    addEventListener('click', shut);
    addEventListener('keydown', shut);
    return () => { removeEventListener('click', shut); removeEventListener('keydown', shut); };
  }, [open]);
  const leave = () => { session.set(null); go('/'); };
  return (
    <div class="account">
      <button type="button" class="quiet" aria-expanded={open} onClick={(event) => { event.stopPropagation(); setOpen(!open); }}>
        <span class="face" aria-hidden="true">{customer.name[0]}</span><span class="wide-only">{customer.name.split(' ')[0]}</span>
      </button>
      {open && (
        <div class="menu">
          <a href="/orders">Your orders</a>
          <a href="/account">Account</a>
          <button type="button" onClick={leave}>Log out</button>
        </div>
      )}
    </div>
  );
}

export function Header({ path }) {
  const who = session.use();
  const to = address.use();
  const now = basket.use();
  const [asking, setAsking] = useState(false);
  const pick = (row) => { address.set(row); setAsking(false); go(`/area/${row.area}`); };
  return (
    <header class="top">
      <div class="row">
        <a class="brand" href="/"><Logo /><span>Delivery</span></a>
        {path !== '/' && !path.startsWith('/t/') && (
          <button type="button" class="where" onClick={() => setAsking(true)}>
            <Pin size={18} /><span>{to ? to.line : 'Add your address'}</span>
          </button>
        )}
        <nav>
          {who ? <Account customer={who.customer} /> : <a class="quiet" href="/login">Log in</a>}
          <button type="button" class="bag" aria-label={now && now.count ? `Basket with ${now.count} dishes` : 'Basket'} onClick={() => panel.set('basket')}>
            <Bag />{now && now.count > 0 && <b>{money(now.total)}</b>}
          </button>
        </nav>
      </div>
      {asking && (
        <Dialog title="Where should we bring it?" onClose={() => setAsking(false)}>
          <h2>Where should we bring it?</h2>
          <AddressBox onPick={pick} action="Save" />
        </Dialog>
      )}
    </header>
  );
}
