import { useState } from 'preact/hooks';
import { deleteAccount, getAddresses } from '../services/orders.js';
import { useRequest, useTitle } from '../lib/hooks.js';
import { go } from '../lib/router.js';
import { address, session } from '../state/session.js';
import { forgetBasket } from '../state/basket.js';
import { Trouble } from '../components/bits.jsx';
import { Dialog } from '../components/dialog.jsx';
import { Pin } from '../components/icons.jsx';
import { Members } from '../components/members.jsx';

function DeleteDialog({ onClose }) {
  const [error, setError] = useState(null);
  const [sure, setSure] = useState(false);
  const send = async () => {
    try {
      await deleteAccount();
      forgetBasket();
      session.set(null);
      go('/', { replace: true });
    } catch (refusal) {
      setError(refusal);
    }
  };
  return (
    <Dialog title="Delete your account?" onClose={onClose}>
      <h2>Delete your account?</h2>
      <p>Your orders and addresses go away for good. Nobody can bring them back.</p>
      <label class="tick"><input type="checkbox" checked={sure} onChange={(event) => setSure(event.target.checked)} />I understand</label>
      {error && <Trouble error={error} />}
      <div class="pair"><button type="button" class="second" onClick={onClose}>Keep my account</button><button type="button" class="main bad" disabled={!sure} onClick={send}>Delete it</button></div>
    </Dialog>
  );
}

function Profile({ customer }) {
  const { data, error, retry } = useRequest(getAddresses, []);
  const [deleting, setDeleting] = useState(false);
  const ride = ({ line, area, areaName }) => { address.set({ line, area, areaName }); go(`/area/${area}`); };
  return (
    <main class="page narrow">
      <h1>Hello {customer.name.split(' ')[0]}</h1>
      <section class="card">
        <h2>You</h2>
        <dl class="facts-list">
          <div><dt>Name</dt><dd>{customer.name}</dd></div>
          <div><dt>Email</dt><dd>{customer.email}</dd></div>
          <div><dt>Phone</dt><dd>{customer.phone}</dd></div>
          <div><dt>Payment</dt><dd>{customer.payments[0].name}</dd></div>
        </dl>
      </section>
      <section class="card">
        <h2>Saved addresses</h2>
        {error && <Trouble error={error} retry={retry} />}
        <ul class="addresses">
          {data && data.addresses.map((row) => (
            <li key={row.id}><Pin /><div><b>{row.label}</b><p>{row.line} in {row.areaName}</p><small>{row.hint}</small></div><button type="button" class="second" onClick={() => ride(row)}>Deliver here</button></li>
          ))}
        </ul>
      </section>
      <section class="card quiet-card">
        <div><h2>Leave for good</h2><p>We delete your orders and addresses with your account.</p></div>
        <button type="button" class="second bad" onClick={() => setDeleting(true)}>Delete account</button>
      </section>
      {deleting && <DeleteDialog onClose={() => setDeleting(false)} />}
    </main>
  );
}

export default function Account() {
  useTitle('Account');
  return <Members>{(customer) => <Profile customer={customer} />}</Members>;
}
