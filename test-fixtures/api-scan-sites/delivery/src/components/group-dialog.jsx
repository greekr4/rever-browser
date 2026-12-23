import { useState } from 'preact/hooks';
import { openGroup } from '../services/orders.js';
import { clock } from '../lib/format.js';
import { Dialog } from './dialog.jsx';
import { Trouble } from './bits.jsx';

export default function GroupDialog({ basket, onClose }) {
  const [name, setName] = useState('');
  const [limit, setLimit] = useState('');
  const [group, setGroup] = useState(null);
  const [error, setError] = useState(null);
  const send = (event) => {
    event.preventDefault();
    openGroup(basket.id, name.trim(), limit ? Number(limit) * 100 : undefined).then(setGroup, setError);
  };
  return (
    <Dialog title="Order with friends" onClose={onClose}>
      <h2>Order with friends</h2>
      {group ? (
        <p>Send your friends the code <b>{group.invite}</b>. They can add dishes until {clock(group.closesAt)}.</p>
      ) : (
        <form class="stack" onSubmit={send}>
          <label>Name of the group<input required maxLength={40} value={name} onInput={(event) => setName(event.target.value)} /></label>
          <label>Limit for each person in dollars<input inputMode="numeric" pattern="[0-9]*" value={limit} onInput={(event) => setLimit(event.target.value)} /></label>
          {error && <Trouble error={error} />}
          <button class="main">Get a code</button>
        </form>
      )}
    </Dialog>
  );
}
