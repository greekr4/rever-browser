import { useState } from 'preact/hooks';
import { getDelivery, shareDelivery } from '../services/tracking.js';
import { clock } from '../lib/format.js';
import { usePolling, useTitle } from '../lib/hooks.js';
import { Trouble } from '../components/bits.jsx';
import { Dialog } from '../components/dialog.jsx';
import { Link } from '../components/icons.jsx';
import { Members } from '../components/members.jsx';
import { Trip } from '../components/trip.jsx';

function ShareDialog({ link, onClose }) {
  const [copied, setCopied] = useState(false);
  const url = location.origin + link.path;
  const copy = async (event) => {
    event.preventDefault();
    const field = event.target.querySelector('input');
    field.select();
    try {
      await navigator.clipboard.writeText(url);
    } catch {
      document.execCommand('copy');
    }
    setCopied(true);
  };
  return (
    <Dialog title="Share this trip" onClose={onClose}>
      <h2>Share this trip</h2>
      <p>Anybody with this link sees the bike on the map until {clock(link.until)}. They do not see your house number.</p>
      <form class="copy" onSubmit={copy}><input readOnly aria-label="Link" value={url} /><button class="main">{copied ? 'Copied' : 'Copy'}</button></form>
      <a class="link" href={link.path}>See what they see</a>
    </Dialog>
  );
}

function Ride({ id }) {
  const { data, error } = usePolling(() => getDelivery(id), (trip) => trip.status === 'delivered', [id]);
  const [link, setLink] = useState(null);
  const [problem, setProblem] = useState(null);
  if (!data) return <main class="page trip-page">{error ? <div class="lost"><h1>No bike in sight</h1><Trouble error={error} /><a class="main" href="/orders">Your orders</a></div> : <div class="trip" aria-busy="true"><div class="ghost map" /><div class="ghost" /></div>}</main>;
  return (
    <main class="page trip-page">
      <Trip trip={data} title={`Order ${data.id}`}>
        {data.status !== 'delivered' && <button type="button" class="second" onClick={() => shareDelivery(id).then(setLink, setProblem)}><Link />Share this trip</button>}
        {(problem || error) && <Trouble error={problem || error} />}
      </Trip>
      {link && <ShareDialog link={link} onClose={() => setLink(null)} />}
    </main>
  );
}

export default function Track({ name: id }) {
  useTitle('Your order');
  return <Members>{() => <Ride id={id} />}</Members>;
}
