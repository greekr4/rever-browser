import { useState } from 'preact/hooks';
import { rateDelivery } from '../services/tracking.js';
import { Star } from './icons.jsx';

export default function RateCourier({ order }) {
  const [stars, setStars] = useState(0);
  const [note, setNote] = useState('');
  const [state, setState] = useState('');
  const send = () => rateDelivery(order, stars, note.trim() || undefined).then(() => setState('Thank you. We pass it on.'), (error) => setState(error.message));
  if (state) return <p role="status">{state}</p>;
  return (
    <div class="rate">
      <span>How was the ride?</span>
      {[1, 2, 3, 4, 5].map((n) => <button type="button" key={n} aria-label={`${n} of 5 stars`} aria-pressed={n <= stars} onClick={() => setStars(n)}><Star /></button>)}
      {stars > 0 && <input aria-label="A word for the rider" placeholder="A word for the rider" maxLength={120} value={note} onInput={(event) => setNote(event.target.value)} />}
      {stars > 0 && <button type="button" class="second" onClick={send}>Send</button>}
    </div>
  );
}
