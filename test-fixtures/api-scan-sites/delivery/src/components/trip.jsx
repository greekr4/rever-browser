import { clock, many } from '../lib/format.js';
import { Check } from './icons.jsx';
import { TownMap } from './town-map.jsx';

const steps = [
  ['confirmed', 'Order confirmed', 'The kitchen has your order'],
  ['cooking', 'In the kitchen', 'Pots and pans are busy'],
  ['on_the_way', 'On its way', 'Your food is on the bike'],
  ['delivered', 'At your door', 'Enjoy your meal'],
];

export function Trip({ trip, title, children }) {
  const at = steps.findIndex(([id]) => id === trip.status);
  const over = trip.status === 'delivered';
  return (
    <div class="trip">
      <TownMap trip={trip} />
      <section class="card">
        <p class="soft">{title}</p>
        <h1>{over ? 'Delivered' : trip.window ? `${clock(trip.window[0])} to ${clock(trip.window[1])}` : many(trip.minutesLeft, 'minute')}</h1>
        <ol class="steps">
          {steps.map(([id, name, text], n) => (
            <li key={id} class={n < at || over ? 'done' : n === at ? 'here' : ''} aria-current={n === at ? 'step' : undefined}><span>{(n < at || over) && <Check size={16} />}</span><div><b>{name}</b>{n === at && <p>{text}</p>}</div></li>
          ))}
        </ol>
        <div class="rider"><span class="face" aria-hidden="true">{trip.courier.name[0]}</span><div><b>{trip.courier.name} {over ? 'brought' : 'brings'} your food</b><p>{trip.courier.vehicle}</p></div></div>
        <dl class="facts-list">
          <div><dt>From</dt><dd>{trip.place.name}</dd></div>
          <div><dt>To</dt><dd>{trip.door.line}</dd></div>
          <div><dt>Ordered at</dt><dd>{clock(trip.placedAt)}</dd></div>
        </dl>
        {children}
      </section>
    </div>
  );
}
