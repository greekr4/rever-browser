import { fee, minutes } from '../lib/format.js';
import { Rating } from './bits.jsx';
import { Bike, Clock } from './icons.jsx';
import { Food } from './food.jsx';

export function PlaceCard({ place }) {
  return (
    <a class={place.open ? 'place-card' : 'place-card closed'} href={`/place/${place.slug}`}>
      <div class="picture">
        <Food art={place.art} tone={place.tone} />
        {!place.open && <span class="tag">Opens at {place.opens}</span>}
        {place.open && place.fee === 0 && <span class="tag good">Free delivery</span>}
      </div>
      <div class="text">
        <h3>{place.name}</h3><Rating value={place.rating} />
        <p>{place.kitchenName}</p>
        <p class="facts"><span><Clock size={16} />{minutes(place.minutes)}</span><span><Bike size={18} />{fee(place.fee)}</span></p>
      </div>
    </a>
  );
}
