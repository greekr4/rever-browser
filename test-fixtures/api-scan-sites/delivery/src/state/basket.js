import { store } from '../lib/store.js';
import * as orders from '../services/orders.js';

// Only the id stays in the browser. The basket itself lives with the order service.
const kept = store('delivery.basket');
export const basket = store();
export const panel = store();
let loading = Promise.resolve();

function keep(next) {
  kept.set(next ? next.id : null);
  basket.set(next);
  return next;
}
export const forgetBasket = () => keep(null);

/** Shows what a call made of the basket. One that is gone was paid in another tab. */
async function follow(call) {
  try {
    return keep(await call);
  } catch (error) {
    if (error.code === 'unknown_basket') forgetBasket();
    throw error;
  }
}

export function restoreBasket() {
  const id = kept.get();
  if (!id) return;
  loading = orders.getBasket(id).then(keep, (error) => { if (error.status === 404) keep(null); });
}
export const basketReady = () => loading;

/** Adds to the basket of the place or starts one. */
export async function add(place, line) {
  await loading;
  const now = basket.get();
  const same = now && now.place.slug === place;
  return follow(same ? orders.addLine(now.id, line) : orders.openBasket(place, line));
}
export const change = (line, quantity) => follow(orders.changeLine(kept.get(), line, quantity));
export const redeem = (code) => follow(orders.applyVoucher(kept.get(), code));
export const again = (order) => follow(orders.orderAgain(order));
