import { store } from '../lib/store.js';

/** `{ token, customer }` while somebody is logged in. */
export const session = store('delivery.session');
/** The address the food goes to: `{ line, area, areaName }`. */
export const address = store('delivery.address');
