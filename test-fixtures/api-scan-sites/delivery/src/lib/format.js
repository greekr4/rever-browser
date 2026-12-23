const dollars = new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' });
const whole = new Intl.NumberFormat('en-US');

export const money = (cents) => dollars.format(cents / 100);
export const count = (value) => whole.format(value);
export const fee = (cents) => (cents ? `${money(cents)} delivery` : 'Free delivery');
export const minutes = ([from, to]) => `${from} to ${to} min`;
export const clock = (at) => new Date(at).toISOString().slice(11, 16);
export const day = (at) => new Date(at).toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric', month: 'long', timeZone: 'UTC' });
export const many = (value, one, more = `${one}s`) => `${whole.format(value)} ${value === 1 ? one : more}`;
export const listing = (lines) => lines.map((line) => `${line.quantity} × ${line.name}`);
