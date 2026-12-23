const cache = new Map();
function numbers(least, most) {
  const key = `${least}:${most}`;
  if (!cache.has(key)) cache.set(key, new Intl.NumberFormat('en-US', { minimumFractionDigits: least, maximumFractionDigits: most }));
  return cache.get(key);
}
export const places = (price) => (price >= 1000 ? 1 : price >= 10 ? 2 : price >= 1 ? 3 : 5);
export const price = (value) => numbers(places(value), places(value)).format(value);
export const amount = (value, most = 4) => numbers(0, most).format(value);
export const usd = (value) => `$${numbers(2, 2).format(value)}`;
export const percent = (value) => `${value > 0 ? '+' : value < 0 ? '−' : ''}${numbers(2, 2).format(Math.abs(value))}%`;
export const large = (value) => new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 }).format(value);
export const clock = (at) => new Date(at).toISOString().slice(11, 19);
export const day = (at) => new Date(at).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' });
export const moment = (at) => `${new Date(at).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' })}, ${new Date(at).toISOString().slice(11, 16)}`;
export const slope = (value) => (value > 0 ? 'up' : value < 0 ? 'down' : '');
