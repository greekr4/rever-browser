import { workspace } from './session.js';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
const date = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' });

export const day = (at) => date.format(at);
export const count = (value) => new Intl.NumberFormat('en-US').format(value);
export const plural = (value, one, many = `${one}s`) => `${count(value)} ${value === 1 ? one : many}`;

/** How long ago something was by the clock of the server. */
export function ago(at) {
  const past = (workspace.get() ? workspace.get().now : at) - at;
  if (past < 2 * MINUTE) return 'just now';
  if (past < HOUR) return `${Math.floor(past / MINUTE)} min ago`;
  if (past < DAY) return plural(Math.floor(past / HOUR), 'hour') + ' ago';
  if (past < 7 * DAY) return plural(Math.floor(past / DAY), 'day') + ' ago';
  return day(at);
}
