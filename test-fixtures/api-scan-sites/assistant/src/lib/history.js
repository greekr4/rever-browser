import { get } from './client.js';
import { store } from './store.js';

const empty = { rows: null, next: null, now: 0, q: '', busy: false, error: null };
const all = store(empty);
export const useHistory = all.use;

const change = (fields) => all.set((old) => ({ ...old, ...fields }));

async function fetchPage(cursor) {
  const { q } = all.get();
  change({ busy: true, error: null });
  try {
    const page = await get('/chats', { q, cursor });
    if (all.get().q !== q) return;
    // A chat that moved up meanwhile is in the list already.
    const old = cursor ? all.get().rows : [];
    const rows = [...old, ...page.chats.filter((row) => !old.some((one) => one.id === row.id))];
    change({ rows, next: page.next, now: page.now, busy: false });
  } catch (error) {
    // Only a failed next page keeps the list. The old rows do not answer a new search.
    if (all.get().q === q) change({ busy: false, error, ...(cursor ? {} : { rows: null, next: null }) });
  }
}

export const start = () => { all.set(empty); return fetchPage(); };
export const find = (q) => { change({ q, next: null }); return fetchPage(); };
export const more = () => { const { next, busy } = all.get(); if (next && !busy) fetchPage(next); };

/** Puts a chat on top of the list. */
export function lift(id, title) {
  const { rows, now, q } = all.get();
  if (!rows || q) return;
  const old = rows.find((row) => row.id === id);
  const at = Math.max(now, rows[0]?.at || 0) + 1;
  change({ rows: [{ id, title: title || old?.title || 'New chat', at }, ...rows.filter((row) => row !== old)] });
}
export function retitle(id, title) {
  const { rows } = all.get();
  if (rows) change({ rows: rows.map((row) => (row.id === id ? { ...row, title } : row)) });
}
export function drop(id) {
  const { rows } = all.get();
  if (rows) change({ rows: rows.filter((row) => row.id !== id) });
}

const DAY = 86400000;
const month = new Intl.DateTimeFormat('en-GB', { month: 'long', timeZone: 'UTC' });

/** The list with a heading for each stretch of time. */
export function byDay(rows, now) {
  const groups = [];
  const today = Math.floor(now / DAY);
  for (const row of rows) {
    const days = today - Math.floor(row.at / DAY);
    const name = days <= 0 ? 'Today' : days === 1 ? 'Yesterday' : days < 8 ? 'Last 7 days' : month.format(row.at);
    if (groups.at(-1)?.name !== name) groups.push({ name, rows: [] });
    groups.at(-1).rows.push(row);
  }
  return groups;
}
