// Booking: a pattern copy for API Scan. Plain scripts on purpose so that a scanner can read them.
'use strict';

const BASE = '/api';
const $ = (selector) => document.querySelector(selector);
const state = { token: localStorage.getItem('booking.token'), stay: null, range: { from: null, to: null }, hold: null };
const query = (fields) => {
  const text = new URLSearchParams(Object.entries(fields).filter(([, value]) => value)).toString();
  return text ? `?${text}` : '';
};
// A date of the only month the calendar shows.
const date = (day) => `2026-07-${String(day).padStart(2, '0')}`;

async function api(path, options = {}) {
  const headers = { 'Content-Type': 'application/json', ...(state.token ? { Authorization: 'Bearer ' + state.token } : {}), ...(options.headers || {}) };
  const response = await fetch(path, { ...options, headers, body: options.body === undefined ? undefined : JSON.stringify(options.body) });
  const body = response.status === 204 ? null : await response.json();
  if (!response.ok) {
    const error = new Error((body && body.error) || 'request failed');
    error.status = response.status;
    throw error;
  }
  return body;
}

function render(html) {
  $('#view').innerHTML = html;
  window.scrollTo(0, 0);
}

// Pages of the copy. A link pushes a path and a page renders itself.
const pages = [
  [/^\/$/, () => render('<h1>Find a stay</h1><p class="note">Search for a city above.</p>')],
  [/^\/stays\/(s\d+)$/, showStay],
  [/^\/account$/, showAccount],
];

async function route() {
  const match = pages.find(([pattern]) => pattern.test(location.pathname));
  if (!match) return render('<h1>Page not found</h1>');
  await match[1](...location.pathname.match(match[0]).slice(1));
}

function go(path) {
  history.pushState(null, '', path);
  return route();
}

// The back and forward buttons change the path too.
window.addEventListener('popstate', route);

// One key for one hold and one for one payment: a retry of the same call then
// brings the same answer.
const newKey = () => Math.random().toString(36).slice(2) + Date.now().toString(36);

// The destination box asks for names after each pause in the typing.
let timer = null;

$('#destination').addEventListener('input', () => {
  clearTimeout(timer);
  const text = $('#destination').value.trim();
  if (text.length < 2) return ($('#names').hidden = true);
  timer = setTimeout(async () => {
    const { destinations } = await api(`/api/destinations?q=${encodeURIComponent(text)}`);
    $('#names').innerHTML = destinations.map((city) => `<li>${city}</li>`).join('');
    $('#names').hidden = destinations.length === 0;
  }, 250);
});

$('#names').addEventListener('click', (event) => {
  $('#destination').value = event.target.textContent;
  $('#names').hidden = true;
});

// The search is a POST. The guests and the dates ride in nested objects.
$('#search').addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = new FormData(event.target);
  const { stays } = await api('/api/stays/search', {
    method: 'POST',
    body: {
      destination: form.get('destination'),
      guests: { adults: Number(form.get('adults')), children: Number(form.get('children')) },
      dates: {},
    },
  });
  state.guests = Number(form.get('adults'));
  render(`<h1>Stays</h1><section class="results">${stays.map(card).join('')}</section>`);
});

const card = (stay) => `<article class="stay" data-id="${stay.id}">
    <span class="view" style="background: hsl(${stay.price} 45% 55%)"></span>
    <h3>${stay.name}</h3><p>${stay.city} from $${stay.price} a night</p>
    <a href="/stays/${stay.id}">Pick dates</a> <button class="reviews">Reviews</button>
  </article>`;

// Reviews come a page at a time: a cursor brings the page after it.
const cursors = {};

$('#view').addEventListener('click', async (event) => {
  const stay = event.target.closest('.stay');
  if (!stay) return;
  const id = stay.dataset.id;
  if (event.target.classList.contains('reviews')) {
    cursors[id] = '';
    event.target.hidden = true;
    return moreReviews(id);
  }
  if (event.target.classList.contains('more-reviews')) return moreReviews(id);
});

async function moreReviews(id) {
  const page = await api(`/api/stays/${id}/reviews${query({ cursor: cursors[id] })}`);
  cursors[id] = page.next;
  const stay = document.querySelector(`.stay[data-id="${id}"]`);
  let list = stay.querySelector('.review-list');
  if (!list) list = stay.appendChild(document.createElement('div'));
  list.className = 'review-list';
  list.insertAdjacentHTML('beforeend', page.reviews.map((review) => `<p class="review">${review.text}</p>`).join(''));
  let more = stay.querySelector('.more-reviews');
  if (!more) more = list.appendChild(document.createElement('button'));
  more.className = 'more-reviews';
  more.textContent = 'More reviews';
  more.hidden = !page.next;
}

// A stay: its calendar takes two clicks. The first picks the first night and the
// second picks the last night and asks for the price.
async function showStay(id) {
  Object.assign(state.range, { from: null, to: null });
  const { days, closed, month } = await api(`/api/stays/${id}/calendar?month=2026-07`);
  render(`<h1>Stays</h1><p class="note">Pick a first night and then a last night.</p>
    <p id="month" class="note">${month}</p>
    <div class="calendar" id="calendar">${Array.from({ length: days }, (_, at) => at + 1)
      .map((day) => `<button data-day="${day}" ${closed.includes(day) ? 'disabled' : ''}>${day}</button>`)
      .join('')}</div>
    <p id="picked" class="note"></p><div id="wizard" class="wizard"></div>`);
  $('#calendar').onclick = (event) => pick(id, Number(event.target.dataset.day));
}

async function pick(id, day) {
  if (!day) return;
  if (!state.range.from || day <= state.range.from) {
    state.range.from = day;
    state.range.to = null;
    $('#picked').textContent = `First night is day ${day}. Now pick the last night.`;
    for (const button of document.querySelectorAll('#calendar button')) button.classList.toggle('on', Number(button.dataset.day) === day);
    return;
  }
  state.range.to = day;
  $('#picked').textContent = `From day ${state.range.from} to day ${state.range.to}.`;
  const price = await api(`/api/stays/${id}/price${query({ from: date(state.range.from), to: date(state.range.to), guests: String(state.guests || 1) })}`);
  $('#wizard').innerHTML = `<p>${price.nights} nights for $${price.total}</p>
    <button id="hold" class="primary">Hold for five minutes</button>`;
  $('#hold').onclick = () => holdStay(id, price);
}

// The wizard: a hold first, then extras on it and then the pay step.
async function holdStay(id, price) {
  const made = await api(`/api/stays/${id}/hold`, {
    method: 'POST',
    headers: { 'Idempotency-Key': newKey() },
    body: { from: price.from, to: price.to, guests: { adults: state.guests || 1 } },
  });
  state.hold = made;
  $('#wizard').innerHTML = `<p id="left" class="note"></p>
    <p>Total $<b id="total">${made.total}</b></p>
    <label><input type="checkbox" id="breakfast"> Breakfast for $18 a night</label>
    <label><input type="checkbox" id="parking"> A parking place for $12 a night</label>
    <button id="pay" class="danger">Pay now</button>`;
  $('#breakfast').onchange = extras;
  $('#parking').onchange = extras;
  $('#pay').onclick = () => pay();
  countDown(made.expiresIn);
  // The page asks from time to time whether the hold still stands.
  setTimeout(async () => {
    if (state.hold) await api(`/api/holds/${state.hold.hold}`).then(showLeft).catch(() => {});
  }, 30000);
}

async function extras() {
  const on = await api(`/api/holds/${state.hold.hold}/extras`, {
    method: 'POST',
    body: { breakfast: $('#breakfast').checked, parking: $('#parking').checked },
  });
  state.hold.total = on.total;
  $('#total').textContent = on.total;
}

function showLeft(standing) {
  if (standing.status !== 'held') $('#left').textContent = 'The hold ran out.';
}

function countDown(seconds) {
  $('#left').textContent = `The hold lasts ${Math.floor(seconds / 60)} minutes and ${seconds % 60} seconds.`;
}

// The pay step charges a card. Nothing undoes it.
async function pay() {
  const { payment, next } = await api(`/api/holds/${state.hold.hold}/pay`, {
    method: 'POST',
    headers: { 'Idempotency-Key': newKey() },
    body: { method: 'card' },
  });
  state.hold = null;
  $('#wizard').innerHTML = '<h2>Paid</h2>';
  // After the pay step a frame asks for the second factor. The page asks for the payment until it stands.
  if (next === 'challenge') await api(`/api/payments/${payment}/challenge`, { method: 'POST', body: { answer: '1234' } });
  for (let round = 0; round < 3; round += 1) {
    const standing = await api(`/api/payments/${payment}`);
    if (standing.status !== 'pending') break;
  }
}

// Account.
const signInForm = (note) => `<h1>Sign in</h1><p>${note}</p>
  <form id="sign-in" class="panel">
    <label>Email <input name="user" type="email" required></label>
    <label>Password <input name="password" type="password" required></label>
    <button class="primary">Sign in</button>
  </form>
  <p class="hint">Demo account: demo@example.test with the password demo-pass</p>`;

async function showAccount() {
  if (!state.token) return render(signInForm('Sign in to see your bookings.'));
  const [me, { bookings }] = await Promise.all([api('/api/auth/me'), api('/api/me/bookings')]);
  render(`<h1>Account</h1><p>Signed in as ${me.user.name} (${me.user.email})</p>
    <h2>Bookings</h2>
    <ul>${bookings.map((booking) => `<li>${booking.payment} of ${booking.hold} is ${booking.status}</li>`).join('')}</ul>
    <h2>Account settings</h2>
    <button id="sign-out">Sign out</button>
    <form id="delete-account" class="panel">
      <label>Password <input name="password" type="password" required></label>
      <button class="danger">Delete account forever</button>
    </form>`);
  $('#sign-out').onclick = async () => {
    await api('/api/auth/logout', { method: 'POST' });
    localStorage.removeItem('booking.token');
    state.token = null;
    route();
  };
}

$('#view').addEventListener('submit', async (event) => {
  event.preventDefault();
  const fields = new FormData(event.target);
  if (event.target.id === 'sign-in') {
    const { accessToken } = await api('/api/auth/login', {
      method: 'POST',
      body: { user: fields.get('user'), password: fields.get('password') },
    });
    state.token = accessToken;
    localStorage.setItem('booking.token', accessToken);
    return route();
  }
  if (event.target.id === 'delete-account') {
    await api('/api/account', { method: 'DELETE', body: { password: fields.get('password') } });
    localStorage.removeItem('booking.token');
    state.token = null;
    render('<h1>Your account is deleted</h1>');
  }
});

// Calls that no page makes any more. They sit in the script for pages that are gone.

// The compare button left the results. The call stays for the partners page.
async function compareStay(id, code) {
  return api(`/api/stays/${id}/compare`, { method: 'POST', body: { code } });
}

// The currency menu became a setting that is not linked any more.
async function currencies() {
  return api(`${BASE}/currencies`);
}

if (state.token) api('/api/auth/me').catch(() => {});
route();
