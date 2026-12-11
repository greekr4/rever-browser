// Shop: a pattern copy for API Scan. Plain scripts on purpose so that a scanner can read them.
'use strict';

const API = { orders: '/api/orders' };

const $ = (selector) => document.querySelector(selector);
const state = { token: localStorage.getItem('shop.token'), user: null };
const reviews = { cursor: null };
const search = { query: '', cursor: null };

async function api(path, options = {}) {
  const headers = {
    'Content-Type': 'application/json',
    ...(state.token ? { Authorization: 'Bearer ' + state.token } : {}),
    ...(options.headers || {}),
  };
  const response = await fetch(path, { ...options, headers });
  const body = response.status === 204 ? null : await response.json();
  if (!response.ok) {
    const error = new Error((body && body.error) || 'request failed');
    error.status = response.status;
    throw error;
  }
  return body;
}

const post = (path, body, headers) => api(path, { method: 'POST', body: JSON.stringify(body), headers });
const remove = (path) => api(path, { method: 'DELETE' });
// An idempotency key is fresh for every logical call.
const newKey = () => Math.random().toString(36).slice(2) + Date.now().toString(36);
// The query of a call with its `?`. Empty when there is nothing to ask for.
const query = (fields) => {
  const text = new URLSearchParams(Object.entries(fields).filter(([, value]) => value)).toString();
  return text ? `?${text}` : '';
};

// Pages of the shop. A link pushes a path and a page renders itself.
const pages = [
  [/^\/$/, showCatalog],
  [/^\/product\/([\w-]+)$/, showProduct],
  [/^\/cart$/, showCart],
  [/^\/checkout$/, showCheckout],
  [/^\/account$/, showAccount],
];

function render(html) {
  $('#view').innerHTML = html;
  window.scrollTo(0, 0);
}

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

// Catalog: a page of products at a time. The next page loads when the list nears its end.
const categories = [['', 'All'], ['kitchen', 'Kitchen'], ['living', 'Living room'], ['office', 'Office']];
const sorts = [['popular', 'Most popular'], ['price', 'Lowest price'], ['rating', 'Best rating']];
const catalog = { cursor: null, done: false, busy: false, category: '', sort: 'popular' };

async function showCatalog() {
  render(`
    <section class="filters">
      <div class="chips">${categories.map(([id, label]) => `<button class="chip" data-category="${id}">${label}</button>`).join('')}</div>
      <label>Sort by
        <select id="sort">${sorts.map(([id, label]) => `<option value="${id}">${label}</option>`).join('')}</select>
      </label>
    </section>
    <section id="results" class="grid"></section>
    <p id="end" class="more" hidden>No more products</p>`);
  $('.chips').addEventListener('click', (event) => {
    if (event.target.dataset.category === undefined) return;
    catalog.category = event.target.dataset.category;
    catalog.sort = $('#sort').value;
    restartCatalog();
  });
  $('#sort').addEventListener('change', () => {
    catalog.sort = $('#sort').value;
    restartCatalog();
  });
  await restartCatalog();
}

function restartCatalog() {
  catalog.cursor = null;
  catalog.done = false;
  $('#results').innerHTML = '';
  $('#end').hidden = true;
  return loadPage();
}

async function loadPage() {
  if (catalog.busy || catalog.done) return;
  catalog.busy = true;
  try {
    const page = await api(`/api/products${query({ category: catalog.category, sort: catalog.sort === 'popular' ? '' : catalog.sort, cursor: catalog.cursor, limit: '8' })}`);
    catalog.cursor = page.next;
    catalog.done = !page.next;
    $('#results').insertAdjacentHTML('beforeend', page.products.map(card).join(''));
    if (catalog.done) $('#end').hidden = false;
    // The stock badges of a page come in one call for all of its cards.
    showStock(page.products.map((product) => product.sku));
  } finally {
    catalog.busy = false;
  }
}

window.addEventListener('scroll', () => {
  if (window.innerHeight + window.scrollY >= document.body.offsetHeight - 400) loadPage();
});

async function showStock(skus) {
  if (!skus.length) return;
  const stock = await api(`/api/stock?skus=${skus.join(',')}`);
  for (const sku of skus) {
    const badge = document.querySelector(`[data-stock="${sku}"]`);
    if (!badge) continue;
    badge.textContent = stock[sku] === 0 ? 'Out of stock' : stock[sku] < 3 ? `Only ${stock[sku]} left` : 'In stock';
    badge.hidden = false;
  }
}

function card(product) {
  return `<a class="card" href="/product/${product.sku}">
    <span class="swatch" style="background: hsl(${product.hue} 45% 62%)"></span>
    <h3>${product.name}</h3>
    <p class="price">$${product.price}</p>
    <p class="rating">${product.rating} out of 5</p>
    <p class="stock" data-stock="${product.sku}" hidden></p>
  </a>`;
}

// Search waits for a pause in the typing. Each new letter cancels what the last one asked for.
let searchTimer = null;
let searchAbort = null;

$('#q').addEventListener('input', () => {
  clearTimeout(searchTimer);
  if (searchAbort) searchAbort.abort();
  const text = $('#q').value.trim();
  if (text.length < 2) return $('#suggestions').hidden = true;
  searchTimer = setTimeout(() => {
    searchAbort = new AbortController();
    // A call that a newer letter cancelled ends in silence.
    const live = (call) => call.catch((error) => { if (error.name !== 'AbortError') throw error; });
    live(showSuggestions(text, searchAbort.signal));
    live(runSearch(text, searchAbort.signal));
  }, 300);
});

$('#search').addEventListener('submit', (event) => {
  event.preventDefault();
  clearTimeout(searchTimer);
  const text = $('#q').value.trim();
  if (text) return runSearch(text);
});

async function showSuggestions(text, signal) {
  const { suggestions } = await api(`/api/search/suggest?q=${encodeURIComponent(text)}`, { signal });
  $('#suggestions').innerHTML = suggestions.map((name) => `<li>${name}</li>`).join('');
  $('#suggestions').hidden = suggestions.length === 0;
}

async function runSearch(text, signal) {
  const page = await api(`/api/search${query({ q: text })}`, { signal });
  search.query = text;
  search.cursor = page.next;
  render(`<h1>Results for "${text}"</h1>
    <section id="results" class="grid">${page.products.map(card).join('')}</section>
    <button id="more-results" class="more" ${search.cursor ? '' : 'hidden'}>More results</button>`);
  $('#more-results').addEventListener('click', moreResults);
  showStock(page.products.map((product) => product.sku));
}

async function moreResults() {
  const page = await api(`/api/search${query({ q: search.query, cursor: search.cursor })}`);
  search.cursor = page.next;
  $('#results').insertAdjacentHTML('beforeend', page.products.map(card).join(''));
  $('#more-results').hidden = !search.cursor;
  showStock(page.products.map((product) => product.sku));
}

// Product page.
async function showProduct(sku) {
  const product = await api(`/api/products/${sku}`);
  reviews.cursor = null;
  render(`
    <nav><a href="/">All products</a></nav>
    <div class="product">
      <div class="swatch big" style="background: hsl(${product.hue} 45% 62%)"></div>
      <div>
        <h1>${product.name}</h1>
        <p class="category">${product.category}</p>
        <p class="price">$${product.price}</p>
        <p>${product.description}</p>
        <label>Quantity <input id="qty" type="number" min="1" value="1"></label>
        <button id="add" class="primary">Add to cart</button>
        <button id="wish" data-wished="${product.wished}">${product.wished ? 'Remove from wishlist' : 'Save to wishlist'}</button>
        <p class="stock" data-stock="${sku}" hidden></p>
      </div>
    </div>
    <section class="reviews">
      <h2>Reviews</h2>
      <div id="review-list"></div>
      <button id="more-reviews" class="more" hidden>More reviews</button>
      ${state.token ? reviewForm() : '<p><a href="/account">Sign in</a> to write a review.</p>'}
    </section>`);
  showStock([sku]);
  $('#add').addEventListener('click', () => addToCart(sku, Number($('#qty').value)));
  // Saving needs an account. The sign in form comes up where the visitor stands.
  $('#wish').addEventListener('click', async () => {
    try {
      await toggleWish(sku);
    } catch (error) {
      if (error.status === 401) render(signInForm('Sign in to save products to your wishlist.'));
    }
  });
  const form = $('#review-form');
  if (form) form.addEventListener('submit', (event) => postReview(event, sku));
  await moreReviews(sku);
}

async function postReview(event, sku) {
  event.preventDefault();
  const form = new FormData(event.target);
  const review = await post(`/api/products/${sku}/reviews`, { rating: Number(form.get('rating')), text: form.get('text') });
  $('#review-list').insertAdjacentHTML('afterbegin', `<article class="review"><b>${review.author}</b> ${review.rating} out of 5<p>${review.text}</p></article>`);
  event.target.reset();
}

async function moreReviews(sku) {
  const page = await api(`/api/products/${sku}/reviews${query({ cursor: reviews.cursor })}`);
  reviews.cursor = page.next;
  $('#review-list').insertAdjacentHTML('beforeend', page.reviews.map((review) => `<article class="review"><b>${review.author}</b> ${review.rating} out of 5<p>${review.text}</p></article>`).join(''));
  $('#more-reviews').hidden = !reviews.cursor;
  $('#more-reviews').onclick = () => moreReviews(sku);
}

const reviewForm = () => `<form id="review-form" class="panel">
  <label>Rating <select name="rating"><option>5</option><option>4</option><option>3</option><option>2</option><option>1</option></select></label>
  <label>Your review <textarea name="text" required></textarea></label>
  <button>Post review</button>
</form>`;

// Cart.
async function addToCart(sku, qty) {
  const cart = await post('/api/cart/items', { sku, qty });
  showCartCount(cart.count);
  await go('/cart');
}

function showCartCount(count) {
  $('#cart-count').textContent = count ? `(${count})` : '';
}

async function showCart() {
  const cart = await api('/api/cart');
  showCartCount(cart.count);
  if (!cart.items.length) return render('<h1>Your cart is empty</h1><p><a href="/">Back to the shop</a></p>');
  render(`<h1>Cart</h1>
    <table class="cart"><tbody>${cart.items.map((line) => `<tr>
      <td><a href="/product/${line.sku}">${line.name}</a></td>
      <td>$${line.price}</td>
      <td><button class="less" data-sku="${line.sku}">-</button> ${line.qty} <button class="more" data-sku="${line.sku}">+</button></td>
      <td>$${line.price * line.qty}</td>
      <td><button class="remove" data-sku="${line.sku}">Remove</button></td>
    </tr>`).join('')}</tbody></table>
    <p class="total">Total $${cart.total}</p>
    <button id="checkout" class="primary">Checkout</button>`);
  $('#checkout').addEventListener('click', () => go('/checkout'));
  // Assigned and not added: the cart renders again after every change of a line.
  $('#view').onclick = async (event) => {
    const button = event.target.closest('button');
    if (!button || !button.dataset.sku) return;
    const line = cart.items.find((item) => item.sku === button.dataset.sku);
    if (button.classList.contains('remove')) await remove(`/api/cart/items/${line.sku}`);
    else {
      const qty = line.qty + (button.classList.contains('more') ? 1 : -1);
      if (qty === 0) await remove(`/api/cart/items/${line.sku}`);
      else await api(`/api/cart/items/${line.sku}`, { method: 'PATCH', body: JSON.stringify({ qty }) });
    }
    await showCart();
  };
}

// Checkout: three calls build one checkout. Each step needs the id of the one before.
async function showCheckout() {
  if (!state.token) return render(signInForm('Sign in to checkout.'));
  const cart = await api('/api/cart');
  if (!cart.items.length) return render('<h1>Your cart is empty</h1><p><a href="/">Back to the shop</a></p>');
  render(`<h1>Checkout</h1>
    <ol class="steps">${['Contact', 'Address', 'Shipping', 'Payment'].map((label, index) => `<li data-step="${index + 1}">${label}</li>`).join('')}</ol>
    <div id="step"></div>`);
  // A checkout left open in this tab continues where it stopped.
  const open = sessionStorage.getItem('shop.checkout');
  if (open) return showPayment(await api(`/api/checkout/${open}`));
  await showContact();
}

function markStep(step) {
  for (const item of $('.steps').children) {
    if (item.dataset.step === String(step)) item.dataset.current = '';
    else delete item.dataset.current;
  }
}

async function showContact() {
  markStep(1);
  $('#step').innerHTML = `<form id="contact" class="panel">
    <label>Email <input name="email" type="email" required value="${state.user ? state.user.email : ''}"></label>
    <label>Name <input name="name" required></label>
    <button class="primary">Continue to address</button>
  </form>`;
  $('#contact').addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = new FormData(event.target);
    const checkout = await post('/api/checkout', { email: form.get('email'), name: form.get('name') }, { 'Idempotency-Key': newKey() });
    sessionStorage.setItem('shop.checkout', checkout.id);
    await showAddress(checkout.id);
  });
}

async function showAddress(id) {
  markStep(2);
  $('#step').innerHTML = `<form id="address" class="panel">
    <label>Street <input name="line1" required></label>
    <label>City <input name="city" required></label>
    <label>Zip code <input name="zip" required></label>
    <button class="primary">Continue to shipping</button>
  </form>`;
  $('#address').addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = new FormData(event.target);
    const body = { line1: form.get('line1'), city: form.get('city'), zip: form.get('zip') };
    await api(`/api/checkout/${id}/address`, { method: 'PUT', body: JSON.stringify(body) });
    await showShipping(id);
  });
}

async function showShipping(id) {
  markStep(3);
  $('#step').innerHTML = `<form id="shipping" class="panel">
    <label><input type="radio" name="method" value="standard" checked> Standard (free)</label>
    <label><input type="radio" name="method" value="express"> Express ($9)</label>
    <button class="primary">Continue to payment</button>
  </form>`;
  $('#shipping').addEventListener('submit', async (event) => {
    event.preventDefault();
    await api(`/api/checkout/${id}/shipping`, { method: 'POST', body: JSON.stringify({ method: new FormData(event.target).get('method') }) });
    showPayment(await api(`/api/checkout/${id}`));
  });
}

function showPayment(checkout) {
  markStep(4);
  $('#step').innerHTML = `<div class="panel">
    <p>Total $${checkout.total}</p>
    <label>Card number <input name="number" placeholder="Card number"></label>
    <button id="pay" class="primary">Pay now</button>
  </div>`;
  $('#pay').addEventListener('click', () => pay(checkout.id));
}

// Paying places the order. Nothing can undo it.
async function pay(id) {
  const { order } = await post(`/api/checkout/${id}/pay`, { method: 'card' }, { 'Idempotency-Key': newKey() });
  sessionStorage.removeItem('shop.checkout');
  render(`<h1>Thank you</h1><p>Order ${order} is on its way. <a href="/account">Track it</a></p>`);
}

// Wishlist.
async function toggleWish(sku) {
  const wished = $('#wish').dataset.wished === 'true';
  await api(`/api/wishlist/${sku}`, { method: wished ? 'DELETE' : 'POST' });
  $('#wish').dataset.wished = String(!wished);
  $('#wish').textContent = wished ? 'Save to wishlist' : 'Remove from wishlist';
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
  if (!state.token) return render(signInForm('Sign in to see your orders.'));
  render('<h1>Account</h1><div id="account"></div>');
  const [me, orders] = await Promise.all([api('/api/auth/me'), api(API.orders)]);
  $('#account').innerHTML = `
    <p>Signed in as ${me.user.name} (${me.user.email})</p>
    <h2>Orders</h2>
    <ul>${orders.orders.map((order) => `<li>${order.number} ${order.status} $${order.total}</li>`).join('')}</ul>
    <h2>Track a package</h2>
    <form id="track" class="panel"><label>Order number <input name="number" placeholder="ORD-7001" required></label><button>Track</button></form>
    <div id="tracking"></div>
    <h2>Account settings</h2>
    <button id="sign-out">Sign out</button>
    <form id="delete-account" class="panel">
      <label>Password <input name="password" type="password" required></label>
      <button class="danger">Delete account forever</button>
    </form>`;
  $('#track').addEventListener('submit', async (event) => {
    event.preventDefault();
    const number = new FormData(event.target).get('number').trim().toUpperCase();
    try {
      const tracking = await api(`${API.orders}/${encodeURIComponent(number)}/track`);
      $('#tracking').innerHTML = `<ol>${tracking.steps.map((step) => `<li>${step.label} <time>${step.at}</time></li>`).join('')}</ol>`;
    } catch (error) {
      $('#tracking').textContent = error.status === 404 ? `No order ${number}` : error.message;
    }
  });
  $('#sign-out').addEventListener('click', signOut);
  $('#delete-account').addEventListener('submit', deleteAccount);
}

// The sign in form may render on any page.
$('#view').addEventListener('submit', async (event) => {
  if (event.target.id !== 'sign-in') return;
  event.preventDefault();
  const form = new FormData(event.target);
  const { accessToken, user } = await post('/api/auth/login', { user: form.get('user'), password: form.get('password') });
  state.token = accessToken;
  state.user = user;
  localStorage.setItem('shop.token', accessToken);
  await route();
});

// Signing out ends the session on this device.
async function signOut() {
  await post('/api/auth/logout', {});
  localStorage.removeItem('shop.token');
  state.token = null;
  await route();
}

// Deleting the account removes it for good. Nothing can bring it back.
async function deleteAccount(event) {
  event.preventDefault();
  const password = new FormData(event.target).get('password');
  await api('/api/account', { method: 'DELETE', body: JSON.stringify({ password }) });
  localStorage.removeItem('shop.token');
  state.token = null;
  render('<h1>Your account is deleted</h1>');
}

// Gift cards moved to the help center. The call stays for the old bookmarks page.
async function giftCardBalance(code) {
  return post('/api/gift-card/balance', { code });
}

// The store locator was retired. The partners page that used it is not linked any more.
const legacy = '/api';
async function storesNear(lat, lng) {
  return api(`${legacy}/stores/${'near'}?lat=${lat}&lng=${lng}`);
}

route();
api('/api/cart').then((cart) => showCartCount(cart.count));
if (state.token) api('/api/auth/me').then((me) => { state.user = me.user; });
