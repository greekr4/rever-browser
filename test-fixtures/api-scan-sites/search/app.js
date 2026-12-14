// Search: a pattern copy for API Scan. Plain scripts on purpose so that a scanner can read them.
'use strict';

const BASE = '/api';
const $ = (selector) => document.querySelector(selector);
const state = { token: localStorage.getItem('search.token'), query: '', page: 1, tab: 'web' };
// The query of a call with its `?`. Empty when there is nothing to ask for.
const query = (fields) => {
  const text = new URLSearchParams(Object.entries(fields).filter(([, value]) => value)).toString();
  return text ? `?${text}` : '';
};
const pages = [];
// A route whose script loads the first time the route opens.
const lazy = { '/docs': '/assets/docs.js' };
const loaded = new Set();

// Registers what a hash route shows. A script that loads later may add one.
function page(path, show) {
  pages.push([path, show]);
}

function render(html) {
  $('#view').innerHTML = html;
}

async function api(path, options = {}) {
  const headers = { ...(state.token ? { Authorization: 'Bearer ' + state.token } : {}), ...(options.headers || {}) };
  const init = { ...options, headers };
  if (init.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(init.body);
  }
  const response = await fetch(path, init);
  const body = response.status === 204 ? null : await response.json();
  if (!response.ok) {
    const error = new Error((body && body.error) || 'request failed');
    error.status = response.status;
    throw error;
  }
  return body;
}

async function route() {
  const path = location.hash.slice(1) || '/';
  if (lazy[path] && !loaded.has(path)) {
    await new Promise((resolve, reject) => {
      const script = document.createElement('script');
      script.src = lazy[path];
      script.onload = resolve;
      script.onerror = () => reject(new Error('could not load ' + lazy[path]));
      document.head.appendChild(script);
    });
    loaded.add(path);
  }
  const match = pages.find(([pattern]) => pattern === path);
  if (!match) return render('<h1>Page not found</h1>');
  await match[1]();
}

window.addEventListener('hashchange', route);

function go(path) {
  if (location.hash === path) return route();
  location.hash = path;
}

// The home page: a box for the query and the tabs over its results.
page('/', async () => {
  render(`<div class="tabs"><button class="tab" data-tab="web">Web</button><button class="tab" data-tab="images">Images</button></div>
    <div id="results"></div><p id="pager" class="pager"></p>`);
  $('.tabs').onclick = (event) => {
    if (!event.target.dataset.tab) return;
    state.tab = event.target.dataset.tab;
    state.page = 1;
    return state.tab === 'web' ? runSearch() : showImages();
  };
  if (state.query) return state.tab === 'web' ? runSearch() : showImages();
});

// Results come a page at a time by number. The server also names the neighbours
// in a Link header for a machine that reads headers.
async function runSearch() {
  const result = await api(`/api/search${query({ q: state.query, page: String(state.page), per_page: '10' })}`);
  markTab('web');
  const meant = result.corrected ? `<p class="note">Did you mean <a href="#" id="corrected">${result.corrected}</a>?</p>` : '';
  $('#results').innerHTML = `${meant}<ol class="results">${result.results.map((found) => `<li><a href="${found.url}" class="hit">${found.title}</a><p>${found.snippet}</p></li>`).join('')}</ol>`;
  $('#pager').innerHTML = `Page ${result.page} of ${result.pages}
    <button id="previous" ${result.page <= 1 ? 'disabled' : ''}>Previous</button>
    <button id="next" ${result.page >= result.pages ? 'disabled' : ''}>Next</button>`;
  $('#previous').onclick = () => turn(-1);
  $('#next').onclick = () => turn(1);
  if (result.corrected) {
    $('#corrected').onclick = (event) => {
      event.preventDefault();
      state.query = result.corrected;
      state.page = 1;
      return runSearch();
    };
  }
  // A click on a result is reported with a beacon. The page does not wait for an answer.
  for (const link of document.querySelectorAll('.hit')) {
    link.onclick = (event) => {
      event.preventDefault();
      navigator.sendBeacon('/api/beacon', JSON.stringify({ event: 'result', query: state.query }));
    };
  }
}

function turn(step) {
  state.page += step;
  return state.tab === 'web' ? runSearch() : showImages();
}

function markTab(name) {
  for (const tab of document.querySelectorAll('.tab')) tab.classList.toggle('on', tab.dataset.tab === name);
}

// The images of the other tab. An older call: it names itself with a header.
async function showImages() {
  const result = await api(`/api/images${query({ q: state.query, page: String(state.page) })}`, { headers: { 'X-Requested-With': 'XMLHttpRequest' } });
  markTab('images');
  $('#results').innerHTML = `<div class="shots">${result.images.map((shot) => `<span class="shot" style="background: hsl(${shot.hue} 45% 55%)" title="${shot.title}"></span>`).join('')}</div>`;
  $('#pager').innerHTML = `Page ${result.page} of ${result.pages}
    <button id="previous" ${result.page <= 1 ? 'disabled' : ''}>Previous</button>
    <button id="next" ${result.page >= result.pages ? 'disabled' : ''}>Next</button>`;
  $('#previous').onclick = () => turn(-1);
  $('#next').onclick = () => turn(1);
}

// The suggestions come as JSONP: a script tag asks for them and the answer is
// JavaScript that calls the function of the page.
function askSuggestions(text) {
  return new Promise((resolve) => {
    window.receiveSuggestions = resolve;
    const script = document.createElement('script');
    script.src = `/api/suggest?callback=receiveSuggestions&q=${encodeURIComponent(text)}`;
    script.onload = () => script.remove();
    document.head.appendChild(script);
  });
}

let timer = null;

$('#q').addEventListener('input', () => {
  clearTimeout(timer);
  const text = $('#q').value.trim();
  if (text.length < 2) return ($('#list').hidden = true);
  timer = setTimeout(async () => {
    const { suggestions } = await askSuggestions(text);
    $('#list').innerHTML = suggestions.map((title) => `<li>${title}</li>`).join('');
    $('#list').hidden = suggestions.length === 0;
  }, 250);
});

$('#search').addEventListener('submit', (event) => {
  event.preventDefault();
  state.query = $('#q').value.trim();
  state.page = 1;
  $('#list').hidden = true;
  // The route change alone brings the results of the new query.
  go('#/');
});

// A click in the list searches for it.
$('#list').addEventListener('click', (event) => {
  $('#q').value = event.target.textContent;
  $('#search').requestSubmit();
});

// The beacon goes out once more when the visitor leaves the page.
window.addEventListener('pagehide', () => navigator.sendBeacon('/api/beacon', JSON.stringify({ event: 'leave', query: state.query })));

// Account.
const signInForm = (note) => `<h1>Sign in</h1><p>${note}</p>
  <form id="sign-in" class="panel">
    <label>Email <input name="user" type="email" required></label>
    <label>Password <input name="password" type="password" required></label>
    <button class="primary">Sign in</button>
  </form>
  <p class="hint">Demo account: demo@example.test with the password demo-pass</p>`;

page('/account', async () => {
  if (!state.token) return render(signInForm('Sign in to keep your searches.'));
  const { user } = await api('/api/auth/me');
  render(`<h1>Account</h1><p>Signed in as ${user.name} (${user.email})</p>
    <h2>Account settings</h2>
    <button id="sign-out">Sign out</button>
    <form id="delete-account" class="panel">
      <label>Password <input name="password" type="password" required></label>
      <button class="danger">Delete account forever</button>
    </form>`);
  $('#sign-out').onclick = async () => {
    await api('/api/auth/logout', { method: 'POST' });
    localStorage.removeItem('search.token');
    state.token = null;
    go('#/account');
  };
});

$('#view').addEventListener('submit', async (event) => {
  event.preventDefault();
  const fields = new FormData(event.target);
  if (event.target.id === 'sign-in') {
    const { accessToken } = await api('/api/auth/login', { method: 'POST', body: { user: fields.get('user'), password: fields.get('password') } });
    state.token = accessToken;
    localStorage.setItem('search.token', accessToken);
    return route();
  }
  if (event.target.id === 'delete-account') {
    await api('/api/account', { method: 'DELETE', body: { password: fields.get('password') } });
    localStorage.removeItem('search.token');
    state.token = null;
    render('<h1>Your account is deleted</h1>');
  }
});

// Calls that no page makes any more. They sit in the script for pages that are gone.

// The box that took operators like title: is gone. The call stays for the API page.
async function operatorSearch(text) {
  return api(`${BASE}/search/operators?q=${encodeURIComponent(text)}`);
}

// What people search this hour came as JSONP like the suggestions.
function askTrends() {
  return new Promise((resolve) => {
    window.receiveTrends = resolve;
    const script = document.createElement('script');
    script.src = '/api/trends?callback=receiveTrends';
    script.onload = () => script.remove();
    document.head.appendChild(script);
  });
}

if (state.token) api('/api/auth/me').catch(() => {});
route();
