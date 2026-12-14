// City map: a pattern copy for API Scan. Plain scripts on purpose so that a scanner can read them.
'use strict';

const MAP = '/api';
const $ = (selector) => document.querySelector(selector);
const state = { token: localStorage.getItem('map.token'), range: '7d' };
// The query of a call with its `?`. Empty when there is nothing to ask for.
const query = (fields) => {
  const text = new URLSearchParams(Object.entries(fields).filter(([, value]) => value)).toString();
  return text ? `?${text}` : '';
};
const pages = [[/^\/$/, showMap], [/^\/account$/, showAccount]];

async function api(path, options = {}) {
  const headers = { ...(state.token ? { Authorization: 'Bearer ' + state.token } : {}), ...(options.headers || {}) };
  const init = { ...options, headers };
  if (init.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(init.body);
  }
  const response = await fetch(path, init);
  // A file comes back as it is.
  if (options.raw) return response;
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
}

async function route() {
  const match = pages.find(([pattern]) => pattern.test(location.pathname));
  if (!match) return render('<h1>Page not found</h1>');
  await match[1]();
}

window.addEventListener('popstate', route);

// The map is a grid of tiles. The style names the pattern of a tile and the page
// fills its three holes for every tile it shows.
const map = { z: 3, x: 3, y: 2, cols: 4, rows: 3 };
let style = null;
let placeTimer = null;
const seen = new Set();

async function showMap() {
  style = await api('/api/map/style');
  await api('/api/map/sprites');
  render(`<div id="map" class="map" aria-label="Map"></div>
    <div class="tools">
      <button id="west">West</button><button id="east">East</button>
      <button id="north">North</button><button id="south">South</button>
      <button id="zoom-in">Zoom in</button><button id="zoom-out">Zoom out</button>
    </div>
    <p id="middle" class="note"></p>
    <div class="layers" id="layers"></div>
    <p id="nearby" class="nearby"></p>
    <section class="dashboard">
      <div>
        <h2>Visits</h2>
        <div class="tools" id="ranges"></div>
        <div class="chart" id="chart"></div>
        <form id="filters">
          <label>Metric <select name="metric"><option>visits</option><option>orders</option><option>errors</option></select></label>
          <fieldset><legend>Regions</legend>
            <label><input type="checkbox" name="region" value="north" checked> North</label>
            <label><input type="checkbox" name="region" value="center" checked> Center</label>
            <label><input type="checkbox" name="region" value="south" checked> South</label>
          </fieldset>
          <button>Apply filters</button> <button type="button" id="export">Export CSV</button>
        </form>
        <table id="rows"></table>
      </div>
      <div><h2>Live</h2><p class="note">The browser keeps a stream open for the live number.</p>
        <p id="live-value" class="note">Waiting for the first event.</p></div>
    </section>`);
  for (const [id, move] of [['west', [-1, 0]], ['east', [1, 0]], ['north', [0, -1]], ['south', [0, 1]]]) {
    document.getElementById(id).onclick = () => pan(...move);
  }
  $('#zoom-in').onclick = () => zoom(1);
  $('#zoom-out').onclick = () => zoom(-1);
  await draw();
  await showLayers();
  for (const range of ['24h', '7d', '30d']) {
    const button = document.createElement('button');
    button.textContent = range;
    button.dataset.range = range;
    button.onclick = () => showSeries(range);
    $('#ranges').appendChild(button);
  }
  $('#filters').onsubmit = async (event) => {
    event.preventDefault();
    const form = new FormData(event.target);
    // The filters ride along in a nested object.
    const regions = [...document.querySelectorAll('#filters input:checked')].map((box) => box.value);
    const { rows } = await api('/api/stats/query', {
      method: 'POST',
      body: { metric: form.get('metric'), range: state.range, filters: { regions } },
    });
    $('#rows').innerHTML = rows.map((row) => `<tr><td>${row.region}</td><td>${row.metric}</td><td>${row.value}</td></tr>`).join('');
  };
  $('#export').onclick = exportCsv;
  await showSeries(state.range);
  openLive();
}

// Every tile the map shows is one call. Its path is the zoom and two coordinates.
async function draw() {
  const grid = $('#map');
  grid.innerHTML = '';
  const side = 2 ** map.z;
  for (let row = 0; row < map.rows; row += 1) {
    for (let column = 0; column < map.cols; column += 1) {
      const x = map.x + column;
      const y = map.y + row;
      if (x >= side || y >= side) continue;
      const tile = document.createElement('span');
      tile.className = 'tile';
      tile.textContent = `${map.z}/${x}/${y}`;
      tile.style.background = `hsl(${(x * 37 + y * 61 + map.z * 11) % 360} 45% 70%)`;
      grid.appendChild(tile);
      if (seen.has(tile.textContent)) continue;
      seen.add(tile.textContent);
      await api(style.tiles.replace('{z}', map.z).replace('{x}', x).replace('{y}', y), { raw: true });
    }
  }
  $('#middle').textContent = `The map is at zoom ${map.z} and shows tile ${map.z}/${map.x}/${map.y} in its corner.`;
  // After the map moves the places near its middle come after a pause.
  clearTimeout(placeTimer);
  placeTimer = setTimeout(loadPlaces, 300);
}

// The map stays inside its zoom level. A level with fewer tiles than the grid has
// shows what it has from its corner.
const inside = (at, span, side) => Math.min(Math.max(at, 0), Math.max(side - span, 0));

function pan(columns, rows) {
  const side = 2 ** map.z;
  map.x = inside(map.x + columns, map.cols, side);
  map.y = inside(map.y + rows, map.rows, side);
  return draw();
}

function zoom(step) {
  const z = Math.min(Math.max(map.z + step, 0), style.zooms - 1);
  if (z === map.z) return;
  const scale = 2 ** (z - map.z);
  map.x = Math.floor(map.x * scale);
  map.y = Math.floor(map.y * scale);
  map.z = z;
  return draw();
}

// A tile step is 0.01 degrees from the corner of the city. Four decimals place a point.
const pointOf = () => ({
  lat: Number((38.7 + map.y * 0.01).toFixed(4)),
  lng: Number((-9.2 + map.x * 0.01).toFixed(4)),
});

// The places around the middle of the map.
async function loadPlaces() {
  const { lat, lng } = pointOf();
  const { places } = await api(`/api/places/near${query({ lat, lng, radius: '2500' })}`);
  $('#nearby').innerHTML = places.length
    ? `Near the middle:<ul>${places.map((place) => `<li>${place.name}</li>`).join('')}</ul>`
    : 'Nothing is near the middle of the map.';
}

async function showLayers() {
  const { layers } = await api('/api/layers');
  $('#layers').innerHTML = '';
  for (const layer of layers) {
    const button = document.createElement('button');
    button.textContent = layer.name;
    button.classList.toggle('on', layer.on);
    button.onclick = async () => {
      await api(`/api/layers/${layer.id}`, { method: 'PUT', body: { on: !layer.on } });
      return showLayers();
    };
    $('#layers').appendChild(button);
  }
}

async function showSeries(range) {
  state.range = range;
  for (const button of document.querySelectorAll('#ranges button')) button.classList.toggle('on', button.dataset.range === range);
  const { points } = await api(`/api/stats/series${query({ range })}`);
  $('#chart').innerHTML = points.map(([, value]) => `<span style="height: ${value * 2}%"></span>`).join('');
}

// The answer is a file. The browser saves it under the name of the page.
async function exportCsv() {
  const response = await api(`/api/stats/export.csv${query({ range: state.range })}`, { raw: true });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(await response.blob());
  link.download = 'visits.csv';
  document.body.appendChild(link);
  link.click();
  link.remove();
}

// The live number comes as a stream. The browser opens it again on its own when the
// copy ends it.
function openLive() {
  if (typeof EventSource === 'undefined') return;
  const stream = new EventSource('/api/stats/live');
  stream.addEventListener('visits', (event) => {
    $('#live-value').textContent = `${JSON.parse(event.data).value} visits in the last minute`;
  });
}

// A place by name after each pause in the typing.
let timer = null;

$('#q').addEventListener('input', () => {
  clearTimeout(timer);
  const text = $('#q').value.trim();
  if (text.length < 2) return ($('#found').hidden = true);
  timer = setTimeout(async () => {
    const { results } = await api(`/api/geocode${query({ q: text })}`);
    $('#found').innerHTML = results.map((place) => `<li data-lat="${place.lat}" data-lng="${place.lng}">${place.name} at ${place.lat} and ${place.lng}</li>`).join('');
    $('#found').hidden = results.length === 0;
  }, 250);
});

// Enter in the place box asks for the text that is already there. It does not leave the page.
$('#where').addEventListener('submit', (event) => event.preventDefault());

// A click in the list moves the map to the place. That brings its tiles and the places around it.
$('#found').addEventListener('click', (event) => {
  const item = event.target.closest('li');
  if (!item) return;
  const side = 2 ** map.z;
  map.x = inside(Math.round((Number(item.dataset.lng) + 9.2) / 0.01), map.cols, side);
  map.y = inside(Math.round((Number(item.dataset.lat) - 38.7) / 0.01), map.rows, side);
  $('#found').hidden = true;
  return draw();
});

// Account.
const signInForm = (note) => `<h1>Sign in</h1><p>${note}</p>
  <form id="sign-in" class="panel">
    <label>Email <input name="user" type="email" required></label>
    <label>Password <input name="password" type="password" required></label>
    <button class="primary">Sign in</button>
  </form>
  <p class="hint">Demo account: demo@example.test with the password demo-pass</p>`;

async function showAccount() {
  if (!state.token) return render(signInForm('Sign in to save your maps.'));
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
    localStorage.removeItem('map.token');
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
    localStorage.setItem('map.token', accessToken);
    return route();
  }
  if (event.target.id === 'delete-account') {
    await api('/api/account', { method: 'DELETE', body: { password: fields.get('password') } });
    localStorage.removeItem('map.token');
    state.token = null;
    render('<h1>Your account is deleted</h1>');
  }
});

// Calls that no page makes any more. They sit in the script for pages that are gone.

// The report button left the map. The call stays for the survey of the next release.
async function reportPlace(lat, lng, note) {
  return api('/api/map/feedback', { method: 'POST', body: { lat, lng, note } });
}

// The relief layer moved to a tool that is not linked any more.
async function elevation(z, x, y) {
  return api(`${MAP}/elevation/${z}/${x}/${y}.png`);
}

if (state.token) api('/api/auth/me').catch(() => {});
route();
