// Admin console: a pattern copy for API Scan. Plain scripts on purpose so that a scanner can read them.
'use strict';

const $ = (selector) => document.querySelector(selector);
// The access token lives in this tab only. The session never reaches a script.
const state = { token: sessionStorage.getItem('admin.token'), csrf: '' };
const pages = [];

// The query of a call with its `?`. Empty when there is nothing to ask for.
const query = (fields) => {
  const text = new URLSearchParams(Object.entries(fields).filter(([, value]) => value)).toString();
  return text ? `?${text}` : '';
};

// Registers what a hash route shows.
function page(path, show) {
  pages.push([path, show]);
}

function render(html) {
  $('#app').innerHTML = html;
}

async function api(path, options = {}) {
  const call = async () => {
    const headers = { 'X-CSRF-Token': state.csrf, ...(options.headers || {}) };
    if (state.token) headers.Authorization = 'Bearer ' + state.token;
    const init = { ...options, headers };
    if (init.body !== undefined && !(init.body instanceof FormData)) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(init.body);
    }
    const response = await fetch(path, init);
    // A file comes back as it is. A refusal still reads as an error.
    if (options.raw && response.ok) return response;
    const body = response.status === 204 ? null : await response.json();
    if (!response.ok) {
      const error = new Error((body && body.error) || 'request failed');
      error.status = response.status;
      throw error;
    }
    return body;
  };
  try {
    return await call();
  } catch (error) {
    // An access token lives 90 seconds. One refresh and one retry: then the error is real.
    if (error.status !== 401 || !state.token || options.retried || path === '/api/auth/refresh') throw error;
    const { accessToken } = await api('/api/auth/refresh', { method: 'POST', body: {}, retried: true });
    state.token = accessToken;
    sessionStorage.setItem('admin.token', accessToken);
    scheduleRefresh();
    return call();
  }
}

// The access token lives 90 seconds: a new one comes after 80 and the clock starts again.
let refreshTimer = null;

function scheduleRefresh() {
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(() => {
    api('/api/auth/refresh', { method: 'POST', body: {} }).then(scheduleRefresh).catch(() => {});
  }, 80000);
}

// Routes are hashes: #/users and #/orders and #/audit.
async function route() {
  if (!state.token) return showSignIn();
  const path = location.hash.slice(1) || '/users';
  const match = pages.find(([pattern]) => pattern === path);
  if (!match) return render(frame(path, '<h1>Page not found</h1>'));
  try {
    await match[1]();
  } catch (error) {
    if (error.status === 401) {
      clearTimeout(refreshTimer);
      state.token = null;
      sessionStorage.removeItem('admin.token');
      return showSignIn('The session ended. Sign in again.');
    }
    // A role gate: an editor reads the orders and nothing else of the console.
    if (error.status === 403) return frame(path, '<h1>Not allowed</h1><p>Only an admin sees this page.</p>');
    throw error;
  }
}

window.addEventListener('hashchange', route);

// The frame of every page: the pages on the left and the view on the right.
function frame(active, body) {
  const link = (path, label) => `<a href="#${path}" class="${path === active ? 'active' : ''}">${label}</a>`;
  render(`<nav>${link('/users', 'Users')}${link('/orders', 'Orders')}${link('/audit', 'Audit')}<button id="sign-out">Sign out</button></nav>
    <main>${body}</main>`);
  $('#sign-out').onclick = signOut;
}

// Sign in.
function showSignIn(note = '') {
  render(`<main><h1>Admin console</h1>${note ? `<p class="note">${note}</p>` : ''}
    <form id="sign-in" class="panel">
      <label>Email <input name="user" type="email" required></label>
      <label>Password <input name="password" type="password" required></label>
      <button class="primary">Sign in</button>
    </form>
    <p class="hint">Demo accounts: admin@example.test with admin-pass and editor@example.test with editor-pass</p></main>`);
  $('#sign-in').onsubmit = async (event) => {
    event.preventDefault();
    const fields = new FormData(event.target);
    const { accessToken, user } = await api('/api/auth/login', {
      method: 'POST',
      body: { user: fields.get('user'), password: fields.get('password') },
    });
    state.token = accessToken;
    state.user = user;
    sessionStorage.setItem('admin.token', accessToken);
    scheduleRefresh();
    route();
  };
}

// Signing out ends the session for good.
async function signOut() {
  await api('/api/auth/logout', { method: 'POST', body: {} });
  clearTimeout(refreshTimer);
  state.token = null;
  sessionStorage.removeItem('admin.token');
  showSignIn();
}

// Tables. Every page keeps what its last call asked for.
const views = {};

// Shows a table page: a search box and tools above and sort headers and a pager.
async function showTable(spec) {
  const table = (views[spec.route] = { q: '', sort: '', page: 1, ...spec });
  frame(table.route, `<h1>${table.title}</h1>
    <form class="bar" id="search"><input name="q" placeholder="Search" aria-label="Search" value="${table.q}"><button>Search</button></form>
    <div class="bar">${table.tools || ''}<span id="notice"></span></div>
    <div id="table"></div>`);
  $('#search').onsubmit = (event) => {
    event.preventDefault();
    table.q = event.target.q.value.trim();
    table.page = 1;
    return loadTable(table);
  };
  // Each pause in the typing asks again.
  let timer = null;
  $('#search').oninput = (event) => {
    const field = event.target;
    clearTimeout(timer);
    timer = setTimeout(() => {
      table.q = field.value.trim();
      table.page = 1;
      loadTable(table);
    }, 300);
  };
  await loadTable(table);
  if (table.wire) table.wire(table);
}

async function loadTable(table) {
  const data = await api(`${table.path}${query({ q: table.q, sort: table.sort, page: String(table.page), pageSize: '10' })}`);
  const rows = data.users || data.orders || [];
  const order = (column) => (table.sort === column ? ' (ascending)' : table.sort === '-' + column ? ' (descending)' : '');
  $('#table').innerHTML = `<table><thead><tr>${table.picks ? '<th><input type="checkbox" id="check-all" aria-label="Select every row"></th>' : ''}
      ${table.columns.map((column) => `<th><button class="sort" data-column="${column}">${column}${order(column)}</button></th>`).join('')}<th></th></tr></thead>
    <tbody>${rows.map((item) => `<tr data-id="${item.id}" data-name="${item.name || ''}" data-email="${item.email || ''}" data-role="${item.role || ''}">
      ${table.picks ? `<td><input type="checkbox" class="pick" value="${item.id}" aria-label="Select ${item.name}"></td>` : ''}
      ${table.columns.map((column) => `<td>${item[column]}</td>`).join('')}
      <td>${table.row ? table.row() : ''}</td></tr>`).join('')}</tbody></table>
    <p class="pager">Page ${data.page} of ${data.pages} with ${data.total} rows
      <button id="previous" ${data.page <= 1 ? 'disabled' : ''}>Previous</button>
      <button id="next" ${data.page >= data.pages ? 'disabled' : ''}>Next</button></p>`;
  for (const button of document.querySelectorAll('.sort')) {
    button.onclick = () => {
      table.sort = table.sort === button.dataset.column ? '-' + button.dataset.column : button.dataset.column;
      loadTable(table);
    };
  }
  $('#previous').onclick = () => {
    table.page -= 1;
    loadTable(table);
  };
  $('#next').onclick = () => {
    table.page += 1;
    loadTable(table);
  };
  if (table.picks) {
    $('#check-all').onchange = (event) => {
      for (const box of document.querySelectorAll('.pick')) box.checked = event.target.checked;
    };
  }
  if (table.rows) table.rows(table);
}

// The Users page: create and edit in a modal and delete after a second click and a bulk action.
page('/users', () =>
  showTable({
    route: '/users',
    path: '/api/admin/users',
    title: 'Users',
    columns: ['name', 'email', 'role', 'status'],
    picks: true,
    tools: `<button id="new">New user</button>
      <button id="import">Import CSV</button>
      <button id="export">Export CSV</button>
      <select id="action" aria-label="Bulk action">
        <option value="">Choose an action</option>
        <option value="disable">Disable</option>
        <option value="enable">Enable</option>
        <option value="delete">Delete</option>
      </select>
      <button id="apply">Apply to the selected rows</button>`,
    row: () => '<button class="edit">Edit</button> <button class="delete">Delete</button>',
    wire(table) {
      $('#new').onclick = () => openUser(null);
      $('#import').onclick = importCsv;
      $('#export').onclick = exportCsv;
      $('#apply').onclick = async () => {
        const ids = [...document.querySelectorAll('.pick:checked')].map((box) => Number(box.value));
        await api('/api/admin/users/bulk', { method: 'POST', body: { action: $('#action').value, ids } });
        await loadTable(table);
      };
    },
    rows(table) {
      for (const button of document.querySelectorAll('.edit')) button.onclick = () => openUser(button.closest('tr'));
      for (const button of document.querySelectorAll('.delete')) button.onclick = () => askDelete(button.closest('tr'), table);
    },
  }),
);

// A modal form. Its select box fills from a lookup call each time a modal opens.
async function openUser(row) {
  const user = row ? row.dataset : { name: '', email: '', role: 'viewer' };
  const { roles } = await api('/api/admin/roles');
  const overlay = document.createElement('div');
  overlay.className = 'overlay';
  overlay.innerHTML = `<form id="user-form" class="panel modal"><h2>${row ? 'Edit user' : 'New user'}</h2>
    <label>Name <input name="name" required value="${user.name}"></label>
    <label>Email <input name="email" type="email" required value="${user.email}"></label>
    <label>Role <select name="role">${roles.map((role) => `<option ${role === user.role ? 'selected' : ''}>${role}</option>`).join('')}</select></label>
    <button class="primary">Save</button> <button type="button" class="close">Cancel</button></form>`;
  document.body.appendChild(overlay);
  overlay.querySelector('.close').onclick = () => overlay.remove();
  overlay.querySelector('#user-form').onsubmit = async (event) => {
    event.preventDefault();
    const fields = new FormData(event.target);
    const body = { name: fields.get('name'), email: fields.get('email'), role: fields.get('role') };
    if (row) await api(`/api/admin/users/${row.dataset.id}`, { method: 'PATCH', body });
    else await api('/api/admin/users', { method: 'POST', body });
    overlay.remove();
    const table = views['/users'];
    table.page = 1;
    await loadTable(table);
  };
}

// A delete asks first. Yes is the second click.
function askDelete(row, table) {
  const cell = row.querySelector('td:last-child');
  cell.innerHTML = `Delete ${row.dataset.name}? <button class="yes">Yes</button> <button class="no">No</button>`;
  cell.querySelector('.no').onclick = () => loadTable(table);
  cell.querySelector('.yes').onclick = async () => {
    await api(`/api/admin/users/${row.dataset.id}`, { method: 'DELETE' });
    await loadTable(table);
  };
}

// The page writes a small CSV and sends it as a file. No dialog opens.
async function importCsv() {
  const csv = 'name,email\nOne Person,one@example.test\nTwo Person,two@example.test\n';
  const form = new FormData();
  form.append('file', new Blob([csv], { type: 'text/csv' }), 'new-users.csv');
  const { imported } = await api('/api/admin/users/import', { method: 'POST', body: form });
  const table = views['/users'];
  table.page = 1;
  await loadTable(table);
  $('#notice').textContent = `${imported} users imported`;
}

// The answer is a file. The browser saves it under the name of the page.
async function exportCsv() {
  const response = await api('/api/admin/users/export.csv', { raw: true });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(await response.blob());
  link.download = 'users.csv';
  document.body.appendChild(link);
  link.click();
  link.remove();
  $('#notice').textContent = 'users.csv saved';
}

// The Orders page. An editor may read it too.
page('/orders', () =>
  showTable({
    route: '/orders',
    path: '/api/admin/orders',
    title: 'Orders',
    columns: ['customer', 'total', 'status', 'date'],
  }),
);

// The Audit page. Admins only.
page('/audit', async () => {
  const { events } = await api('/api/admin/audit');
  frame('/audit', `<h1>Audit</h1>
    <table><thead><tr><th>id</th><th>at</th><th>actor</th><th>action</th><th>target</th></tr></thead>
    <tbody>${events.map((event) => `<tr><td>${event.id}</td><td>${event.at}</td><td>${event.actor}</td><td>${event.action}</td><td>${event.target}</td></tr>`).join('')}</tbody></table>`);
});

// Calls that no page makes any more. They sit in the script for pages that are gone.

// The reset button moved to the profile page. The call stays.
async function resetPassword(id) {
  return api(`/api/admin/users/${id}/reset-password`, { method: 'POST', body: {} });
}

// Settings became a screen that is not linked any more.
const admin = '/api/admin';
async function settings() {
  return api(`${admin}/settings`);
}

// Start: the csrf token of this tab and the first page. A token of this tab from an
// earlier page brings its profile and the clock for the next refresh.
api('/api/auth/csrf').then(({ csrfToken }) => { state.csrf = csrfToken; });
if (state.token) {
  api('/api/auth/me').then(({ user }) => { state.user = user; }).catch(() => {});
  scheduleRefresh();
}
route();
