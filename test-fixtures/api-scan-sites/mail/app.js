// Mail: a pattern copy for API Scan. Plain scripts on purpose so that a scanner can read them.
'use strict';

const MAIL = '/api';
const $ = (selector) => document.querySelector(selector);
const state = { token: sessionStorage.getItem('mail.token'), sync: 0 };
// The query of a call with its `?`. Empty when there is nothing to ask for.
const query = (fields) => {
  const text = new URLSearchParams(Object.entries(fields).filter(([, value]) => value)).toString();
  return text ? `?${text}` : '';
};
const pages = [];

// Registers what a hash route shows.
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
  // A long poll that saw nothing answers 204 and the page asks again.
  const body = response.status === 204 ? null : await response.json();
  if (!response.ok) {
    const error = new Error((body && body.error) || 'request failed');
    error.status = response.status;
    throw error;
  }
  return body;
}

async function route() {
  if (!state.token) return showSignIn();
  const path = location.hash.slice(1) || '/';
  const match = pages.find(([pattern]) => pattern === path);
  if (!match) return render('<h1>Page not found</h1>');
  await match[1]();
}

window.addEventListener('hashchange', route);

// The mailbox.
const list = { cursor: null, done: false, busy: false };
const older = { cursor: null };
let live = false;
let presenceStream = null;

page('/', async () => {
  render(`<div class="bar">
      <button id="compose" class="primary">New message</button>
      <button id="unread">Mark as unread</button>
      <span id="note" class="note"></span>
    </div>
    <div class="mail">
      <section><div id="threads"></div><button id="older" class="more" hidden>Older</button></section>
      <section id="reading" class="reading"></section>
    </div>`);
  Object.assign(list, { cursor: null, done: false });
  $('#compose').onclick = openCompose;
  $('#unread').onclick = markUnread;
  $('#older').onclick = loadThreads;
  $('#threads').onclick = onThreads;
  await loadThreads();
  // One long poll and one stream serve the page for as long as it stays open.
  if (!live) {
    live = true;
    pollSync();
    openPresence();
  }
});

const row = (thread) => `<article class="thread ${thread.unread ? 'unread' : ''}" data-id="${thread.id}">
    <input type="checkbox" class="pick" value="${thread.id}" aria-label="Select ${thread.subject}">
    <button class="star" data-id="${thread.id}">${thread.starred ? 'Starred' : 'Star'}</button>
    <b>${thread.with}</b><span class="subject">${thread.subject}</span><span class="preview">${thread.preview}</span>
  </article>`;

async function loadThreads() {
  if (list.busy || list.done) return;
  list.busy = true;
  try {
    const page = await api(`/api/threads${query({ cursor: list.cursor })}`);
    list.cursor = page.next;
    list.done = !page.next;
    state.sync = page.sync;
    $('#threads').insertAdjacentHTML('beforeend', page.threads.map(row).join(''));
    $('#older').hidden = list.done;
  } finally {
    list.busy = false;
  }
}

async function onThreads(event) {
  const starButton = event.target.closest('.star');
  if (starButton) return toggleStar(Number(starButton.dataset.id));
  const thread = event.target.closest('.thread');
  if (thread && !event.target.classList.contains('pick')) return openThread(Number(thread.dataset.id));
}

const letter = (mail) => `<li class="${mail.mine ? 'mine' : ''}"><b>${mail.from}</b> ${mail.text}</li>`;

async function openThread(id) {
  const thread = await api(`/api/threads/${id}`);
  older.cursor = thread.next;
  $('#reading').innerHTML = `<h2>${thread.subject}</h2><p class="note">with ${thread.with}</p>
    <ol class="letters">${thread.messages.map(letter).join('')}</ol>
    <button id="older-letters" class="more" ${thread.next ? '' : 'hidden'}>Older messages</button>`;
  $('#older-letters').onclick = async () => {
    const page = await api(`/api/threads/${id}/messages${query({ cursor: older.cursor })}`);
    older.cursor = page.next;
    $('.letters').insertAdjacentHTML('beforeend', page.messages.map(letter).join(''));
    $('#older-letters').hidden = !older.cursor;
  };
  // Opening a thread reads it. The call carries an array so that more ids could go along.
  await api('/api/threads', { method: 'PATCH', body: { ids: [id], read: true } });
  const inList = document.querySelector(`.thread[data-id="${id}"]`);
  if (inList) inList.classList.remove('unread');
}

async function markUnread() {
  const ids = [...document.querySelectorAll('.pick:checked')].map((box) => Number(box.value));
  if (!ids.length) return;
  await api('/api/threads', { method: 'PATCH', body: { ids, read: false } });
  for (const box of document.querySelectorAll('.pick:checked')) {
    box.closest('.thread').classList.add('unread');
    box.checked = false;
  }
}

async function toggleStar(id) {
  const button = document.querySelector(`.star[data-id="${id}"]`);
  const starred = button.textContent === 'Starred';
  await api(`/api/threads/${id}/star`, { method: starred ? 'DELETE' : 'PUT' });
  button.textContent = starred ? 'Star' : 'Starred';
}

// New mail: the call waits on the server until something arrives. An empty answer means
// that nothing came in twenty seconds and the page asks again a second later.
async function pollSync() {
  // A signed out page stops asking. The next sign in starts the loop again.
  if (!state.token) return (live = false);
  try {
    const news = await api(`/api/sync?since=${state.sync}`);
    if (news) {
      state.sync = news.since;
      for (const change of news.changes) showChange(change);
    }
  } catch (error) {
    // The next round asks again.
  }
  setTimeout(pollSync, 1000);
}

function showChange(change) {
  const thread = document.querySelector(`.thread[data-id="${change.threadId}"]`);
  if (!thread) return;
  thread.classList.add('unread');
  thread.querySelector('.preview').textContent = change.text;
}

// Who is online and who types comes as a stream. The browser holds it open and opens it
// again on its own when the copy ends it.
function openPresence() {
  if (typeof EventSource === 'undefined') return;
  // A stream cannot carry a header so the token rides in the query.
  presenceStream = new EventSource(`/api/presence?access=${encodeURIComponent(state.token)}`);
  presenceStream.addEventListener('presence', (event) => {
    $('#online').textContent = `${JSON.parse(event.data).online.join(' and ')} online`;
  });
  presenceStream.addEventListener('typing', (event) => {
    const { user, thread } = JSON.parse(event.data);
    $('#note').textContent = `${user} writes in thread ${thread}`;
  });
}

// Compose. The draft saves itself after each pause in the typing.
const compose = { id: null, timer: null };

function openCompose() {
  compose.id = null;
  $('#reading').innerHTML = `<form id="write" class="write">
      <p class="note" id="draft-note"></p>
      <label>To <select name="to"><option value="u1">Mira Chen</option><option value="u2">Jonas Weber</option><option value="u3">Priya Nair</option></select></label>
      <label>Subject <input name="subject"></label>
      <label>Text <textarea name="text"></textarea></label>
      <button type="button" id="attach">Attach a file</button>
      <button type="submit" class="primary">Send</button>
    </form>`;
  $('#write').oninput = scheduleSave;
  $('#attach').onclick = attachFile;
  $('#write').onsubmit = (event) => {
    event.preventDefault();
    sendMail();
  };
}

const writing = () => ({ to: $('#write').to.value, subject: $('#write').subject.value, text: $('#write').text.value });

function scheduleSave() {
  clearTimeout(compose.timer);
  compose.timer = setTimeout(saveDraft, 800);
}

// The first save makes the draft. Each later save updates it.
async function saveDraft() {
  const body = writing();
  if (!compose.id) {
    const made = await api('/api/drafts', { method: 'POST', body });
    compose.id = made.id;
  } else {
    await api(`/api/drafts/${compose.id}`, { method: 'PATCH', body });
  }
  $('#draft-note').textContent = 'Draft saved';
}

// An attachment goes up in three steps: its name and size then its bytes then the link
// to the draft. The page writes a small file so that no dialog opens.
async function attachFile() {
  if (!compose.id) await saveDraft();
  const file = 'A small attachment for the mail copy.\n';
  const started = await api('/api/attachments', { method: 'POST', body: { name: 'notes.txt', size: file.length } });
  const sent = await fetch(started.upload, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/octet-stream', Authorization: 'Bearer ' + state.token },
    body: file,
  });
  if (!sent.ok) throw new Error('the bytes did not arrive');
  await api(`/api/drafts/${compose.id}/attachments`, { method: 'POST', body: { attachmentId: String(started.id) } });
  $('#draft-note').textContent = 'notes.txt attached';
}

// Sending cannot be undone.
async function sendMail() {
  if (!compose.id) await saveDraft();
  await api(`/api/drafts/${compose.id}/send`, { method: 'POST', body: writing() });
  $('#reading').innerHTML = '<h2>Sent</h2>';
}

// Account.
const signInForm = (note) => `<h1>Sign in</h1><p>${note}</p>
  <form id="sign-in" class="panel">
    <label>Email <input name="user" type="email" required></label>
    <label>Password <input name="password" type="password" required></label>
    <button class="primary">Sign in</button>
  </form>
  <p class="hint">Demo account: demo@example.test with the password demo-pass</p>`;

function showSignIn() {
  return render(signInForm('Sign in to read your mail.'));
}

page('/account', async () => {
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
    sessionStorage.removeItem('mail.token');
    state.token = null;
    if (presenceStream) presenceStream.close();
    location.hash = '#/';
    showSignIn();
  };
});

$('#view').addEventListener('submit', async (event) => {
  event.preventDefault();
  const fields = new FormData(event.target);
  if (event.target.id === 'sign-in') {
    const { accessToken } = await api('/api/auth/login', { method: 'POST', body: { user: fields.get('user'), password: fields.get('password') } });
    state.token = accessToken;
    sessionStorage.setItem('mail.token', accessToken);
    return route();
  }
  if (event.target.id === 'delete-account') {
    await api('/api/account', { method: 'DELETE', body: { password: fields.get('password') } });
    sessionStorage.removeItem('mail.token');
    state.token = null;
    render('<h1>Your account is deleted</h1>');
  }
});

// Calls that no page makes any more. They sit in the script for pages that are gone.

// The archive button moved into a menu that is gone. The call stays.
async function archiveThread(id) {
  return api(`/api/threads/${id}/archive`, { method: 'POST' });
}

// Labels became a setting that is not linked any more.
async function labels() {
  return api(`${MAIL}/labels`);
}

route();
