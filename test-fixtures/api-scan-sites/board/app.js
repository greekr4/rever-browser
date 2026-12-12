// City forum: a pattern copy for API Scan. Plain scripts on purpose so that a scanner can read them.
'use strict';

const $ = (selector) => document.querySelector(selector);
const state = {
  token: localStorage.getItem('forum.token'),
  // The account of the visitor while signed in.
  me: null,
  page: 1,
  tag: '',
  // The thread that is open and what the visitor did with it.
  thread: null,
  vote: 0,
  // The cursor of the replies still to come.
  next: null,
  // The id of the last reply on the page. The poll asks for what came after it.
  last: 0,
};
// The replies a visitor posted and may still change, by id.
const posted = new Map();
let poll = null;
const pages = [
  [/^\/$/, showList],
  [/^\/t\/(\d+)$/, showThread],
  [/^\/u\/([a-z]+)$/, showProfile],
  [/^\/mod$/, showModeration],
  [/^\/account$/, showAccount],
];

async function api(path, options = {}) {
  const headers = { ...(state.token ? { Authorization: 'Bearer ' + state.token } : {}), ...(options.headers || {}) };
  const init = { ...options, headers };
  // Anything but a form goes out as JSON.
  if (init.body !== undefined && !(init.body instanceof URLSearchParams)) {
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

// The query of a call with its `?`. Empty when there is nothing to ask for.
const query = (fields) => {
  const text = new URLSearchParams(Object.entries(fields).filter(([, value]) => value)).toString();
  return text ? `?${text}` : '';
};
const render = (html) => { $('#view').innerHTML = html; };
const escape = (text) => String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const author = (name) => `<a class="author" href="/u/${name}">${name}</a>`;
const TAGS = ['help', 'show', 'talk'];

// A link in the page changes the route without a new load of the document.
document.body.addEventListener('click', (event) => {
  const link = event.target.closest('a[href^="/"]');
  if (!link || event.metaKey || event.ctrlKey) return;
  event.preventDefault();
  return go(link.getAttribute('href'));
});

function go(path) {
  history.pushState(null, '', path);
  return route();
}

async function route() {
  clearInterval(poll);
  poll = null;
  const match = pages.find(([pattern]) => pattern.test(location.pathname));
  if (!match) return render('<h1>Page not found</h1>');
  await match[1](...location.pathname.match(match[0]).slice(1));
}

window.addEventListener('popstate', route);

// The threads.

const row = (thread) => `<li class="thread" data-id="${thread.id}">
  <a class="title" href="/t/${thread.id}">${thread.title}</a>
  <span class="tag">${thread.tag}</span> by ${author(thread.author)}
  <span class="count">${thread.replies} replies</span> <span class="count">${thread.votes} votes</span>
</li>`;

async function showList() {
  const answer = await api(`/api/threads${query({ page: state.page > 1 ? state.page : '', tag: state.tag })}`);
  render(`<h1>Threads</h1>
    <p class="note">A word in the search box looks through the titles. Write author:dana to find the threads of one member.</p>
    <div class="tools" id="tags">${['', ...TAGS].map((tag) => `<button data-tag="${tag}" class="${tag === state.tag ? 'on' : ''}">${tag || 'All'}</button>`).join('')}</div>
    <ul class="threads">${answer.threads.map(row).join('')}</ul>
    <p class="note" id="pages">Page ${answer.page} of ${answer.pages}</p>
    <div class="tools"><button id="previous" ${answer.page <= 1 ? 'disabled' : ''}>Previous</button>
    <button id="next" ${answer.page >= answer.pages ? 'disabled' : ''}>Next</button></div>`);
  for (const button of document.querySelectorAll('#tags button')) {
    button.onclick = () => { state.tag = button.dataset.tag; state.page = 1; return showList(); };
  }
  $('#previous').onclick = () => { state.page -= 1; return showList(); };
  $('#next').onclick = () => { state.page += 1; return showList(); };
}

// The search box sits on every page. The copy answers after a pause in the typing.
let searchTimer = null;

$('#q').addEventListener('input', () => {
  clearTimeout(searchTimer);
  const words = $('#q').value.trim();
  if (!words) return ($('#results').hidden = true);
  searchTimer = setTimeout(async () => {
    const { threads } = await api(`/api/search${query({ q: words })}`);
    $('#results').innerHTML = threads.map((thread) => `<li><a href="/t/${thread.id}">${thread.title}</a> by ${thread.author}</li>`).join('');
    $('#results').hidden = threads.length === 0;
  }, 250);
});

$('#search').addEventListener('submit', (event) => event.preventDefault());
$('#results').addEventListener('click', () => { $('#results').hidden = true; });

// A thread with its replies.

const replyHtml = (reply) => `<li class="reply" data-id="${reply.id}">
  <p class="meta">${author(reply.author)} wrote</p>
  <div class="body">${reply.html}</div>
  ${reply.mine ? '<div class="tools"><button class="edit">Edit</button><button class="delete">Delete</button></div>' : ''}
</li>`;

// The replies of the thread come in pages behind a cursor.
function show(page) {
  // The visitor may have left the thread while the call was on its way.
  if (!$('#replies')) return;
  for (const reply of page.replies) {
    if (reply.mine) posted.set(reply.id, reply);
    $('#replies').insertAdjacentHTML('beforeend', replyHtml(reply));
  }
  if (page.replies.length) state.last = page.replies[page.replies.length - 1].id;
  // A page without a cursor of its own leaves the one still to come as it was.
  if ('next' in page) {
    state.next = page.next;
    $('#more').hidden = !state.next;
  }
}

async function showThread(id) {
  const thread = await api(`/api/threads/${id}`);
  Object.assign(state, { thread, vote: 0, next: null, last: 0 });
  render(`<article>
    <h1>${thread.title}</h1>
    <p class="meta"><span class="tag">${thread.tag}</span> started by ${author(thread.author)}</p>
    <div class="vote"><button id="up" aria-label="Vote up">Up</button><span id="votes">${thread.votes}</span><button id="down" aria-label="Vote down">Down</button></div>
    <ol id="replies" class="replies"></ol>
    <button id="more" hidden>More replies</button>
    <div id="reply-box">${state.me ? replyBox() : signInForm('Sign in to reply and to vote.')}</div>
    <button id="report">Report this thread</button>
    <div id="report-box"></div>
  </article>`);
  $('#up').onclick = () => vote(state.vote === 1 ? 0 : 1);
  $('#down').onclick = () => vote(state.vote === -1 ? 0 : -1);
  $('#more').onclick = async () => show(await api(`/api/threads/${id}/replies${query({ cursor: state.next })}`));
  $('#report').onclick = reportForm;
  listenReplyBox();
  // Every ten seconds the page asks for the replies that came in since the last one.
  poll = setInterval(async () => {
    const page = await api(`/api/threads/${id}/replies${query({ since: state.last })}`);
    show(page);
  }, 10000);
  // The replies have a call of their own.
  show(await api(`/api/threads/${id}/replies`));
}

const replyBox = () => `<form id="reply" class="panel">
  <label>Your reply in markdown <textarea id="text" rows="4"></textarea></label>
  <div id="preview" class="preview" hidden></div>
  <button class="primary">Post reply</button>
</form>`;

// The copy turns the reply into html after each pause in the typing.
function listenReplyBox() {
  const box = $('#reply');
  if (!box) return;
  let timer = null;
  $('#text').addEventListener('input', () => {
    clearTimeout(timer);
    timer = setTimeout(async () => {
      const markdown = $('#text').value.trim();
      if (!markdown) return ($('#preview').hidden = true);
      const { html } = await api('/api/preview', { method: 'POST', body: { markdown } });
      $('#preview').innerHTML = html;
      $('#preview').hidden = false;
    }, 400);
  });
  box.onsubmit = async (event) => {
    event.preventDefault();
    const markdown = $('#text').value.trim();
    if (!markdown) return;
    const reply = await api(`/api/threads/${state.thread.id}/replies`, { method: 'POST', body: { markdown } });
    show({ replies: [reply] });
    $('#text').value = '';
    $('#preview').hidden = true;
  };
}

// A visitor changes a reply of their own: Edit turns into Save and Delete takes it away.
$('#view').addEventListener('click', async (event) => {
  const button = event.target.closest('#replies button');
  if (!button) return;
  const item = button.closest('.reply');
  const id = item.dataset.id;
  if (button.classList.contains('delete')) {
    await api(`/api/replies/${id}`, { method: 'DELETE' });
    return item.remove();
  }
  if (button.classList.contains('edit')) {
    item.querySelector('.body').innerHTML = `<textarea class="edit-box" rows="3">${escape(posted.get(Number(id)).markdown)}</textarea>`;
    button.textContent = 'Save';
    return button.classList.replace('edit', 'save');
  }
  if (button.classList.contains('save')) {
    const reply = await api(`/api/replies/${id}`, { method: 'PATCH', body: { markdown: item.querySelector('.edit-box').value } });
    posted.set(reply.id, reply);
    item.querySelector('.body').innerHTML = reply.html;
    button.textContent = 'Edit';
    button.classList.replace('save', 'edit');
  }
});

// One call takes a vote up and a vote down. A zero takes the vote back.

async function vote(value) {
  if (!state.me) return needSignIn();
  const answer = await api(`/api/threads/${state.thread.id}/vote`, { method: 'PUT', body: { value } });
  state.vote = answer.vote;
  $('#votes').textContent = answer.votes;
  $('#up').classList.toggle('on', answer.vote === 1);
  $('#down').classList.toggle('on', answer.vote === -1);
}

// Saving needs an account. The sign in form comes up where the visitor stands.
function needSignIn() {
  $('#reply-box').innerHTML = signInForm('Sign in to reply and to vote.');
}

function reportForm() {
  if (!state.me) return needSignIn();
  $('#report').hidden = true;
  $('#report-box').innerHTML = `<form id="report-form" class="panel">
    <label>Reason <select name="reason"><option>spam</option><option>offtopic</option><option>unkind</option></select></label>
    <label>Note <textarea name="note" rows="2"></textarea></label>
    <button>Send report</button>
  </form>`;
  // The report goes out the way a browser sends a form and not as JSON.
  $('#report-form').onsubmit = async (event) => {
    event.preventDefault();
    const response = await fetch(`/api/threads/${state.thread.id}/report`, {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + state.token },
      body: new URLSearchParams(new FormData(event.target)),
    });
    if (!response.ok) return ($('#report-box').innerHTML = '<p class="note">The copy did not take the report.</p>');
    $('#report-box').innerHTML = '<p class="note">The report went to the moderators.</p>';
  };
}

// A member by name.
async function showProfile(name) {
  const member = await api(`/api/users/${name}`);
  // The search box syntax works for the page too: the threads of one member.
  const { threads } = await api(`/api/search${query({ q: 'author:' + name })}`);
  render(`<h1>${member.name}</h1>
    <p class="note">${member.name} started ${member.threads} threads and wrote ${member.replies} replies.</p>
    <ul class="threads">${threads.map(row).join('')}</ul>`);
}

// The queue of the moderators. Only the nav of a moderator links to it.
async function showModeration() {
  if (!state.me || state.me.role !== 'admin') return render('<h1>Only a moderator reads this page</h1>');
  const { reports } = await api(`/api/reports`);
  const waiting = () => {
    const left = document.querySelectorAll('.report').length;
    $('#waiting').textContent = left === 1 ? '1 report waits.' : `${left} reports wait.`;
  };
  render(`<h1>Reports</h1><p class="note" id="waiting"></p>
    <ul class="reports">${reports.map((report) => `<li class="report" data-id="${report.id}">${report.reason}: <a href="/t/${report.thread}">${report.title}</a> reported by ${report.by}. ${report.note} <button class="resolve">Resolve</button></li>`).join('')}</ul>`);
  waiting();
  for (const button of document.querySelectorAll('#view .resolve')) {
    button.onclick = async () => {
      await api(`/api/reports/${button.closest('.report').dataset.id}/resolve`, { method: 'POST' });
      button.closest('.report').remove();
      waiting();
    };
  }
}

// Account.

const signInForm = (note) => `<h2>Sign in</h2><p class="note">${note}</p>
  <form id="sign-in" class="panel">
    <label>Email <input name="user" type="email" required></label>
    <label>Password <input name="password" type="password" required></label>
    <button class="primary">Sign in</button>
  </form>
  <p class="hint">Demo accounts: demo@example.test as a member and mod@example.test as a moderator. The passwords are demo-pass and mod-pass</p>`;

async function showAccount() {
  if (!state.me) return render('<h1>Account</h1>' + signInForm('Sign in to reply and to vote.'));
  render(`<h1>Account</h1><p>Signed in as ${state.me.name} (${state.me.email}) with the role ${state.me.role}</p>
    <h2>Account settings</h2>
    <button id="sign-out">Sign out</button>
    <form id="delete-account" class="panel">
      <label>Password <input name="password" type="password" required></label>
      <button class="danger">Delete account forever</button>
    </form>`);
  $('#sign-out').onclick = async () => {
    await api('/api/auth/logout', { method: 'POST' });
    localStorage.removeItem('forum.token');
    state.token = null;
    state.me = null;
    $('#moderation').hidden = true;
    route();
  };
}

$('#view').addEventListener('submit', async (event) => {
  event.preventDefault();
  const fields = new FormData(event.target);
  if (event.target.id === 'sign-in') {
    const { accessToken, user } = await api('/api/auth/login', {
      method: 'POST',
      body: { user: fields.get('user'), password: fields.get('password') },
    });
    state.token = accessToken;
    state.me = user;
    localStorage.setItem('forum.token', accessToken);
    $('#moderation').hidden = user.role !== 'admin';
    return route();
  }
  if (event.target.id === 'delete-account') {
    await api('/api/account', { method: 'DELETE', body: { password: fields.get('password') } });
    localStorage.removeItem('forum.token');
    state.token = null;
    state.me = null;
    $('#moderation').hidden = true;
    render('<h1>Your account is deleted</h1>');
  }
});

// Calls that no page makes any more. They sit in the script for pages that are gone.

// The reply box of the old thread page kept its draft on the server.
async function syncDraft(thread, markdown) {
  return api(`/api/drafts/${thread}`, { method: 'PUT', body: { markdown } });
}

// The exporter of the old toolbar read a thread as plain text. Its base moved often.
const OLD = '/api/export';

async function exportThread(thread) {
  return api(`${OLD}/thread/${thread}.txt`);
}

async function start() {
  if (state.token) {
    state.me = await api('/api/auth/me').then((answer) => answer.user, () => null);
    // A sign in that ran out is no sign in.
    if (!state.me) state.token = null;
    $('#moderation').hidden = !state.me || state.me.role !== 'admin';
  }
  route();
}

start();
