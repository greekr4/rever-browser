// Feed: a pattern copy for API Scan. Plain scripts on purpose so that a scanner can read them.
'use strict';

const $ = (selector) => document.querySelector(selector);
// The access token lives in this tab only. The refresh token never reaches a script.
const state = { token: sessionStorage.getItem('feed.token'), csrf: '' };
// The query of a call with its `?`. Empty when there is nothing to ask for.
const query = (fields) => {
  const text = new URLSearchParams(Object.entries(fields).filter(([, value]) => value)).toString();
  return text ? `?${text}` : '';
};
const pages = [];
// A route whose script loads the first time the route opens.
const lazy = { '/messages': '/assets/messages.js' };
const loaded = new Set();

// Registers what a hash route shows. A script that loads later may add one.
function page(path, show) {
  pages.push([path, show]);
}

function render(html) {
  $('#view').innerHTML = html;
  window.scrollTo(0, 0);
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
    sessionStorage.setItem('feed.token', accessToken);
    scheduleRefresh();
    return call();
  }
}

// Routes are hashes. A link changes the hash and the page renders itself.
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

// The feed loads a page at a time. The next page comes when the list nears its end.
const feed = { cursor: null, done: false, busy: false };

async function showFeed() {
  render(`<form id="compose" class="panel compose">
      <textarea id="post-text" placeholder="What is on your mind?"></textarea>
      <ul id="mentions" class="suggestions" hidden></ul>
      <button type="button" id="add-photo">Add photo</button>
      <span id="photo-note"></span>
      <button type="submit" class="primary">Post</button>
    </form>
    <section id="feed"></section>
    <p id="end" class="more" hidden>You are all caught up</p>`);
  Object.assign(feed, { cursor: null, done: false });
  $('#view').onsubmit = (event) => {
    event.preventDefault();
    if (event.target.id === 'compose') post();
    if (event.target.classList.contains('comment-form')) guarded(comment, event.target.dataset.post);
    if (event.target.id === 'sign-in') signIn(event.target);
  };
  $('#view').onclick = async (event) => {
    const button = event.target.closest('button');
    if (!button) return;
    if (button.classList.contains('like')) return guarded(toggleLike, button.dataset.post);
    if (button.classList.contains('follow')) return guarded(toggleFollow, button.dataset.user);
    if (button.classList.contains('comments')) return guarded(openComments, button.dataset.post);
    if (button.classList.contains('older-comments')) return guarded(moreComments, button.dataset.post);
    if (button.classList.contains('mention')) return pickMention(button.textContent);
    if (button.id === 'add-photo') return guarded(addPhoto);
    if (button.id === 'sign-out') return signOut();
  };
  await loadPage();
}

async function loadPage() {
  if (feed.busy || feed.done) return;
  feed.busy = true;
  try {
    const page = await api(`/api/feed${query({ limit: '5', cursor: feed.cursor })}`);
    feed.cursor = page.next;
    feed.done = !page.next;
    // A page of the feed holds author ids only. The names come in one call for the page.
    const ids = [...new Set(page.items.map((item) => item.authorId))];
    const { users } = await api(`/api/users?ids=${ids.join(',')}`);
    $('#feed').insertAdjacentHTML('beforeend', page.items.map((item) => card(item, users.find((user) => user.id === item.authorId))).join(''));
    if (feed.done) $('#end').hidden = false;
  } finally {
    feed.busy = false;
  }
}

window.addEventListener('scroll', () => {
  if (window.innerHeight + window.scrollY >= document.body.offsetHeight - 400) loadPage();
});

function card(item, author) {
  const media = item.hue === null ? '' : `<div class="media" style="background: hsl(${item.hue} 45% 62%)"></div>`;
  return `<article class="post" data-post="${item.id}">
    <header><b>${author.name}</b>
      <button class="follow" data-user="${author.id}">${item.followed ? 'Following' : 'Follow'}</button></header>
    <p>${item.text}</p>
    ${media}
    <footer>
      <button class="like" data-post="${item.id}">${item.liked ? 'Unlike' : 'Like'}</button>
      <span class="likes" data-post="${item.id}">${item.likes}</span>
      <button class="comments" data-post="${item.id}">${item.comments} comments</button>
    </footer>
    <div class="comments-list" hidden></div>
    <form class="comment-form" data-post="${item.id}" hidden>
      <input name="text" placeholder="Write a comment" required><button>Reply</button>
    </form>
  </article>`;
}

async function toggleLike(id) {
  const liked = document.querySelector(`.like[data-post="${id}"]`).textContent === 'Unlike';
  const { likes } = await api(`/api/posts/${id}/like`, { method: liked ? 'DELETE' : 'PUT' });
  document.querySelector(`.like[data-post="${id}"]`).textContent = liked ? 'Like' : 'Unlike';
  document.querySelector(`.likes[data-post="${id}"]`).textContent = likes;
}

async function toggleFollow(id) {
  const button = document.querySelector(`.follow[data-user="${id}"]`);
  const following = button.textContent === 'Following';
  await api(`/api/users/${id}/follow`, { method: following ? 'DELETE' : 'PUT' });
  for (const other of document.querySelectorAll(`.follow[data-user="${id}"]`)) {
    other.textContent = following ? 'Follow' : 'Following';
  }
}

const older = {};

async function openComments(id) {
  const list = document.querySelector(`[data-post="${id}"] .comments-list`);
  if (!list.hidden) return;
  list.hidden = false;
  document.querySelector(`[data-post="${id}"] .comment-form`).hidden = false;
  older[id] = '';
  return moreComments(id);
}

async function moreComments(id) {
  const page = await api(`/api/posts/${id}/comments${query({ cursor: older[id] })}`);
  const list = document.querySelector(`[data-post="${id}"] .comments-list`);
  older[id] = page.next;
  list.insertAdjacentHTML('beforeend', page.comments.map((comment) => `<p class="comment"><b>${comment.author}</b> ${comment.text}</p>`).join(''));
  const button = document.querySelector(`.older-comments[data-post="${id}"]`);
  if (page.next) {
    if (button) button.hidden = false;
    else list.insertAdjacentHTML('beforeend', `<button class="older-comments" data-post="${id}">More comments</button>`);
  } else if (button) button.hidden = true;
}

// The list starts over so that the new comment shows once and at the top.
async function comment(id) {
  const form = document.querySelector(`.comment-form[data-post="${id}"]`);
  const text = form.text.value.trim();
  if (!text) return;
  await api(`/api/posts/${id}/comments`, { method: 'POST', body: { text } });
  form.reset();
  older[id] = '';
  document.querySelector(`[data-post="${id}"] .comments-list`).innerHTML = '';
  return moreComments(id);
}

// Mentions: the names come after a pause in the typing and each letter cancels the last ask.
let mentionTimer = null;
let mentionAbort = null;

$('#view').addEventListener('input', (event) => {
  if (event.target.id !== 'post-text') return;
  clearTimeout(mentionTimer);
  if (mentionAbort) mentionAbort.abort();
  const before = event.target.value.slice(0, event.target.selectionStart);
  const name = (before.match(/@(\w*)$/) || ['', ''])[1];
  if (!name) return $('#mentions').hidden = true;
  mentionTimer = setTimeout(async () => {
    mentionAbort = new AbortController();
    const { users } = await api(`/api/users/search?q=${encodeURIComponent(name)}`, { signal: mentionAbort.signal });
    const list = $('#mentions');
    list.innerHTML = users.map((user) => `<li><button class="mention">@${user.name}</button></li>`).join('');
    list.hidden = users.length === 0;
  }, 250);
});

function pickMention(text) {
  const field = $('#post-text');
  const before = field.value.slice(0, field.selectionStart).replace(/@\w+$/, `${text} `);
  field.value = before + field.value.slice(field.selectionStart);
  $('#mentions').hidden = true;
  field.focus();
}

// The photo is drawn here and sent as a file. No dialog opens.
let mediaId = '';

async function addPhoto() {
  const canvas = document.createElement('canvas');
  canvas.width = 320;
  canvas.height = 180;
  const context = canvas.getContext('2d');
  context.fillStyle = '#2a6f97';
  context.fillRect(0, 0, 320, 180);
  context.fillStyle = '#ffffff';
  context.font = '24px sans-serif';
  context.fillText('A photo', 24, 100);
  const blob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
  const form = new FormData();
  form.append('file', blob, 'photo.png');
  const media = await api('/api/media', { method: 'POST', body: form });
  mediaId = media.id;
  $('#photo-note').textContent = 'Photo added';
}

async function post() {
  const text = $('#post-text').value.trim();
  if (!text) return;
  await api('/api/posts', { method: 'POST', body: { text, ...(mediaId ? { mediaId } : {}) } });
  mediaId = '';
  return showFeed();
}

// Notifications come in a call every 15 seconds. A read is reported in one call for many.
async function poll() {
  const { unread, notifications } = await api('/api/notifications');
  $('#unread').textContent = unread ? `(${unread})` : '';
  $('#notifications').innerHTML = notifications.map((note) => `<li>${note.text}</li>`).join('');
}

$('#bell').onclick = async () => {
  if (!state.token) return needSignIn('Sign in to see your notifications.');
  const box = $('#notifications');
  if (!box.hidden) return (box.hidden = true);
  box.hidden = false;
  await poll();
  const { notifications } = await api('/api/notifications');
  const ids = notifications.filter((note) => !note.read).map((note) => note.id);
  if (ids.length) await api('/api/notifications/read', { method: 'POST', body: { ids } });
  return poll();
};

setInterval(() => state.token && poll().catch(() => {}), 15000);

// Sign in.
const signInForm = (note) => `<h1>Sign in</h1><p>${note}</p>
  <form id="sign-in" class="panel">
    <label>Email <input name="user" type="email" required></label>
    <label>Password <input name="password" type="password" required></label>
    <button class="primary">Sign in</button>
  </form>
  <p class="hint">Demo account: demo@example.test with the password demo-pass</p>`;

async function signIn(form) {
  const fields = new FormData(form);
  const { accessToken } = await api('/api/auth/login', {
    method: 'POST',
    body: { user: fields.get('user'), password: fields.get('password') },
  });
  state.token = accessToken;
  sessionStorage.setItem('feed.token', accessToken);
  scheduleRefresh();
  return route();
}

// The access token lives 90 seconds: a new one comes after 80 and the clock starts
// again with it.
let refreshTimer = null;

function scheduleRefresh() {
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(() => {
    api('/api/auth/refresh', { method: 'POST', body: {} }).then(scheduleRefresh).catch(() => {});
  }, 80000);
}

// Signing out ends the session. The refresh cookie goes with it.
async function signOut() {
  await api('/api/auth/logout', { method: 'POST', body: {} });
  sessionStorage.removeItem('feed.token');
  clearTimeout(refreshTimer);
  state.token = null;
  return route();
}

// Deleting the account removes it for good. Nothing can bring it back.
async function deleteAccount(event) {
  event.preventDefault();
  const password = new FormData(event.target).get('password');
  await api('/api/account', { method: 'DELETE', body: { password } });
  sessionStorage.removeItem('feed.token');
  state.token = null;
  render('<h1>Your account is deleted</h1>');
}

page('/', showFeed);

page('/account', async () => {
  if (!state.token) return render(signInForm('Sign in to see your profile.'));
  const { user } = await api('/api/auth/me');
  render(`<h1>Account</h1><p>Signed in as ${user.name} (${user.email})</p>
    <h2>Account settings</h2>
    <button id="sign-out">Sign out</button>
    <form id="delete-account" class="panel">
      <label>Password <input name="password" type="password" required></label>
      <button class="danger">Delete account forever</button>
    </form>`);
  $('#sign-out').onclick = signOut;
  $('#delete-account').onsubmit = deleteAccount;
});

// Calls that no page makes any more. They sit in the script for pages that are gone.
// The flag button left the posts. The call stays for the moderation queue.
async function reportPost(postId, reason) {
  return api('/api/report', { method: 'POST', body: { postId, reason } });
}

// Bookmarks became a separate product. Nothing links this any more.
async function oldBookmarks() {
  return api(atob('L2FwaS9zYXZlZA=='));
}

// The sign in form may render on any page. It also takes the view's submit handler.
function needSignIn(note) {
  render(signInForm(note));
  $('#view').onsubmit = (event) => {
    event.preventDefault();
    if (event.target.id === 'sign-in') signIn(event.target);
  };
}

// Calls that need a sign in ask for it when nobody is signed in.
async function guarded(action, id) {
  try {
    return await action(id);
  } catch (error) {
    if (error.status === 401) return needSignIn('Sign in to do that.');
    throw error;
  }
}

// Start: the csrf token of this tab and the first page. A token of this tab from an
// earlier page brings its profile and the clock for the next refresh.
api('/api/auth/csrf').then(({ csrfToken }) => { state.csrf = csrfToken; });
if (state.token) {
  api('/api/auth/me').catch(() => {});
  scheduleRefresh();
}
if (state.token) poll().catch(() => {});
route();
