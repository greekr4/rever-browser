// Video: a pattern copy for API Scan. Plain scripts on purpose so that a scanner can read them.
'use strict';

const API = '/api/videos';
const $ = (selector) => document.querySelector(selector);
const state = { token: localStorage.getItem('video.token') };
// The query of a call with its `?`. Empty when there is nothing to ask for.
const query = (fields) => {
  const text = new URLSearchParams(Object.entries(fields).filter(([, value]) => value)).toString();
  return text ? `?${text}` : '';
};
const clock = (seconds) => `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { 'Content-Type': 'application/json', ...(state.token ? { Authorization: 'Bearer ' + state.token } : {}), ...(options.headers || {}) },
  });
  const body = response.status === 204 ? null : await response.json();
  if (!response.ok) {
    const error = new Error((body && body.error) || 'request failed');
    error.status = response.status;
    throw error;
  }
  return body;
}

const post = (path, body) => api(path, { method: 'POST', body: JSON.stringify(body) });

// Pages of the copy. A link pushes a path and a page renders itself.
const pages = [
  [/^\/$/, showHome],
  [/^\/watch\/(v\d+)$/, showWatch],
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

function card(video) {
  return `<a class="card" href="/watch/${video.id}">
    <span class="thumb" style="background: hsl(${video.hue} 45% 50%)"><b>${clock(video.seconds)}</b></span>
    <b>${video.title}</b><span>${video.channel}</span><span>${video.views} views</span>
  </a>`;
}

// Home: a grid of videos. The next page comes when the grid nears its end.
const home = { cursor: null, done: false, busy: false };

async function showHome() {
  render('<h1>Videos</h1><section id="grid" class="grid"></section><p id="end" class="more" hidden>No more videos</p>');
  Object.assign(home, { cursor: null, done: false });
  await loadHome();
}

async function loadHome() {
  if (home.busy || home.done) return;
  home.busy = true;
  try {
    const page = await api(`${API}${query({ limit: '6', cursor: home.cursor })}`);
    home.cursor = page.next;
    home.done = !page.next;
    $('#grid').insertAdjacentHTML('beforeend', page.videos.map(card).join(''));
    if (home.done) $('#end').hidden = false;
  } finally {
    home.busy = false;
  }
}

window.addEventListener('scroll', () => {
  if (window.innerHeight + window.scrollY >= document.body.offsetHeight - 400) loadHome();
});

// Search waits for a pause in the typing. Submitting asks at once.
let searchTimer = null;
let searchAbort = null;

$('#q').addEventListener('input', () => {
  clearTimeout(searchTimer);
  if (searchAbort) searchAbort.abort();
  const text = $('#q').value.trim();
  if (text.length < 2) return $('#suggestions').hidden = true;
  searchTimer = setTimeout(() => {
    searchAbort = new AbortController();
    const live = (call) => call.catch((error) => { if (error.name !== 'AbortError') throw error; });
    live(showSuggestions(text, searchAbort.signal));
    live(runSearch(text, searchAbort.signal));
  }, 250);
});

$('#search').addEventListener('submit', (event) => {
  event.preventDefault();
  clearTimeout(searchTimer);
  const text = $('#q').value.trim();
  if (text) return runSearch(text);
});

async function showSuggestions(text, signal) {
  const { titles } = await api(`/api/search/suggest?q=${encodeURIComponent(text)}`, { signal });
  $('#suggestions').innerHTML = titles.map((title) => `<li>${title}</li>`).join('');
  $('#suggestions').hidden = titles.length === 0;
}

const search = { text: '', cursor: null };

async function runSearch(text, signal) {
  const page = await api(`/api/search${query({ q: text })}`, { signal });
  search.text = text;
  search.cursor = page.next;
  render(`<h1>Results for "${text}"</h1><section id="grid" class="grid">${page.videos.map(card).join('')}</section>
    <button id="more-results" class="more" ${search.cursor ? '' : 'hidden'}>More results</button>`);
  $('#more-results').onclick = async () => {
    const page = await api(`/api/search${query({ q: search.text, cursor: search.cursor })}`);
    search.cursor = page.next;
    $('#grid').insertAdjacentHTML('beforeend', page.videos.map(card).join(''));
    $('#more-results').hidden = !search.cursor;
  };
}

// The watch page.
const comments = { cursor: null };
const related = { cursor: null };
// The player: where the video is and its two clocks.
let position = 0;
let ticker = null;
let heartbeat = null;

async function showWatch(id) {
  const video = await api(`${API}/${id}`);
  comments.cursor = null;
  related.cursor = null;
  position = Number(video.resumed) || 0;
  render(`<div class="watch">
      <div class="player">
        <span class="screen"></span>
        <div class="track"><div id="bar"></div></div>
        <button id="play" class="primary">Play</button><button id="captions-on">Captions</button><span id="clock">${clock(position)} / ${clock(video.seconds)}</span>
        <p id="captions"></p>
      </div>
      <aside class="upnext"><h2>Up next</h2><div id="related"></div><button id="more-related" class="more" hidden>More videos</button></aside>
    </div>
    <h1>${video.title}</h1>
    <p>${video.channel} <button id="subscribe">${video.subscribed ? 'Subscribed' : 'Subscribe'}</button></p>
    <p>${video.views} views <button id="like">${video.liked ? 'Unlike' : 'Like'}</button> <span id="likes">${video.likes}</span></p>
    <section class="reviews">
      <h2>Comments</h2><button id="comments">Show comments</button>
      <div id="comment-list"></div><button id="more-comments" class="more" hidden>More comments</button>
      ${state.token ? '<form id="comment-form" class="panel"><label>Your comment <textarea name="text" required></textarea></label><button>Post comment</button></form>' : '<p><a href="/account">Sign in</a> to write a comment.</p>'}
    </section>`);
  $('#play').onclick = () => (ticker ? stop() : play(id, video.seconds));
  $('#captions-on').onclick = () => showCaptions(id);
  $('#like').onclick = () => guarded(toggleLike, id);
  $('#subscribe').onclick = () => guarded(toggleSubscribe, video.channelId);
  $('#comments').onclick = () => {
    $('#comments').hidden = true;
    return moreComments(id);
  };
  $('#more-comments').onclick = () => moreComments(id);
  $('#more-related').onclick = () => loadRelated(id);
  await loadRelated(id);
}

async function loadRelated(id) {
  const page = await api(`${API}/${id}/related${query({ cursor: related.cursor })}`);
  related.cursor = page.next;
  $('#related').insertAdjacentHTML('beforeend', page.videos.map(card).join(''));
  $('#more-related').hidden = !related.cursor;
}

async function toggleLike(id) {
  const liked = $('#like').textContent === 'Unlike';
  const { likes } = await api(`${API}/${id}/like`, { method: liked ? 'DELETE' : 'PUT' });
  $('#like').textContent = liked ? 'Like' : 'Unlike';
  $('#likes').textContent = likes;
}

async function toggleSubscribe(channel) {
  const on = $('#subscribe').textContent === 'Subscribed';
  await api(`/api/subscriptions/${channel}`, { method: on ? 'DELETE' : 'PUT' });
  $('#subscribe').textContent = on ? 'Subscribe' : 'Subscribed';
}

async function moreComments(id) {
  const page = await api(`${API}/${id}/comments${query({ cursor: comments.cursor })}`);
  comments.cursor = page.next;
  $('#comment-list').insertAdjacentHTML('beforeend', page.comments.map((comment) => `<p class="review"><b>${comment.author}</b> ${comment.text}</p>`).join(''));
  $('#more-comments').hidden = !comments.cursor;
}

// Calls that need a sign in ask for it where the viewer stands.
async function guarded(action, id) {
  try {
    return await action(id);
  } catch (error) {
    if (error.status === 401) return render(signInForm('Sign in to do that.'));
  }
}

$('#view').addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = new FormData(event.target);
  if (event.target.id === 'sign-in') {
    const { accessToken } = await post('/api/auth/login', { user: form.get('user'), password: form.get('password') });
    state.token = accessToken;
    localStorage.setItem('video.token', accessToken);
    return route();
  }
  if (event.target.id === 'comment-form') {
    const id = location.pathname.split('/').pop();
    await post(`${API}/${id}/comments`, { text: form.get('text') });
    event.target.reset();
    comments.cursor = null;
    $('#comment-list').innerHTML = '';
    return moreComments(id);
  }
  if (event.target.id === 'delete-account') {
    await api('/api/account', { method: 'DELETE', body: JSON.stringify({ password: form.get('password') }) });
    localStorage.removeItem('video.token');
    state.token = null;
    return render('<h1>Your account is deleted</h1>');
  }
});

// The player. The links of a stream carry an expiry and a signature over the path and
// the expiry. The key is public on purpose: the signature is a 32 bit FNV-1a hash.
const LINK_KEY = 'video-link-signing-key-2026';

function sign(path, expires) {
  let hash = 0x811c9dc5;
  for (const char of `${LINK_KEY}|${path}|${expires}`) {
    hash ^= char.charCodeAt(0);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, '0');
}

function signedLink(path) {
  const expires = Math.floor(Date.now() / 1000) + 600;
  return `${path}?expires=${expires}&sig=${sign(path, expires)}`;
}

const textOf = async (url) => (await fetch(url)).text();

async function play(id, seconds) {
  // The player follows the chain: the master names a playlist and the playlist names the segments.
  const master = await textOf(signedLink(`/api/stream/${id}/master.m3u8`));
  const playlist = master.split('\n').find((line) => line.startsWith('/api/'));
  const media = await textOf(playlist);
  const segments = media.split('\n').filter((line) => line.startsWith('/api/'));
  $('#play').textContent = 'Stop';
  // One segment of four seconds comes in each second the video plays.
  ticker = setInterval(async () => {
    if (position / 4 >= segments.length) {
      // The last report says where the video ended.
      post(`${API}/${id}/progress`, { position }).catch(() => {});
      return stop();
    }
    await fetch(segments[position / 4]);
    position += 4;
    $('#bar').style.width = `${(position / seconds) * 100}%`;
    $('#clock').textContent = `${clock(position)} / ${clock(seconds)}`;
  }, 1000);
  // Where the viewer is gets reported every five seconds while the video plays.
  heartbeat = setInterval(() => post(`${API}/${id}/progress`, { position }).catch(() => {}), 5000);
}

function stop() {
  clearInterval(ticker);
  clearInterval(heartbeat);
  ticker = heartbeat = null;
  const playing = $('#play');
  if (playing) playing.textContent = 'Play';
}

async function showCaptions(id) {
  const track = await textOf(`${API}/${id}/captions/en`);
  const lines = track.split('\n').filter((line) => line.trim() && !line.startsWith('WEBVTT') && !line.includes('-->'));
  $('#captions').textContent = lines.slice(0, 2).join(' ');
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
  if (!state.token) return render(signInForm('Sign in to see where you stopped.'));
  const [me, { videos }] = await Promise.all([api('/api/auth/me'), api('/api/me/history')]);
  render(`<h1>Account</h1><p>Signed in as ${me.user.name} (${me.user.email})</p>
    <h2>Watch history</h2>
    <ul>${videos.map((video) => `<li>${video.title} stopped at ${clock(Number(video.position))}</li>`).join('')}</ul>
    <h2>Account settings</h2>
    <button id="sign-out">Sign out</button>
    <form id="delete-account" class="panel">
      <label>Password <input name="password" type="password" required></label>
      <button class="danger">Delete account forever</button>
    </form>`);
  $('#sign-out').onclick = async () => {
    await post('/api/auth/logout', {});
    localStorage.removeItem('video.token');
    state.token = null;
    route();
  };
}

// Calls that no page makes any more. They sit in the script for pages that are gone.

async function makerStats(id) {
  return api(`${API}/${id}/stats`);
}

const base = '/api';
async function trending() {
  return api(`${base}/trending`);
}

// The flag button left the watch page. The call stays for the moderation queue.
async function flagVideo(videoId, reason) {
  return post('/api/report', { videoId, reason });
}

if (state.token) api('/api/auth/me').catch(() => {});
route();
