const at = (id) => document.getElementById(id);
const view = at('view');
let host = '';

const node = (tag, fields, ...children) => {
  const made = Object.assign(document.createElement(tag), fields);
  made.append(...children.filter(Boolean));
  return made;
};

async function call(path, data) {
  const answer = await fetch(path, data && { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) });
  const reply = await answer.json();
  if (!answer.ok) throw new Error(reply.message);
  return reply;
}

function show(title, home, ...children) {
  at('title').textContent = title;
  at('back').hidden = home;
  at('foot').hidden = false;
  view.replaceChildren(...children.filter(Boolean));
  view.scrollTop = 0;
}
const failed = (again) => (error) => show('Help', again === topics, node('p', { className: 'problem', textContent: error.message || 'This did not load.' }), node('button', { type: 'button', textContent: 'Try again', onclick: again }));

function topics() {
  show('How can we help?', true, node('p', { className: 'soft', textContent: 'Loading' }));
  call('/v1/topics').then(({ topics: rows }) => {
    show('How can we help?', true, node('ul', {}, ...rows.map((row) =>
      node('li', {}, node('button', { type: 'button', onclick: () => article(row.slug) }, node('strong', { textContent: row.title }), node('span', { textContent: row.about }))))));
  }).catch(failed(topics));
}

function article(slug) {
  call(`/v1/articles/${slug}`).then(({ title, text, link }) => {
    show('Help', false, node('h2', { textContent: title }), ...text.split('\n\n').map((part) => node('p', { textContent: part })),
      link && host && node('p', {}, node('a', { href: host + link.path, target: '_blank', rel: 'noreferrer', textContent: link.label })));
  }).catch(failed(() => article(slug)));
}

function write() {
  const note = node('p', { className: 'problem', role: 'alert', hidden: true });
  const send = node('button', { className: 'main', textContent: 'Send' });
  const form = node('form', {},
    node('label', {}, 'Your email', node('input', { name: 'email', type: 'email', required: true, autocomplete: 'email' })),
    node('label', {}, 'What happened?', node('textarea', { name: 'text', rows: 6, required: true })),
    note, send);
  form.onsubmit = (event) => {
    event.preventDefault();
    send.disabled = true;
    call('/v1/messages', Object.fromEntries(new FormData(form))).then(
      ({ ticket, answersIn }) => show('Thank you', false, node('p', { textContent: `Your message has the number ${ticket}. We answer within ${answersIn}.` })),
      (error) => { note.textContent = error.message; note.hidden = false; send.disabled = false; },
    );
  };
  show('Write to us', false, form);
  at('foot').hidden = true;
  form.elements.email.focus();
}

at('back').onclick = topics;
at('write').onclick = write;
const close = () => parent.postMessage({ type: 'help.close' }, host || '*');
at('close').onclick = close;
addEventListener('keydown', (event) => event.key === 'Escape' && close());
addEventListener('message', ({ source, origin, data }) => {
  if (source !== parent || data.type !== 'help.open') return;
  host = origin;
  document.documentElement.dataset.theme = data.theme;
});
parent.postMessage({ type: 'help.ready' }, '*');
topics();
