import { get } from '../lib/client.js';

const style = `
:host { position: fixed; inset: 0 0 0 auto; z-index: 30; width: min(400px, 100vw); background: var(--sheet); color: var(--ink); border-left: 1px solid var(--line); box-shadow: -18px 0 50px rgb(8 24 20 / .16); display: flex; flex-direction: column; font: inherit; }
* { box-sizing: border-box; margin: 0; }
button { font: inherit; color: inherit; cursor: pointer; border: 0; background: none; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
header { display: flex; align-items: center; justify-content: space-between; padding: 18px 16px 12px 22px; }
h2 { font-size: 20px; font-weight: 600; }
.close { width: 34px; height: 34px; border-radius: 50%; display: grid; place-items: center; color: var(--soft); }
.close:hover { background: var(--tint); }
.kinds { display: flex; flex-wrap: wrap; gap: 6px; padding: 0 20px 16px; border-bottom: 1px solid var(--line); }
.kinds button { padding: 5px 12px; border-radius: 99px; border: 1px solid var(--line); font-size: 14px; }
.kinds button[aria-pressed=true] { background: var(--accent); color: var(--on-accent); border-color: var(--accent); }
ul { list-style: none; padding: 8px 12px 24px; overflow-y: auto; flex: 1; }
li button { width: 100%; text-align: left; padding: 11px 12px; border-radius: 10px; display: block; }
li button:hover { background: var(--tint); }
strong { display: block; font-weight: 600; }
small { color: var(--soft); font-size: 14px; }
.say { padding: 22px; color: var(--soft); }
.say button { color: var(--accent); text-decoration: underline; padding: 0; }
`;

const make = (tag, fields, ...children) => {
  const node = Object.assign(document.createElement(tag), fields);
  node.append(...children);
  return node;
};

class PromptLibrary extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({ mode: 'open' });
    this.kinds = make('div', { className: 'kinds' });
    this.list = make('ul', {});
    const close = make('button', { type: 'button', className: 'close', ariaLabel: 'Close the library', onclick: () => this.leave() });
    close.innerHTML = '<svg viewBox="0 0 20 20" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><path d="M5 5l10 10M15 5L5 15"/></svg>';
    this.shadowRoot.append(make('style', { textContent: style }), make('header', {}, make('h2', { textContent: 'Prompt library' }), close), this.kinds, this.list);
    this.key = (event) => event.key === 'Escape' && this.leave();
  }

  connectedCallback() {
    this.setAttribute('role', 'dialog');
    this.setAttribute('aria-label', 'Prompt library');
    addEventListener('keydown', this.key);
    this.show();
    this.shadowRoot.querySelector('.close').focus();
  }

  disconnectedCallback() {
    removeEventListener('keydown', this.key);
  }

  leave() {
    this.dispatchEvent(new CustomEvent('leave'));
  }

  say(text, again) {
    const line = make('li', { className: 'say' }, `${text} `);
    if (again) line.append(make('button', { type: 'button', textContent: 'Try again', onclick: again }));
    this.list.replaceChildren(line);
  }

  async show(category) {
    this.wanted = category;
    if (!this.list.childElementCount) this.say('Loading prompts');
    try {
      const { categories, prompts } = await get('/prompts', { category });
      if (this.wanted !== category) return;
      if (!this.kinds.childElementCount) {
        this.kinds.append(...['All', ...categories].map((name) => make('button', { type: 'button', textContent: name, onclick: () => this.show(name === 'All' ? undefined : name) })));
      }
      for (const button of this.kinds.children) button.setAttribute('aria-pressed', button.textContent === (category || 'All'));
      this.list.replaceChildren(...prompts.map(({ id, title, about }) =>
        make('li', {}, make('button', { type: 'button', onclick: () => this.pick(id) }, make('strong', { textContent: title }), make('small', { textContent: about })))));
      this.list.scrollTop = 0;
    } catch (error) {
      this.say(error.message, () => this.show(category));
    }
  }

  async pick(id) {
    try {
      const { text } = await get(`/prompts/${id}`);
      this.dispatchEvent(new CustomEvent('pick', { detail: text }));
    } catch (error) {
      this.say(error.message, () => this.show(this.wanted));
    }
  }
}

customElements.define('prompt-library', PromptLibrary);
