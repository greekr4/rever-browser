// Every page is a chunk of its own. It registers under its route as soon as it runs.
const slots = new Map();

function slot(route) {
  if (!slots.has(route)) {
    let done;
    const page = new Promise((resolve) => { done = resolve; });
    slots.set(route, { page, done });
  }
  return slots.get(route);
}

const register = ([route, open]) => slot(route).done(open);
const early = window.__NEXT_P || [];
window.__NEXT_P = { push: register };
early.forEach(register);

const manifest = new Promise((done) => {
  if (self.__BUILD_MANIFEST) done(self.__BUILD_MANIFEST);
  else self.__BUILD_MANIFEST_CB = () => done(self.__BUILD_MANIFEST);
});

const scripts = new Map();
function script(file) {
  const src = `/_next/${file}`;
  if (document.querySelector(`script[src="${src}"]`) && !scripts.has(src)) return null;
  if (!scripts.has(src)) {
    scripts.set(src, new Promise((done, fail) => {
      const tag = document.createElement('script');
      tag.src = src;
      tag.onload = done;
      tag.onerror = () => {
        scripts.delete(src);
        tag.remove();
        fail(new Error(`Failed to load script: ${src}`));
      };
      document.body.appendChild(tag);
    }));
  }
  return scripts.get(src);
}

/** The module of a page whose script is already in the document. */
export const registered = (route) => slot(route).page.then((open) => open());

export async function loadPage(route) {
  await Promise.all((await manifest)[route].map(script));
  return registered(route);
}

/** The route that takes a path and the values of its parameters. */
export async function matchRoute(path) {
  for (const route of (await manifest).sortedPages) {
    const names = [];
    const pattern = route.replace(/\[(\w+)\]/g, (_, name) => { names.push(name); return '([^/]+)'; });
    const found = path.match(new RegExp(`^${pattern}$`));
    if (found) {
      return { route, query: Object.fromEntries(names.map((name, i) => [name, decodeURIComponent(found[i + 1])])) };
    }
  }
  return null;
}
