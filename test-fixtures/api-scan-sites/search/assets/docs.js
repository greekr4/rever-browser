// The docs. The route loads this script the first time #/docs opens.
'use strict';

page('/docs', async () => {
  const { versions, current } = await api('/api/docs/versions');
  render(`<h1>Docs</h1><label>Version <select id="version">${versions.map((version) => `<option ${version === current ? 'selected' : ''}>${version}</option>`).join('')}</select></label>
    <input id="docs-q" placeholder="Search the docs" aria-label="Search the docs">
    <div class="docs"><aside id="toc"></aside><div><section id="page"></section><ol id="hits" class="results"></ol></div></div>`);
  await showToc(current);
  $('#version').onchange = () => {
    $('#hits').innerHTML = '';
    return showToc($('#version').value);
  };
  let timer = null;
  $('#docs-q').addEventListener('input', () => {
    clearTimeout(timer);
    const text = $('#docs-q').value.trim();
    timer = setTimeout(() => searchDocs(text), 250);
  });
});

async function showToc(version) {
  const { pages } = await api(`/api/docs/${version}/toc`);
  $('#toc').innerHTML = `<ul>${pages.map((page) => `<li><a href="#" class="toc-link" data-path="${page.path}">${page.title}</a></li>`).join('')}</ul>`;
  for (const link of document.querySelectorAll('.toc-link')) {
    link.onclick = (event) => {
      event.preventDefault();
      openPage(version, event.target.dataset.path);
    };
  }
}

// The docs search is a POST: the filters ride along in a nested object.
async function searchDocs(text) {
  const version = $('#version').value;
  const { hits } = await api(`/api/docs/${version}/search`, {
    method: 'POST',
    body: { query: text, filters: { lang: 'en', tags: [] } },
  });
  $('#hits').innerHTML = hits.map((hit) => `<li><a href="#" class="hit-link" data-path="${hit.path}">${hit.title}</a><p>${hit.excerpt}</p></li>`).join('');
  for (const link of document.querySelectorAll('.hit-link')) {
    link.onclick = (event) => {
      event.preventDefault();
      openPage(version, event.target.dataset.path);
    };
  }
}

async function openPage(version, path) {
  const page = await api(`/api/docs/${version}/page?path=${encodeURIComponent(path)}`);
  $('#page').innerHTML = `<article><h2>${page.title}</h2>${page.html}<p>Was this helpful? <button class="yes">Yes</button> <button class="no">No</button></p></article>`;
  $('.yes').onclick = () => api('/api/docs/feedback', { method: 'POST', body: { page: path, helpful: true } });
  $('.no').onclick = () => api('/api/docs/feedback', { method: 'POST', body: { page: path, helpful: false } });
}
