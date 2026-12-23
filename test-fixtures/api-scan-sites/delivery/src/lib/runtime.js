let settings = null;

// The same bundle runs in every town. Where the services live comes with the page load.
export async function loadRuntime() {
  const answer = await fetch('/config/runtime.json', { cache: 'no-store' });
  if (!answer.ok) throw new Error('The settings did not load.');
  settings = await answer.json();
}
export const runtime = () => settings;
export const enabled = (flag) => settings.flags[flag] === true;
