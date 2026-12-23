import { render } from 'preact';
import './styles/app.css';
import { App } from './app.jsx';
import { loadRuntime } from './lib/runtime.js';
import { restoreBasket } from './state/basket.js';

const root = document.getElementById('root');

async function start() {
  try {
    await loadRuntime();
  } catch {
    render(<main class="page lost"><h1>The kitchen door is stuck</h1><p>We could not load the page. Try again in a moment.</p><button type="button" class="main" onClick={start}>Try again</button></main>, root);
    return;
  }
  restoreBasket();
  render(<App />, root);
}
start();
