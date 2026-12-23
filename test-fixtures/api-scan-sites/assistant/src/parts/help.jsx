import { useEffect, useRef, useState } from 'preact/hooks';
import { config } from '../lib/client.js';
import { theme } from '../lib/theme.js';
import { Icon } from './icons.jsx';

/** The round button and the frame of the help centre. The frame stays once it is there. */
export function Help() {
  const [state, setState] = useState('none');
  const look = theme.use();
  const frame = useRef(null);
  const ready = useRef(false);
  const tell = () => ready.current && frame.current.contentWindow.postMessage({ type: 'help.open', theme: look }, config.help);
  useEffect(() => {
    const hear = (event) => {
      if (event.origin !== config.help) return;
      if (event.data.type === 'help.ready') {
        ready.current = true;
        tell();
      }
      if (event.data.type === 'help.close') setState('closed');
    };
    const key = (event) => event.key === 'Escape' && setState((old) => (old === 'open' ? 'closed' : old));
    addEventListener('message', hear);
    addEventListener('keydown', key);
    return () => {
      removeEventListener('message', hear);
      removeEventListener('keydown', key);
    };
  }, [look]);
  useEffect(() => { if (state === 'open') tell(); }, [state, look]);
  const open = state === 'open';
  return (
    <div class="help">
      {state !== 'none' && <iframe ref={frame} title="Help" src={`${config.help}/`} hidden={!open} />}
      <button type="button" aria-label={open ? 'Close help' : 'Help'} aria-expanded={open} onClick={() => setState(open ? 'closed' : 'open')}>
        {open ? <Icon name="close" /> : <svg viewBox="0 0 20 20" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" aria-hidden="true"><path d="M7.2 7.3a2.8 2.8 0 1 1 4.2 2.5c-.9.5-1.4 1-1.4 2M10 15h.01" /></svg>}
      </button>
    </div>
  );
}
