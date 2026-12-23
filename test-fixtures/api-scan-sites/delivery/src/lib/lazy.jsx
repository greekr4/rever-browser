import { useEffect, useState } from 'preact/hooks';
import { Trouble } from '../components/bits.jsx';

/** A component whose script loads when it is first needed. */
export function lazy(load) {
  let View = null;
  return function Lazy(props) {
    const [ready, setReady] = useState(View !== null);
    const [error, setError] = useState(null);
    useEffect(() => {
      if (!ready) load().then((module) => { View = module.default; setReady(true); }, () => setError({ message: 'This part of the page did not load.' }));
    }, []);
    if (error) return <div class="page"><Trouble error={error} retry={() => location.reload()} /></div>;
    return ready ? <View {...props} /> : <div class="page" aria-busy="true" />;
  };
}
