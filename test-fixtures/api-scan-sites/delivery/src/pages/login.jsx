import { useEffect, useState } from 'preact/hooks';
import { signIn } from '../services/orders.js';
import { session } from '../state/session.js';
import { go } from '../lib/router.js';
import { useTitle } from '../lib/hooks.js';
import { Trouble } from '../components/bits.jsx';
import { Food } from '../components/food.jsx';

export default function Login({ query }) {
  useTitle('Log in');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (session.get()) go('/orders', { replace: true }); }, []);
  const enter = async (event) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      session.set(await signIn(email.trim(), password));
      const next = query.get('next') || '';
      go(/^\/\w/.test(next) ? next : '/orders', { replace: true });
    } catch (refusal) {
      setError(refusal);
      setBusy(false);
    }
  };
  return (
    <main class="page login">
      <div class="picture"><Food art="dumplings" tone={0} /></div>
      <form class="stack" onSubmit={enter}>
        <h1>Good to see you again</h1>
        <label>Email<input type="email" required autocomplete="username" value={email} onInput={(event) => setEmail(event.target.value)} /></label>
        <label>Password<input type="password" required autocomplete="current-password" value={password} onInput={(event) => setPassword(event.target.value)} /></label>
        {error && <Trouble error={error} />}
        <button class="main" disabled={busy}>Log in</button>
        <p class="demo">Look around with the demo account <b>demo@example.test</b> and the password <b>demo-pass</b></p>
      </form>
    </main>
  );
}
