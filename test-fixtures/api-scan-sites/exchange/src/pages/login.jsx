import { useState } from 'preact/hooks';
import { post, setSession } from '../lib/client.js';
import { go } from '../lib/router.js';

export default function Login() {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [problem, setProblem] = useState('');
  const [busy, setBusy] = useState(false);
  async function enter(event) {
    event.preventDefault();
    setBusy(true);
    setProblem('');
    try {
      setSession(await post('/session', { email: email.trim(), password }));
      const next = new URLSearchParams(location.search).get('next') || '/wallet';
      go(next.startsWith('/') && !next.startsWith('//') ? next : '/wallet', true);
    } catch (error) {
      setProblem(error.message);
      setBusy(false);
    }
  }
  return (
    <main class="page login">
      <form class="panel" onSubmit={enter}>
        <h1>Log in</h1>
        <label>Email<input type="email" required autocomplete="username" value={email} onInput={(event) => setEmail(event.target.value)} /></label>
        <label>Password<input type="password" required autocomplete="current-password" value={password} onInput={(event) => setPassword(event.target.value)} /></label>
        {problem && <p class="failure" role="alert">{problem}</p>}
        <button class="main" disabled={busy}>Log in</button>
        <p class="demo">Practice account<br /><b>demo@example.test</b><br />Password <b>demo-pass</b></p>
      </form>
    </main>
  );
}
