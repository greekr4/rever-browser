import { useEffect, useState } from 'preact/hooks';
import { post, session } from '../lib/client.js';
import { go } from '../lib/router.js';
import { Mark } from '../parts/icons.jsx';

export default function Login() {
  const [problem, setProblem] = useState('');
  const [busy, setBusy] = useState(false);
  const next = new URLSearchParams(location.search).get('next');
  useEffect(() => { document.title = 'Log in - Assistant'; }, []);
  const submit = async (event) => {
    event.preventDefault();
    const { email, password } = Object.fromEntries(new FormData(event.currentTarget));
    setBusy(true);
    setProblem('');
    try {
      session.set(await post('/session', { email: email.trim(), password }));
      go(next?.startsWith('/') && !next.startsWith('//') ? next : '/');
    } catch (error) {
      setProblem(error.message);
      setBusy(false);
    }
  };
  return (
    <main class="login">
      <a class="brand" href="/"><Mark size={34} />Assistant</a>
      <form onSubmit={submit}>
        <h1>Log in</h1>
        <label class="field">Email<input name="email" type="email" autocomplete="username" required autofocus /></label>
        <label class="field">Password<input name="password" type="password" autocomplete="current-password" required /></label>
        {problem && <p class="problem" role="alert">{problem}</p>}
        <button class="main" disabled={busy}>Log in</button>
        <a class="link" href="/">Go on without an account</a>
      </form>
      <dl>
        <dt>Demo account</dt>
        <dd>demo@example.test</dd>
        <dd>demo-pass</dd>
      </dl>
    </main>
  );
}
