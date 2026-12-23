import { useEffect } from 'preact/hooks';
import { boot } from '../lib/graphql.js';
import { useTitle } from '../lib/hooks.js';
import { go } from '../lib/router.js';
import { useViewer } from '../lib/session.js';
import { SignInForm } from '../parts/signin.jsx';

export default function Login({ params }) {
  const viewer = useViewer();
  useTitle('Sign in');
  const next = params.get('next') || '';
  const leave = () => go(/^\/(?![/\\])/.test(next) && !next.startsWith('/login') ? next : `/team/${boot.team}/board`, true);
  useEffect(() => { if (viewer) leave(); }, [viewer]);
  return (
    <main class="page login">
      <div class="panel">
        <h1>Sign in</h1>
        <p class="soft">Everybody can read this workspace. You need an account to write in it.</p>
        <SignInForm onDone={() => {}} />
      </div>
    </main>
  );
}
