import { useTitle } from '../lib/hooks.js';
import { useWorkspace } from '../lib/session.js';
import { Head } from '../parts/head.jsx';
import { IssueView } from '../parts/issue.jsx';

export default function Issue({ name: id }) {
  useTitle(id);
  const space = useWorkspace();
  const key = id.split('-')[0];
  const team = space && space.teams.find((one) => one.id === key);
  return (
    <main class="page single">
      <Head title={<><a href={`/team/${key}/board`}>{team ? team.name : key}</a><Chevron />{id}</>} />
      <IssueView id={id} />
    </main>
  );
}

const Chevron = () => (
  <svg class="icon" viewBox="0 0 16 16" width="12" height="12" aria-hidden="true"><path d="M6 4l4 4-4 4" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" /></svg>
);
