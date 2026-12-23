import { persisted } from '../lib/graphql.js';
import { useLoad, useTitle } from '../lib/hooks.js';
import { day, plural } from '../lib/format.js';
import { setParams } from '../lib/router.js';
import { useWorkspace } from '../lib/session.js';
import { Bars, Weeks } from '../parts/charts.jsx';
import { Failure } from '../parts/dialog.jsx';
import { Dot } from '../parts/fields.jsx';
import { Head } from '../parts/head.jsx';
import { Avatar } from '../parts/icons.jsx';

// The hash of queries/insights.graphql.
const INSIGHTS = '23dcc94e76dab6f35873946ce7ced3519938fc16fd5741f196c1a857ef796ed8';
const RANGES = [4, 12, 26];

export default function Insights({ params }) {
  const space = useWorkspace();
  const weeks = RANGES.find((range) => String(range) === params.get('weeks')) || 12;
  const team = params.get('team') || undefined;
  const { data, error, busy, again } = useLoad(() => persisted('Insights', INSIGHTS, { team, weeks }).then(({ insights }) => insights), [team, weeks]);
  useTitle('Insights');
  const label = (id) => space.labels.find((one) => one.id === id);
  const link = (query) => `${team ? `/team/${team}/list` : '/issues'}?${query}`;
  return (
    <main class="page insights">
      <Head title="Insights">
        <span class="switch" role="group" aria-label="Time">
          {RANGES.map((range) => <button key={range} type="button" aria-pressed={range === weeks} onClick={() => setParams({ weeks: range })}>{range} weeks</button>)}
        </span>
        <select aria-label="Team" value={team || ''} onChange={(event) => setParams({ team: event.target.value })}>
          <option value="">All teams</option>
          {space && space.teams.map((one) => <option key={one.id} value={one.id}>{one.name}</option>)}
        </select>
      </Head>
      <div class="scroll padded" aria-busy={busy}>
        {error && <Failure error={error} again={again} />}
        {!data && !error && <section class="panel ghost"><i /><i /><i /></section>}
        {data && space && (
          <>
            <dl class="tiles">
              <div><dt>Open now</dt><dd>{data.open}</dd><dd class="soft">{data.urgent} of them urgent</dd></div>
              <div><dt>Created</dt><dd>{data.created}</dd><dd class="soft">in {weeks} weeks</dd></div>
              <div><dt>Done</dt><dd>{data.completed}</dd><dd class="soft">in {weeks} weeks</dd></div>
              <div><dt>Start to done</dt><dd>{plural(data.medianDays, 'day')}</dd><dd class="soft">half of the issues are faster</dd></div>
            </dl>
            <section class="panel">
              <h2>Created and done each week</h2>
              <Weeks rows={data.weeks} />
              <details>
                <summary>Show the numbers</summary>
                <table>
                  <thead><tr><th>Week of</th><th>Created</th><th>Done</th></tr></thead>
                  <tbody>{data.weeks.map((row) => <tr key={row.start}><td>{day(row.start)}</td><td>{row.created}</td><td>{row.completed}</td></tr>)}</tbody>
                </table>
              </details>
            </section>
            <div class="pair">
              <section class="panel">
                <h2>Open issues by person</h2>
                <Bars rows={data.people.map(({ person, open }) => ({ id: person ? person.id : 'none', icon: <Avatar person={person} size={18} />, name: person ? person.name : 'Nobody', value: open, href: link(`assignee=${person ? person.id : 'none'}`) }))} />
              </section>
              <section class="panel">
                <h2>Open issues by label</h2>
                <Bars rows={data.labels.map(({ label: id, open }) => ({ id, icon: <Dot color={label(id).color} />, name: label(id).name, value: open, href: link(`label=${id}`) }))} />
              </section>
            </div>
          </>
        )}
      </div>
    </main>
  );
}
