import { gql, request } from '../lib/graphql.js';
import { useLoad, useTitle } from '../lib/hooks.js';
import { day, plural } from '../lib/format.js';
import { useWorkspace } from '../lib/session.js';
import { Failure } from '../parts/dialog.jsx';
import { Burn } from '../parts/charts.jsx';
import { Head } from '../parts/head.jsx';

const CYCLES = gql`
  query Cycles($team: ID!) {
    cycles(team: $team) {
      current
      nodes { number startsAt endsAt scope started completed }
      progress { day scope completed }
    }
  }
`;
const DAY = 86_400_000;
const span = (cycle) => `${day(cycle.startsAt)} to ${day(cycle.endsAt - DAY)}`;
const share = (part, all) => Math.round((part / (all || 1)) * 100);

const Bar = ({ cycle }) => (
  <span class="bar" role="img" aria-label={`${share(cycle.completed, cycle.scope)}% done`}>
    <i style={{ width: `${share(cycle.completed, cycle.scope)}%` }} />
    <i class="started" style={{ width: `${share(cycle.started, cycle.scope)}%` }} />
  </span>
);

export default function Cycles({ name: team }) {
  const space = useWorkspace();
  const { data, error, again } = useLoad(() => request(CYCLES, { team }).then(({ cycles }) => cycles), [team]);
  const title = space ? (space.teams.find((one) => one.id === team) || { name: team }).name : '';
  useTitle(title && `${title} cycles`);
  const now = data && data.nodes.find((cycle) => cycle.number === data.current);
  const next = data && data.nodes.find((cycle) => cycle.number === data.current + 1);
  const past = data ? data.nodes.filter((cycle) => cycle.number < data.current) : [];
  return (
    <main class="page cycles">
      <Head title={title} tabs={team} here="cycles" />
      <div class="scroll padded">
        {error && <Failure error={error} again={again} />}
        {!data && !error && <section class="panel ghost"><i /><i /><i /></section>}
        {data && (
          <>
            <section class="panel current">
              <div>
                <p class="soft">This cycle</p>
                <h2>Cycle {now.number}</h2>
                <p class="soft">{span(now)}</p>
                <dl class="numbers">
                  <div><dt>In the cycle</dt><dd>{now.scope}</dd></div>
                  <div><dt>Started</dt><dd>{now.started}</dd></div>
                  <div><dt>Done</dt><dd>{now.completed}</dd></div>
                </dl>
                <Bar cycle={now} />
                <p class="soft">{share(now.completed, now.scope)}% done with {plural(Math.ceil((now.endsAt - space.now) / DAY) - 1, 'day')} left</p>
                <a class="plain" href={`/team/${team}/list?cycle=${now.number}`}>See the issues</a>
              </div>
              <Burn days={14} rows={data.progress} from={now.startsAt} />
            </section>
            <section class="panel upcoming">
              <div><h2>Cycle {next.number}</h2><p class="soft">{span(next)}</p></div>
              <p>{plural(next.scope, 'issue')} planned so far</p>
              <a class="plain" href={`/team/${team}/list?cycle=${next.number}`}>See the plan</a>
            </section>
            <section class="panel">
              <h2>Past cycles</h2>
              <table>
                <thead><tr><th>Cycle</th><th>Dates</th><th>Done</th><th>Planned</th><th class="wide">Share</th></tr></thead>
                <tbody>{past.map((cycle) => <tr key={cycle.number}><td>Cycle {cycle.number}</td><td>{span(cycle)}</td><td>{cycle.completed}</td><td>{cycle.scope}</td><td class="wide"><Bar cycle={cycle} /></td></tr>)}</tbody>
              </table>
            </section>
          </>
        )}
      </div>
    </main>
  );
}
