import { getJson, useData } from '../lib/api.js';
import { count, dollars } from '../lib/format.js';
import { useTitle } from '../lib/session.js';

export default function Studio() {
  useTitle('Studio');
  const { data, error, retry } = useData(() => getJson('/studio/courses.json'), []);
  return (
    <main id="main" tabIndex={-1} class="page">
      <h1>Studio</h1>
      <p class="lead">What your courses did this month.</p>
      {error && <p class="problem" role="alert">{error.message} <button type="button" class="link" onClick={retry}>Try again</button></p>}
      {data && (
        <table>
          <thead><tr><th>Course</th><th>New readers</th><th>Questions open</th><th>Earned</th></tr></thead>
          <tbody>{data.courses.map((course) => <tr key={course.slug}><td>{course.title}</td><td>{count(course.joined)}</td><td>{course.questions}</td><td>{dollars(course.earned)}</td></tr>)}</tbody>
        </table>
      )}
    </main>
  );
}
