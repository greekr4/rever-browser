import { Link } from '../client/link.jsx';
import { config } from '../client/router.js';
import { firstName } from '../lib/format.js';
import { useTitle } from '../lib/session.js';

export const __N_SSP = true;

function Row({ course }) {
  const finished = course.done === course.count;
  return (
    <li>
      <img src={`/covers/${course.slug}.svg`} alt="" width="480" height="360" />
      <div>
        <h3><Link href={`/courses/${course.slug}`}>{course.title}</Link></h3>
        <p>{course.teacher.name}</p>
        <progress value={course.done} max={course.count} aria-label={`Lessons done in ${course.title}`} />
        <p class="small">{course.done} of {course.count} lessons done</p>
      </div>
      <div class="then">
        {finished && config.certificates && <a class="button light" href={`/certificates/${course.slug}.pdf`} download>Certificate</a>}
        {finished
          ? <Link class="button light" href={`/courses/${course.slug}`}>Look back</Link>
          : <Link class="button" href={`/courses/${course.slug}/lessons/${course.next.slug}`}>Continue</Link>}
        {!finished && <p class="small">{course.next.title}</p>}
      </div>
    </li>
  );
}

export default function Learn({ viewer, courses }) {
  useTitle('My courses');
  const open = courses.filter((course) => course.done < course.count);
  const finished = courses.filter((course) => course.done === course.count);
  return (
    <main id="main" tabIndex={-1} class="page">
      <h1>Good to see you, {firstName(viewer.name)}</h1>
      <section>
        <h2>On your desk</h2>
        {open.length
          ? <ul class="desk">{open.map((course) => <Row key={course.slug} course={course} />)}</ul>
          : <div class="empty"><p>Nothing open at the moment. <Link href="/courses">Find a course</Link></p></div>}
      </section>
      {finished.length > 0 && (
        <section>
          <h2>Finished</h2>
          <ul class="desk">{finished.map((course) => <Row key={course.slug} course={course} />)}</ul>
        </section>
      )}
    </main>
  );
}
