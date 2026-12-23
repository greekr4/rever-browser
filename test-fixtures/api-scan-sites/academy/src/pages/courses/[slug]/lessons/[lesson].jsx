import { useRef, useState } from 'preact/hooks';
import { createServerReference } from '../../../../client/action.js';
import { Link } from '../../../../client/link.jsx';
import { Lock, Tick } from '../../../../components/icons.jsx';
import { Quiz } from '../../../../components/quiz.jsx';
import { useSession, useTitle } from '../../../../lib/session.js';

export const __N_SSP = true;

const saveProgress = createServerReference('4083e5b2c97d16fa4be02c88f3a7105d9d64e1b72c');

export default function Lesson({ course, lesson, enrolled, reached: start }) {
  useTitle(lesson.title);
  const { viewer } = useSession();
  const [reached, setReached] = useState(start);
  const [saved, setSaved] = useState('');
  const parts = useRef(null);
  const path = `/courses/${course.slug}/lessons/${lesson.slug}`;
  const total = lesson.parts.length;
  const at = course.lessons.findIndex((one) => one.slug === lesson.slug);
  const readable = (one) => (one && (one.open || enrolled) ? one : null);
  const next = readable(course.lessons[at + 1]);
  const before = readable(course.lessons[at - 1]);
  const goOn = () => {
    const now = reached + 1;
    setReached(now);
    const part = parts.current.children[now];
    if (part) part.scrollIntoView({ block: 'center', behavior: 'smooth' });
    if (enrolled) saveProgress(now).then(() => setSaved('Your place is saved.'), () => setSaved('Your place was not saved.'));
  };
  return (
    <main id="main" tabIndex={-1} class="page reader">
      <aside class="rail">
        <p><Link href={`/courses/${course.slug}`}>{course.title}</Link></p>
        <ol>
          {course.lessons.map((one) => (
            <li key={one.slug} class={one.slug === lesson.slug ? 'here' : ''}>
              {one.slug === lesson.slug ? <b>{one.title}</b> : readable(one) ? <Link href={`/courses/${course.slug}/lessons/${one.slug}`}>{one.title}</Link> : <span>{one.title}</span>}
              {(one.slug === lesson.slug ? reached === total : one.done) ? <Tick /> : readable(one) ? null : <Lock />}
            </li>
          ))}
        </ol>
      </aside>
      <article>
        <p class="kicker">Lesson {at + 1} of {course.lessons.length}</p>
        <h1>{lesson.title}</h1>
        <p class="lead">{lesson.line}</p>
        <progress value={reached} max={total} aria-label="Read so far" />
        <div class="transcript" ref={parts}>
          {lesson.parts.map((part, i) => (
            <p key={part.at} class={i < reached ? 'read' : i === reached ? 'now' : 'ahead'}><time>{part.at}</time><span>{part.text}</span></p>
          ))}
        </div>
        <div class="onward">
          {reached < total
            ? <button type="button" class="button" onClick={goOn}>{reached + 1 < total ? 'Go on' : 'Finish the lesson'}</button>
            : <p role="status"><Tick /> You finished this lesson.</p>}
          <small role="status">{enrolled ? saved : viewer ? <Link href={`/courses/${course.slug}`}>Enroll to keep your place</Link> : <Link href={`/login?next=${path}`}>Log in to keep your place</Link>}</small>
        </div>
        {lesson.quiz && <Quiz path={path} />}
        <nav class="turn" aria-label="Lessons before and after">
          {before ? <Link href={`/courses/${course.slug}/lessons/${before.slug}`}><small>Before this</small>{before.title}</Link> : <span />}
          {next ? <Link href={`/courses/${course.slug}/lessons/${next.slug}`}><small>Next lesson</small>{next.title}</Link> : <Link href={`/courses/${course.slug}`}><small>Back to</small>{course.title}</Link>}
        </nav>
      </article>
    </main>
  );
}
