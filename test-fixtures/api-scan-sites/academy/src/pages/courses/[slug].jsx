import { useState } from 'preact/hooks';
import { createServerReference, useAction } from '../../client/action.js';
import { Link } from '../../client/link.jsx';
import { Cards, Ghosts } from '../../components/card.jsx';
import { Face } from '../../components/face.jsx';
import { Lock, Tick } from '../../components/icons.jsx';
import { Reviews } from '../../components/reviews.jsx';
import { getJson, useData } from '../../lib/api.js';
import { count, length, many, price } from '../../lib/format.js';
import { useSession, useTitle } from '../../lib/session.js';

export const __N_SSP = true;

const enroll = createServerReference('406d9be3170c25f8a14b7ce0935df26a8817c4e05b');

function Related({ slug }) {
  const { data, error, retry } = useData(() => getJson(`/courses/${slug}/related.json`), [slug]);
  return (
    <section>
      <h2>Readers also took</h2>
      {error && <p class="problem" role="alert">{error.message} <button type="button" class="link" onClick={retry}>Try again</button></p>}
      {data ? <Cards courses={data.courses} /> : !error && <Ghosts count={3} />}
    </section>
  );
}

function Offer({ course, place, onEnroll }) {
  const { viewer } = useSession();
  const { busy, result, run } = useAction(enroll);
  if (course.opens) return <p class="soon">The first lesson opens on {course.opens}. The monthly letter tells you when it is there.</p>;
  if (place) {
    return (
      <>
        <progress value={place.done} max={course.lessons.length} aria-label="Lessons done" />
        <p>{place.done} of {course.lessons.length} lessons done</p>
        <Link class="button wide" href={`/courses/${course.slug}/lessons/${place.next}`}>{{ 0: 'Start the first lesson', [course.lessons.length]: 'Read it again' }[place.done] || 'Continue'}</Link>
      </>
    );
  }
  if (!viewer) return <Link class="button wide" href={`/login?next=/courses/${course.slug}`}>{course.price ? 'Log in to buy' : 'Log in to enroll'}</Link>;
  if (course.price) return <Link class="button wide" href={`/checkout/${course.slug}`}>Buy this course</Link>;
  const join = async () => {
    const answer = await run(course.slug);
    if (answer.ok) onEnroll(answer.place);
  };
  return (
    <>
      <button type="button" class="button wide" disabled={busy} onClick={join}>Enroll for free</button>
      {result && !result.ok && <p class="problem" role="alert">{result.message}</p>}
    </>
  );
}

export default function Course({ course, place: known, reviews }) {
  useTitle(course.title);
  const [place, setPlace] = useState(known);
  return (
    <main id="main" tabIndex={-1} class="page">
      <div class="split">
        <div>
          <p class="kicker"><Link href={`/courses?topic=${course.topic}`}>{course.topicName}</Link></p>
          <h1>{course.title}</h1>
          <p class="lead">{course.line}</p>
          <p class="by"><Face teacher={course.teacher} /><span>Taught by <Link href={`/teachers/${course.teacher.slug}`}>{course.teacher.name}</Link></span></p>
          <section class="prose">{course.about.map((text) => <p key={text}>{text}</p>)}</section>
          <section>
            <h2>What you will learn</h2>
            <ul class="ticks">{course.learn.map((text) => <li key={text}><Tick /><span>{text}</span></li>)}</ul>
          </section>
          <section>
            <h2>Lessons</h2>
            <ol class="syllabus">
              {course.lessons.map((lesson, i) => (
                <li key={lesson.slug}>
                  <span class="number">{i + 1}</span>
                  <div>
                    <h3>{lesson.open || place ? <Link href={`/courses/${course.slug}/lessons/${lesson.slug}`}>{lesson.title}</Link> : lesson.title}</h3>
                    <p>{lesson.line}</p>
                  </div>
                  <span class="state">{lesson.done ? <><Tick /> Done</> : place ? '' : lesson.open ? 'Free to read' : <><Lock /><span class="unseen">Locked</span></>}</span>
                  <span class="minutes">{lesson.minutes} min</span>
                </li>
              ))}
            </ol>
          </section>
          {course.reviews > 0 && <Reviews course={course} reviews={reviews} />}
        </div>
        <aside class="offer">
          <img src={`/covers/${course.slug}.svg`} alt="" width="480" height="360" />
          <div>
            <p class="price">{place ? 'Yours to keep' : price(course)}</p>
            <Offer course={course} place={place} onEnroll={setPlace} />
            <dl>
              <div><dt>Length</dt><dd>{many(course.lessons.length, 'lesson')} in {length(course.minutes)}</dd></div>
              <div><dt>Level</dt><dd>{course.level}</dd></div>
              {course.learners > 0 && <div><dt>Readers</dt><dd>{count(course.learners)}</dd></div>}
              {course.rating > 0 && <div><dt>Rating</dt><dd>{course.rating} out of 5</dd></div>}
            </dl>
          </div>
        </aside>
      </div>
      <Related slug={course.slug} />
    </main>
  );
}
