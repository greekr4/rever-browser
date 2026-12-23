import { useState } from 'preact/hooks';
import { createServerReference, useAction } from '../client/action.js';
import { Link } from '../client/link.jsx';
import { Cards } from '../components/card.jsx';
import { Face } from '../components/face.jsx';
import { many } from '../lib/format.js';
import { useTitle } from '../lib/session.js';

export const __N_SSP = true;

const subscribe = createServerReference('40c1f2a86b0d3e5597a4be21c60f7d83e9512ab6f4');

function Newsletter() {
  const { busy, result, run } = useAction(subscribe);
  const [email, setEmail] = useState('');
  const send = async (event) => {
    event.preventDefault();
    const answer = await run(new FormData(event.target));
    if (answer.ok) setEmail('');
  };
  return (
    <section class="letter">
      <div>
        <h2>One letter a month</h2>
        <p>New courses and one small thing to try at home.</p>
      </div>
      <form onSubmit={send}>
        <label>Email<input type="email" name="email" required autocomplete="email" value={email} onInput={(event) => setEmail(event.target.value)} /></label>
        <button class="button" disabled={busy}>Subscribe</button>
        {result && <p class={result.ok ? 'done' : 'problem'} role="status">{result.message}</p>}
      </form>
    </section>
  );
}

export default function Home({ featured, topics, picks, taste, teachers }) {
  useTitle('Short courses');
  return (
    <main id="main" tabIndex={-1} class="home">
      <section class="hero">
        <div>
          <h1>Learn one thing well this winter</h1>
          <p class="lead">Short courses from people who do it for a living. Read a lesson over breakfast and practise it all day.</p>
          <p class="ways">
            <Link prefetch href="/courses" class="button">See all courses</Link>
            <Link href={`/courses/${taste.course}/lessons/${taste.lesson}`} class="quiet">Read a free lesson</Link>
          </p>
        </div>
        <Link prefetch href={`/courses/${featured.slug}`} class="plate">
          <img src={`/covers/${featured.slug}.svg`} alt="" width="480" height="360" />
          <span><b>{featured.title}</b> with {featured.teacher.name}</span>
        </Link>
      </section>
      <section>
        <h2>Choose a subject</h2>
        <ul class="subjects">
          {topics.map((topic) => <li key={topic.slug}><Link href={`/courses?topic=${topic.slug}`}><b>{topic.name}</b><span>{many(topic.count, 'course')}</span></Link></li>)}
        </ul>
      </section>
      <section>
        <h2>Good places to start</h2>
        <Cards courses={picks} />
      </section>
      <section class="taste">
        <blockquote>{taste.text}</blockquote>
        <p>From <Link href={`/courses/${taste.course}/lessons/${taste.lesson}`}>{taste.title}</Link> in {taste.courseTitle}</p>
      </section>
      <section>
        <h2>People who teach here</h2>
        <ul class="people">
          {teachers.map((teacher) => <li key={teacher.slug}><Link href={`/teachers/${teacher.slug}`}><Face teacher={teacher} /><b>{teacher.name}</b><span>{teacher.craft}</span></Link></li>)}
        </ul>
      </section>
      <Newsletter />
    </main>
  );
}
