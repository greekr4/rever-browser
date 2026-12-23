import { Link } from '../client/link.jsx';
import { price } from '../lib/format.js';

export function Card({ course }) {
  return (
    <article class="card">
      <Link prefetch href={`/courses/${course.slug}`}>
        <img src={`/covers/${course.slug}.svg`} alt="" width="480" height="360" />
        <h3>{course.title}</h3>
        <p>{course.line}</p>
      </Link>
      <p class="facts"><span>{course.teacher.name}</span><span class="cost">{price(course)}</span></p>
    </article>
  );
}

export const Cards = ({ courses }) => <div class="cards">{courses.map((course) => <Card key={course.slug} course={course} />)}</div>;

export const Ghosts = ({ count }) => (
  <div class="cards" aria-hidden="true">{Array.from({ length: count }, (_, i) => <div class="card ghost" key={i}><i /><b /><b /></div>)}</div>
);
