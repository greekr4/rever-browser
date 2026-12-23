import { useState } from 'preact/hooks';
import { getJson } from '../lib/api.js';

export function Quiz({ path }) {
  const [questions, setQuestions] = useState(null);
  const [picked, setPicked] = useState({});
  const [checked, setChecked] = useState(false);
  const [problem, setProblem] = useState('');
  const open = () => {
    setProblem('');
    getJson(`${path}/quiz.json`).then((quiz) => setQuestions(quiz.questions), (error) => setProblem(error.message));
  };
  const again = () => { setPicked({}); setChecked(false); };
  if (!questions) {
    return (
      <section class="quiz">
        <h2>Check yourself</h2>
        <p>A question or two about this lesson. Nobody sees your answers.</p>
        <button type="button" class="button light" onClick={open}>Take the quiz</button>
        {problem && <p class="problem" role="alert">{problem}</p>}
      </section>
    );
  }
  const right = questions.filter((question, i) => picked[i] === question.answer).length;
  return (
    <form class="quiz" onSubmit={(event) => { event.preventDefault(); setChecked(true); }}>
      <h2>Check yourself</h2>
      {questions.map((question, i) => (
        <fieldset key={question.ask} disabled={checked}>
          <legend>{question.ask}</legend>
          {question.options.map((option, k) => (
            <label key={option} class={checked && k === question.answer ? 'right' : checked && k === picked[i] ? 'wrong' : ''}>
              <input type="radio" name={`question-${i}`} checked={picked[i] === k} onChange={() => setPicked({ ...picked, [i]: k })} /> {option}
            </label>
          ))}
          {checked && <p>{question.why}</p>}
        </fieldset>
      ))}
      {checked
        ? <p class="score" role="status">You got {right} of {questions.length}. <button type="button" class="link" onClick={again}>Try again</button></p>
        : <button class="button" disabled={Object.keys(picked).length < questions.length}>Check my answers</button>}
    </form>
  );
}
