import { useCopy } from './hooks.js';

const starts = /^(#{1,4} |```|\||[-*] |\d+\. )/;

function inline(text) {
  return text.split(/(`[^`]+`|\*\*[^*]+\*\*)/).map((part, i) => {
    if (part.startsWith('`') && part.length > 2) return <code key={i}>{part.slice(1, -1)}</code>;
    if (part.startsWith('**') && part.length > 4) return <strong key={i}>{part.slice(2, -2)}</strong>;
    return part;
  });
}

function Code({ language, text }) {
  const [said, copy] = useCopy();
  return (
    <figure class="code">
      <figcaption>
        <span>{language || 'text'}</span>
        <button type="button" onClick={() => copy(text)}>{said || 'Copy code'}</button>
      </figcaption>
      <pre><code>{text}</code></pre>
    </figure>
  );
}

const Formula = ({ text }) => (
  <p class="formula">{text.split(/(\^\{[^}]*\})/).map((part, i) => (part.startsWith('^{') ? <sup key={i}>{part.slice(2, -1)}</sup> : part))}</p>
);

function Table({ lines }) {
  const rows = lines.filter((line) => !/^\|[-|: ]*-[-|: ]*$/.test(line)).map((line) => line.replace(/^\||\|\s*$/g, '').split('|').map((cell) => cell.trim()));
  const [head, ...body] = rows;
  return (
    <div class="table">
      <table>
        <thead><tr>{head.map((cell, i) => <th key={i}>{inline(cell)}</th>)}</tr></thead>
        <tbody>{body.map((row, r) => <tr key={r}>{row.map((cell, i) => <td key={i}>{inline(cell)}</td>)}</tr>)}</tbody>
      </table>
    </div>
  );
}

/** Draws the part of an answer that is here. The last block may still be open. */
export function Markdown({ text, writing }) {
  const lines = text.split('\n');
  const blocks = [];
  const add = (block) => blocks.push(block);
  let at = 0;
  const take = (test) => {
    const from = at;
    while (at < lines.length && test(lines[at])) at += 1;
    return lines.slice(from, at);
  };
  while (at < lines.length) {
    const line = lines[at];
    const key = blocks.length;
    if (!line.trim()) at += 1;
    else if (line.startsWith('```')) {
      at += 1;
      const language = line.slice(3).trim();
      const inside = take((one) => !one.startsWith('```')).join('\n');
      at += 1;
      add(language === 'formula' ? <Formula key={key} text={inside} /> : <Code key={key} language={language} text={inside} />);
    } else if (line.startsWith('|')) add(<Table key={key} lines={take((one) => one.startsWith('|'))} />);
    else if (/^#{1,4} /.test(line)) { at += 1; add(<h3 key={key}>{inline(line.replace(/^#+ /, ''))}</h3>); }
    else if (/^[-*] /.test(line)) add(<ul key={key}>{take((one) => /^[-*] /.test(one)).map((one, i) => <li key={i}>{inline(one.slice(2))}</li>)}</ul>);
    else if (/^\d+\. /.test(line)) add(<ol key={key}>{take((one) => /^\d+\. /.test(one)).map((one, i) => <li key={i}>{inline(one.replace(/^\d+\. /, ''))}</li>)}</ol>);
    else {
      at += 1;
      add(<p key={key}>{inline([line, ...take((one) => one.trim() && !starts.test(one))].join(' '))}</p>);
    }
  }
  return <div class={`prose${writing ? ' writing' : ''}`}>{blocks}</div>;
}
