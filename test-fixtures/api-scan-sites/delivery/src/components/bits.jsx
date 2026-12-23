import { count } from '../lib/format.js';
import { Minus, Plus, Star } from './icons.jsx';

export const Rating = ({ value, from }) => (
  <span class="rating"><Star size={15} /><b>{value.toFixed(1)}</b>{from !== undefined && <small>({count(from)})</small>}</span>
);

export const Trouble = ({ error, retry }) => (
  <p class="trouble" role="alert">{error.message} {retry && <button type="button" class="link" onClick={retry}>Try again</button>}</p>
);

export function Stepper({ value, least = 0, name, onChange, disabled }) {
  return (
    <span class="stepper">
      <button type="button" aria-label={`One less ${name}`} disabled={disabled || value <= least} onClick={() => onChange(value - 1)}><Minus size={16} /></button>
      <b aria-live="polite">{value}</b>
      <button type="button" aria-label={`One more ${name}`} disabled={disabled || value >= 20} onClick={() => onChange(value + 1)}><Plus size={16} /></button>
    </span>
  );
}

export const Ghosts = ({ count: size, kind }) => Array.from({ length: size }, (_, n) => <div class={`ghost ${kind}`} key={n} aria-hidden="true" />);
