import { initials } from '../lib/format.js';

/** The letters of a teacher on a colour that belongs to them. */
export const Face = ({ teacher, large }) => (
  <span class={`face ${teacher.slug}${large ? ' large' : ''}`} aria-hidden="true">{initials(teacher.name)}</span>
);
