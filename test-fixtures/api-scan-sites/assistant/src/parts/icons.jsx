const paths = {
  plus: 'M10 4v12M4 10h12',
  close: 'M5 5l10 10M15 5L5 15',
  search: 'M9 15A6 6 0 1 0 9 3a6 6 0 0 0 0 12zM13.5 13.5L17 17',
  book: 'M4 4.5h4.5A1.5 1.5 0 0 1 10 6v10.5A1.5 1.5 0 0 0 8.5 15H4zM16 4.5h-4.5A1.5 1.5 0 0 0 10 6v10.5a1.5 1.5 0 0 1 1.5-1.5H16z',
  dots: 'M5 10h.01M10 10h.01M15 10h.01',
  menu: 'M3 6h14M3 10h14M3 14h9',
  share: 'M10 12V3M6.5 6L10 2.8 13.5 6M5 9.5H4v7h12v-7h-1',
  clip: 'M14.5 9.5l-5 5a3 3 0 0 1-4.3-4.3l6-6a2 2 0 0 1 2.9 2.9l-6 6a1 1 0 0 1-1.5-1.5l5-5',
  send: 'M10 16V4M5 9l5-5 5 5',
  down: 'M5.5 8l4.5 4.5L14.5 8',
  check: 'M4.5 10.5l3.5 3.5 7.5-8',
  copy: 'M7 7V4h9v9h-3M4 7h9v9H4z',
  good: 'M4 9h2.5v7H4zM6.5 9.5L9.5 3.5c1.3 0 2 .9 1.8 2.2L10.9 8H15a1.3 1.3 0 0 1 1.3 1.6l-1.2 5.2A1.6 1.6 0 0 1 13.5 16h-7',
  bad: 'M4 11h2.5V4H4zM6.5 10.5l3 6c1.3 0 2-.9 1.8-2.2L10.9 12H15a1.3 1.3 0 0 0 1.3-1.6l-1.2-5.2A1.6 1.6 0 0 0 13.5 4h-7',
  again: 'M15.8 8A6.2 6.2 0 1 0 16 12M16 3.8V8h-4.2',
  edit: 'M12.5 4.5l3 3L7 16H4v-3zM11 6l3 3',
  trash: 'M4 6h12M8 6V4h4v2M5.5 6l.8 10h7.4l.8-10',
  sun: 'M10 13a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM10 2.5v1.5M10 16v1.5M2.5 10H4M16 10h1.5M4.7 4.7l1 1M14.3 14.3l1 1M15.3 4.7l-1 1M5.7 14.3l-1 1',
  moon: 'M16 11.5A6.5 6.5 0 1 1 8.5 4a5.2 5.2 0 0 0 7.5 7.5z',
  gear: 'M4 6h7M15 6h1M4 14h1M9 14h7M13 8a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM7 16a2 2 0 1 0 0-4 2 2 0 0 0 0 4z',
  leave: 'M8 4H4v12h4M8 10h8.5M13.5 7l3 3-3 3',
  file: 'M5 3h6.5L15 6.5V17H5zM11.5 3v3.5H15',
  mic: 'M10 12a2.5 2.5 0 0 0 2.5-2.5v-4a2.5 2.5 0 0 0-5 0v4A2.5 2.5 0 0 0 10 12zM5 9.5a5 5 0 0 0 10 0M10 14.5V17',
  lock: 'M5.5 9h9v7.5h-9zM7.5 9V6.5a2.5 2.5 0 0 1 5 0V9',
};

export const Icon = ({ name, size = 18 }) => (
  <svg class="icon" viewBox="0 0 20 20" width={size} height={size} fill="none" stroke="currentColor" stroke-width={name === 'dots' ? 2.4 : 1.5} stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d={paths[name]} /></svg>
);

export const Mark = ({ size = 28 }) => (
  <svg class="icon" viewBox="0 0 28 28" width={size} height={size} aria-hidden="true">
    <ellipse cx="14" cy="22" rx="11" ry="4.2" fill="var(--stone-1)" />
    <ellipse cx="15" cy="13.6" rx="7.9" ry="3.7" fill="var(--stone-2)" />
    <ellipse cx="13.5" cy="6" rx="4.8" ry="3.2" fill="var(--spark)" />
  </svg>
);
