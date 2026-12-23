const icon = (paths, extra = {}) => ({ size = 20 }) => (
  <svg class="icon" viewBox="0 0 24 24" width={size} height={size} fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" {...extra}>
    {paths.map((d) => <path key={d} d={d} />)}
  </svg>
);

export const Pin = icon(['M12 21s7-6.2 7-11.5A7 7 0 0 0 5 9.500C5 14.8 12 21 12 21z', 'M12 12a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z']);
export const Bag = icon(['M5 8h14l1 12H4z', 'M8.5 10.500V7a3.5 3.5 0 0 1 7 0v3.5']);
export const Clock = icon(['M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z', 'M12 7.500V12l3 2']);
export const Bike = icon(['M6 19a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z', 'M18 19a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z', 'M6 15.5 9 9h6l3 6.5', 'M9 9l3 6.500L15 9', 'M14 6h2.5']);
export const Close = icon(['M6 6l12 12', 'M18 6 6 18']);
export const Back = icon(['M15 5l-7 7 7 7']);
export const Plus = icon(['M12 6v12', 'M6 12h12']);
export const Minus = icon(['M6 12h12']);
export const Check = icon(['M5 12.500l4.5 4.500L19 7.5']);
export const House = icon(['M4 11l8-7 8 7', 'M6 9.500V20h12V9.5', 'M10 20v-5h4v5']);
export const Pot = icon(['M5 10h14v6a4 4 0 0 1-4 4H9a4 4 0 0 1-4-4z', 'M3 12h2', 'M19 12h2', 'M9 6.500c0-1.5 1-1.5 1-3', 'M14 6.500c0-1.5 1-1.5 1-3']);
export const Link = icon(['M10 14a4 4 0 0 0 6 .5l2.5-2.500a4 4 0 0 0-5.6-5.600L11.5 7.8', 'M14 10a4 4 0 0 0-6-.5L5.5 12a4 4 0 0 0 5.6 5.600l1.4-1.4']);
export const Star = icon(['M12 3.500l2.6 5.4 5.9.8-4.3 4.1 1 5.9-5.2-2.8-5.2 2.8 1-5.900L3.5 9.700l5.9-.8z'], { fill: 'currentColor' });
export const Leaf = icon(['M5 19C4 9 10 4 20 4c0 10-5 16-13 14', 'M5 20c2-5 5-8 9-10']);
export const Flame = icon(['M12 3c1 4 5 5.5 5 10.500a5 5 0 0 1-10 0C7 11 8.5 10 9 8c1.5.5 2 1.5 2 3 1.5-2 1.5-5 1-8z']);

export const Logo = () => (
  <svg viewBox="0 0 32 32" width="34" height="34" aria-hidden="true">
    <rect width="32" height="32" rx="10" fill="#ffc93c" />
    <path d="M6 21a10 10 0 0 1 20 0z" fill="#4a1440" />
    <path d="M5 24.500h22M16 10.500V8" stroke="#4a1440" stroke-width="2.6" stroke-linecap="round" />
  </svg>
);
