const draw = (d, size = 18) => (
  <svg viewBox="0 0 20 20" width={size} height={size} fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d={d} /></svg>
);
export const Glass = () => draw('M9 3.5a5.5 5.5 0 1 0 0 11a5.5 5.5 0 0 0 0-11M13 13l4 4');
export const Lock = () => draw('M5 9h10v8H5zM7 9V6.5a3 3 0 0 1 6 0V9', 16);
export const Tick = () => draw('M4 10.5l4 4L16 6', 16);
export const Cross = () => draw('M5 5l10 10M15 5L5 15');
export const Down = () => draw('M5 8l5 5l5-5', 14);
