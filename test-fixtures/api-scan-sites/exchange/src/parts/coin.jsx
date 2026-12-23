// A mark for each coin: a disc in its hue with two cuts that differ by its letters.
export function Coin({ code, size = 26 }) {
  const seed = [...code].reduce((sum, letter) => sum * 31 + letter.charCodeAt(0), 7) >>> 0;
  const hue = seed % 360;
  const angle = (seed >> 5) % 180;
  const cut = 5 + ((seed >> 9) % 4);
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true" class="coin">
      <circle cx="16" cy="16" r="16" fill={`hsl(${hue} 52% 42%)`} />
      <g transform={`rotate(${angle} 16 16)`} fill="none" stroke="#fff" stroke-width="2.6">
        <path d={`M7 ${16 - cut} Q16 ${16 - cut * 2} 25 ${16 - cut}`} />
        <path d={`M7 ${16 + cut} Q16 ${16 + cut * 2} 25 ${16 + cut}`} />
        <path d="M8 16h16" />
      </g>
    </svg>
  );
}
