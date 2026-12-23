import { Bike, House, Pot } from './icons.jsx';

// The town as our designers drew it. The trip brings the bounds that lie under it.
const columns = [-20, 70, 190, 320, 450, 590, 720, 840, 940, 1020];
const rows = [-20, 80, 190, 300, 410, 520];
// Blocks that reach over a street: column and row and how many of each.
const large = [[2, 0, 2, 1], [6, 0, 2, 1], [6, 1, 2, 2], [0, 3, 1, 2], [1, 3, 2, 1], [2, 4, 2, 1]];
const parks = ['6:1', '1:3'];
const streets = [['Lantern Street', 88, 414], ['Harbor Walk', 212, 524], ['Old Mill Road', 740, 304], ['Kiln Street', 740, 84], ['Weaver Square', 612, 194]];

const blocks = rows.slice(0, -1).flatMap((y, r) => columns.slice(0, -1).map((x, c) => {
  const [, , wide, high] = large.find(([a, b]) => a === c && b === r) || [c, r, 1, 1];
  const covered = large.some(([a, b, w, h]) => (a !== c || b !== r) && c >= a && c < a + w && r >= b && r < b + h);
  return !covered && { key: `${c}:${r}`, x: x + 9, y: y + 9, width: columns[c + wide] - x - 18, height: rows[r + high] - y - 18, seed: c * 5 + r * 3 };
})).filter(Boolean);

function Block({ x, y, width, height, park, seed }) {
  if (park) {
    return (
      <g>
        <rect x={x} y={y} width={width} height={height} rx="12" fill="#cfe6bd" />
        {Array.from({ length: Math.round((width * height) / 2400) }, (_, n) => <circle key={n} cx={x + 18 + ((n * 37 + seed * 11) % (width - 34))} cy={y + 18 + ((n * 29 + seed * 7) % (height - 34))} r={8 + (n % 3) * 2} fill="#a8cf8f" />)}
      </g>
    );
  }
  const split = 0.35 + ((seed * 13) % 30) / 100;
  const house = (a, b, c, d, n) => <rect key={n} x={x + 7 + a} y={y + 7 + b} width={Math.max(c - 5, 4)} height={Math.max(d - 5, 4)} rx="5" fill={(seed + n) % 4 ? '#f4e6d4' : '#efd9c0'} />;
  const [w, h] = [width - 9, height - 9];
  return (
    <g>
      <rect x={x} y={y} width={width} height={height} rx="12" fill="#fbf3e9" />
      {house(0, 0, w * split, h * 0.5, 0)}{house(w * split, 0, w * (1 - split), h * 0.62, 1)}{house(0, h * 0.5, w * split, h * 0.5, 2)}{house(w * split, h * 0.62, w * (1 - split), h * 0.38, 3)}
    </g>
  );
}

export function TownMap({ trip }) {
  const { from, to } = trip.bounds;
  const spot = ({ lat, lng }) => [((lng - from.lng) / (to.lng - from.lng)) * 1000, ((lat - from.lat) / (to.lat - from.lat)) * 640];
  const mark = (at) => { const [x, y] = spot(at); return { left: `${x / 10}%`, top: `${y / 6.4}%` }; };
  const way = trip.route.map((at) => spot(at).map((value) => value.toFixed(1)).join(' ')).join('L');
  return (
    <div class="map" role="img" aria-label={`Map of the way from ${trip.place.name} to ${trip.door.line}`}>
      <svg viewBox="0 0 1000 640" aria-hidden="true">
        <rect width="1000" height="640" fill="#fff" />
        {blocks.map(({ key, ...place }) => <Block key={key} {...place} park={parks.includes(key)} />)}
        <path d="M0 552C140 536 260 566 420 552S700 534 830 548 960 556 1000 546V640H0Z" fill="#b5dfe6" />
        <path d="M60 596C100 588 130 604 170 596M420 612C460 604 490 620 530 612M780 592C820 584 850 600 890 592" fill="none" stroke="#fff" stroke-width="4" stroke-linecap="round" opacity=".8" />
        <path d={`M${way}`} fill="none" stroke="#fff" stroke-width="14" stroke-linejoin="round" stroke-linecap="round" />
        <path d={`M${way}`} fill="none" stroke="#5b1a4a" stroke-width="7" stroke-linejoin="round" stroke-linecap="round" />
        {streets.map(([name, x, y]) => <text key={name} x={x} y={y + 2} font-size="13" font-weight="600" fill="#8a7582" stroke="#fff" stroke-width="9" stroke-linejoin="round" paint-order="stroke" font-family="system-ui, sans-serif">{name}</text>)}
      </svg>
      <span class="mark" style={mark(trip.place.at)}><Pot /></span>
      <span class="mark door" style={mark(trip.door.at)}><House /></span>
      <span class="mark bike" style={mark(trip.courier.at)}><Bike size={26} /></span>
    </div>
  );
}
