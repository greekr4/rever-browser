// Our own drawings. A dish names a drawing and a tone and the rest is done here. All of
// them look at a table from above or from the front on a sheet of 240 by 160.
const X = 120;
const Y = 82;
const grounds = [
  ['#ffd873', '#ffe39a'],
  ['#ffb59a', '#ffc7b1'],
  ['#bfe0b4', '#cfe9c6'],
  ['#f7b7c5', '#fbcbd5'],
  ['#a9d8dc', '#bfe4e6'],
  ['#d9c6f0', '#e5d7f6'],
  ['#f3c48b', '#f8d6a9'],
];

const dot = (x, y, r, fill, key) => <circle key={key} cx={x} cy={y} r={r} fill={fill} />;
const oval = (x, y, rx, ry, fill, turn = 0, key) => <ellipse key={key} cx={x} cy={y} rx={rx} ry={ry} fill={fill} transform={`rotate(${turn} ${x} ${y})`} />;
const box = (x, y, width, height, r, fill, turn = 0, key) => <rect key={key} x={x} y={y} width={width} height={height} rx={r} fill={fill} transform={`rotate(${turn} ${x + width / 2} ${y + height / 2})`} />;
const line = (d, stroke, width, key) => <path key={key} d={d} fill="none" stroke={stroke} stroke-width={width} stroke-linecap="round" stroke-linejoin="round" />;
const shape = (d, fill, key) => <path key={key} d={d} fill={fill} />;

/** `n` spots that fill a circle evenly. */
const spread = (n, r, draw, turn = 0, x = X, y = Y) => Array.from({ length: n }, (_, i) => {
  const far = r * Math.sqrt((i + 0.5) / n);
  const angle = i * 2.4 + turn;
  return draw(Math.round(x + Math.cos(angle) * far), Math.round(y + Math.sin(angle) * far), i, (i * 47 + turn * 60) % 180);
});
/** `n` spots on a circle. */
const around = (n, r, draw, turn = 0, x = X, y = Y) => Array.from({ length: n }, (_, i) => {
  const angle = (i / n) * Math.PI * 2 + turn;
  return draw(Math.round(x + Math.cos(angle) * r), Math.round(y + Math.sin(angle) * r), i, (angle * 180) / Math.PI);
});
const shade = (y = Y + 5, rx = 74, ry = 70) => <ellipse cx={X} cy={y} rx={rx} ry={ry} fill="#3a1230" opacity=".13" />;
const plate = (r = 66, fill = '#fff', rim = '#efe7e2') => <>{shade(Y + 6, r + 2, r)}{dot(X, Y, r, rim)}{dot(X, Y, r - 3, fill)}{dot(X, Y, r - 14, rim)}{dot(X, Y, r - 15.5, fill)}</>;
const leaf = (x, y, turn, key, fill = '#4f9a4a') => <g key={key} transform={`translate(${x} ${y}) rotate(${turn})`}><path d="M-9 0C-4-7 5-7 10 0 5 7-4 7-9 0Z" fill={fill} /><path d="M-7 0H8" stroke="#fff" stroke-opacity=".35" stroke-width="1.2" /></g>;
const cup = (outer, inner, r = 66) => <>{shade(Y + 6, r + 3, r + 1)}{dot(X, Y, r, outer)}{dot(X, Y, r - 7, inner)}</>;

const pizza = (sauce, cheese, top) => () => (
  <>
    {shade(Y + 6, 76, 72)}
    {dot(X, Y, 72, '#d9924a')}
    {dot(X, Y, 69, '#eab067')}
    {dot(X, Y, 60, sauce)}
    {dot(X, Y, 57, cheese)}
    {spread(9, 50, (x, y, i) => dot(x, y, 7 + (i % 3) * 2, '#fff3c9', i), 1)}
    {top()}
    {[0, 45, 90, 135].map((turn) => <path key={turn} d={`M${X - 69} ${Y}H${X + 69}`} stroke="#c98540" stroke-width="1.6" opacity=".55" transform={`rotate(${turn + 12} ${X} ${Y})`} />)}
  </>
);

const burger = (patty, extra = null, tall = false) => () => {
  const up = tall ? -9 : 0;
  return (
    <>
      <ellipse cx={X} cy="141" rx="70" ry="8" fill="#3a1230" opacity=".16" />
      {shape('M56 118H184V126C184 136 176 140 166 140H74C64 140 56 136 56 126Z', '#e09a4b')}
      {box(52, 106, 136, 16, 8, patty)}
      {tall && <>{shape('M60 97H180L168 108 152 98 132 112 112 98 90 108Z', '#ffc93c')}{box(54, 87, 132, 14, 7, patty)}</>}
      <g transform={`translate(0 ${up * 2})`}>
        {shape('M58 98H182L166 111 148 99 124 116 104 99 84 110Z', '#ffc93c')}
        {box(60, 90, 120, 9, 4, '#e2503f')}
        {extra}
        {shape('M52 88C58 80 66 92 74 86S90 80 98 87 114 93 122 86 138 80 146 87 162 92 170 86 184 80 188 88C190 94 182 96 176 93S160 98 150 94 132 97 122 94 102 98 92 94 72 97 64 94 50 95 52 88Z', '#6cb452')}
        {shape('M58 82C58 48 88 34 120 34S182 48 182 82C182 86 178 86 174 86H66C62 86 58 86 58 82Z', '#eba550')}
        {shape('M70 70C74 52 92 42 112 41', '#eba550')}
        {line('M72 66C78 52 92 45 108 44', '#f8cb86', 5)}
        {[[100, 56], [122, 48], [144, 57], [112, 66], [134, 69], [158, 70]].map(([x, y], i) => oval(x, y, 4, 2.4, '#fff1cf', i * 25, i))}
      </g>
    </>
  );
};

const noodleBowl = (rim, broth, tops) => () => (
  <>
    {cup(rim, broth, 70)}
    {[0, 1, 2, 3, 4, 5].map((i) => line(`M${74 + i * 4} ${70 + i * 11}C${94 + i * 3} ${52 + i * 11} ${120} ${92 + i * 9} ${166 - i * 3} ${66 + i * 12}`, i % 2 ? '#ffe9ae' : '#ffdc8b', 5, i))}
    {tops()}
    {line('M150 6L232 78', '#7a3b22', 5)}
    {line('M164 0L240 66', '#8f4a2c', 5)}
  </>
);
const egg = (x, y, key) => <g key={key}>{oval(x, y, 15, 19, '#fff', 24)}{dot(x + 1, y + 2, 8.5, '#f59a23')}{dot(x - 1, y, 3, '#ffc46b')}</g>;
const rings = (n, r, turn) => spread(n, r, (x, y, i) => <circle key={`r${i}`} cx={x} cy={y} r="4" fill="none" stroke="#6cb452" stroke-width="2.6" />, turn);

const roll = (inner) => (x, y, i) => <g key={i}>{dot(x, y + 3, 21, '#1d1b26')}{dot(x, y, 21, '#24323a')}{dot(x, y, 17.5, '#fff')}{dot(x - 3, y - 1, 7, inner[0])}{dot(x + 5, y + 3, 5, inner[1])}</g>;
const board = <>{box(28, 30, 184, 112, 14, '#3a1230')}{box(28, 26, 184, 110, 14, '#4b4453')}{box(34, 32, 172, 98, 10, '#57505f')}</>;
const rolls = (...inner) => () => (
  <>
    {board}
    {[64, 114, 164].map((x, i) => roll(inner)(x, 60, i))}
    {[64, 114, 164].map((x, i) => roll(inner)(x, 105, i + 3))}
    {spread(5, 7, (x, y, i) => dot(x, y, 5, '#9ecb5a', i), 0, 194, 58)}
    {spread(6, 8, (x, y, i) => oval(x, y, 7, 4, '#f6a9a0', i * 40, i), 0, 194, 104)}
  </>
);
const nigiri = (fish, stripe) => () => (
  <>
    {board}
    {[50, 122].map((x) => [44, 88].map((y) => (
      <g key={`${x}${y}`} transform={`rotate(-8 ${x + 32} ${y + 15})`}>
        {box(x, y + 6, 62, 28, 13, '#fff')}
        {box(x - 4, y, 70, 26, 12, fish)}
        {[12, 28, 44].map((at) => line(`M${x + at} ${y + 3}L${x + at - 7} ${y + 22}`, stripe, 3.4, at))}
      </g>
    )))}
  </>
);

const taco = (fill) => (x, y, turn, key) => (
  <g key={key} transform={`translate(${x} ${y}) rotate(${turn})`}>
    {shape('M-46 20A46 46 0 0 1 46 20Z', '#d98f33')}
    {[-34, -22, -10, 2, 14, 26, 36].map((at, i) => dot(at, -26 + Math.abs(at) * 0.75 + (i % 2) * 5, 10, fill[i % fill.length], i))}
    {shape('M-46 24A46 44 0 0 1 46 24C46 30 40 30 36 30H-36C-40 30-46 30-46 24Z', '#f6bd52')}
    {[[-20, 12], [2, 0], [20, 14], [-4, 18], [30, 22]].map(([a, b], i) => dot(a, b, 2.4, '#dc9a35', i))}
  </g>
);
const tacos = (...fill) => () => (
  <>
    <ellipse cx={X} cy="134" rx="92" ry="9" fill="#3a1230" opacity=".15" />
    {taco(fill)(74, 98, -7, 0)}
    {taco(fill)(170, 98, 7, 1)}
    {taco(fill)(122, 104, 0, 2)}
    {shape('M196 40A20 20 0 0 1 222 66Z', '#8cc63f')}
    {shape('M199 45A15 15 0 0 1 217 63Z', '#dff0a8')}
  </>
);

const curry = (sauce, light, bits) => () => (
  <>
    {cup('#5b1a4a', sauce, 70)}
    {shape(`M${X - 63} ${Y}A63 63 0 0 1 ${X + 20} ${Y - 60}C${X - 4} ${Y - 30} ${X - 6} ${Y + 18} ${X - 22} ${Y + 59}A63 63 0 0 1 ${X - 63} ${Y}Z`, '#fffdf6')}
    {spread(22, 26, (x, y, i) => oval(x, y, 4, 1.8, '#ece5d2', i * 37, i), 0, X - 36, Y - 4)}
    {line(`M${X + 6} ${Y + 40}C${X + 26} ${Y + 20} ${X + 44} ${Y + 30} ${X + 50} ${Y + 6}`, light, 6)}
    {spread(7, 28, (x, y, i) => dot(x, y, 8 - (i % 3), bits, i), 1, X + 26, Y - 4)}
    {leaf(X + 20, Y + 18, 30, 'a')}{leaf(X + 34, Y - 24, -40, 'b')}{leaf(X + 6, Y - 6, 80, 'c')}
  </>
);

const salad = (parts) => () => (
  <>
    {cup('#f7efe6', '#8cc36a', 70)}
    {spread(16, 52, (x, y, i, turn) => leaf(x, y, turn, `l${i}`, i % 3 ? '#5fa84b' : '#a6d274'), 0.4)}
    {parts()}
  </>
);
const slices = (x, y, n, turn, fill, rim) => <g transform={`translate(${x} ${y}) rotate(${turn})`}>{Array.from({ length: n }, (_, i) => <g key={i}>{oval(i * 8, 0, 7, 16, rim, 8)}{oval(i * 8 + 1, 0, 5, 13, fill, 8)}</g>)}</g>;
const tomato = (x, y, key) => <g key={key}>{dot(x, y, 10, '#d93a2f')}{dot(x, y, 7.5, '#f16a55')}{around(3, 3.6, (a, b, i) => dot(a, b, 1.6, '#ffd873', i), 0, x, y)}</g>;

const soup = (color, light, rim = '#fff') => () => (
  <>
    {cup(rim, color, 68)}
    {line(`M${X - 30} ${Y + 6}C${X - 30} ${Y - 34} ${X + 34} ${Y - 34} ${X + 32} ${Y + 2}S${X - 14} ${Y + 32} ${X - 12} ${Y + 6} ${X + 14} ${Y - 12} ${X + 12} ${Y + 4}`, light, 6)}
    {spread(9, 46, (x, y, i) => box(x - 4, y - 4, 8, 8, 2, '#e3b06a', i * 31, i), 2)}
    {leaf(X - 6, Y - 6, 30, 'a')}{leaf(X + 10, Y - 2, 120, 'b')}
  </>
);

const skewer = (y, turn, colors) => (
  <g key={y} transform={`rotate(${turn} ${X} ${y})`}>
    {line(`M34 ${y}H214`, '#c79a63', 4)}
    {colors.map((fill, i) => <g key={i}>{box(58 + i * 21, y - 12, 19, 24, 6, fill)}{line(`M${63 + i * 21} ${y - 7}L${71 + i * 21} ${y + 7}`, '#3a1230', 1.6)}</g>)}
  </g>
);
const skewers = (a, b, c) => () => (
  <>
    {box(26, 26, 190, 116, 18, '#a8683a')}
    {box(26, 22, 190, 116, 18, '#c98850')}
    {skewer(50, -4, [a, b, a, c, a, b])}
    {skewer(82, 2, [c, a, b, a, c, a])}
    {skewer(114, -3, [a, b, a, c, a, b])}
  </>
);

const donut = (x, y, glaze, i) => (
  <g key={i}>
    {dot(x + 2, y + 5, 33, '#3a123022')}
    {dot(x, y, 33, '#d99548')}
    {dot(x, y, 29, glaze)}
    {around(11, 20, (a, b, n) => box(a - 3.5, b - 1.4, 7, 2.8, 1.4, ['#fff', '#ffc93c', '#5b1a4a'][n % 3], n * 53, n), i, x, y)}
    {dot(x, y, 11, '#d99548')}
    {dot(x, y + 1, 8, '#fff6e6')}
  </g>
);
const cookie = (x, y, i) => <g key={i}>{dot(x + 1, y + 5, 28, '#3a123022')}{dot(x, y, 28, '#c98544')}{dot(x - 2, y - 2, 25, '#dc9c58')}{spread(8, 21, (a, b, n) => dot(a, b, 3.6 + (n % 2), '#4a2418', n), i, x, y)}</g>;

const glass = (drink, ice, fruit) => () => (
  <>
    <ellipse cx="124" cy="146" rx="46" ry="7" fill="#3a1230" opacity=".15" />
    {line('M134 60L152 10H168', '#e2503f', 6)}
    {shape('M84 28H164L154 138C153 144 150 146 144 146H104C98 146 95 144 94 138Z', '#ffffffb0')}
    {shape('M88 52H160L152 134C151 138 149 140 145 140H103C99 140 97 138 96 134Z', drink)}
    {box(100, 60, 20, 20, 5, ice, 14)}
    {box(126, 70, 19, 19, 5, ice, -18)}
    {box(106, 92, 18, 18, 5, ice, 32)}
    <g>{dot(86, 38, 21, fruit[0])}{dot(86, 38, 17.5, fruit[1])}{[0, 60, 120].map((turn) => <path key={turn} d="M71 38H101" stroke={fruit[0]} stroke-width="2.4" transform={`rotate(${turn} 86 38)`} />)}</g>
    {line('M100 64L106 128', '#ffffff90', 4)}
  </>
);

const drawings = {
  pizza: pizza('#d9432f', '#ffd873', () => <>{around(6, 38, (x, y, i) => tomato(x, y, i), 0.3)}{around(5, 22, (x, y, i, turn) => leaf(x, y, turn, `b${i}`), 0.9)}</>),
  pepperoni: pizza('#d9432f', '#ffcf5c', () => spread(11, 52, (x, y, i) => <g key={i}>{dot(x, y, 10, '#a92a20')}{dot(x, y, 8, '#cf4736')}{dot(x - 2, y - 2, 2, '#e87a63')}</g>, 0.5)),
  mushroom: pizza('#fff0cf', '#fff6dd', () => spread(10, 50, (x, y, i, turn) => <g key={i} transform={`translate(${x} ${y}) rotate(${turn})`}><path d="M-11 0C-11-12 11-12 11 0 11 3 5 3 4 3V9C4 12-4 12-4 9V3C-5 3-11 3-11 0Z" fill="#a97c55" /><path d="M-7-1C-7-8 7-8 7-1Z" fill="#cfa67e" /></g>, 1)),
  greens: pizza('#7fae4d', '#f6edb7', () => <>{spread(13, 52, (x, y, i, turn) => leaf(x, y, turn, i), 0.2)}{around(5, 30, (x, y, i) => <circle key={`o${i}`} cx={x} cy={y} r="5" fill="none" stroke="#6d7a2b" stroke-width="4" />, 0.6)}</>),
  ham: pizza('#d9432f', '#ffe9ae', () => <>{spread(9, 50, (x, y, i, turn) => <g key={i}>{oval(x, y, 14, 9, '#cf6a72', turn)}{oval(x, y - 1, 11, 6, '#eea0a4', turn)}</g>, 0.8)}{around(6, 28, (x, y, i, turn) => leaf(x, y, turn + 40, `r${i}`), 0.2)}</>),
  cheese: pizza('#ffcf5c', '#ffe08a', () => spread(12, 50, (x, y, i) => dot(x, y, 5 + (i % 4) * 2, ['#fff7dd', '#f4b740', '#fff'][i % 3], i), 2)),
  flatbread: () => (
    <>
      {box(30, 30, 180, 108, 18, '#a8683a')}{box(30, 26, 180, 108, 18, '#c98850')}
      {shape('M52 84C46 50 84 40 122 42S196 48 192 84 150 122 116 120 58 118 52 84Z', '#e3a75c')}
      {shape('M58 82C54 54 88 46 122 48S188 54 185 82 148 115 117 114 62 110 58 82Z', '#f4cd8d')}
      {spread(13, 50, (x, y, i) => oval(Math.round(X + (x - X) * 1.15), Math.round(Y + (y - Y) * 0.6), 7, 5, '#c97f3b', i * 40, i), 1)}
      {spread(9, 44, (x, y, i, turn) => leaf(x, Math.round(Y + (y - Y) * 0.6), turn, `h${i}`), 2.4)}
    </>
  ),
  soup: soup('#e2603a', '#fbe3c4'),
  'green-soup': soup('#8dbb55', '#f4f7dc', '#5b1a4a'),
  bowl: salad(() => <>{tomato(88, 58, 1)}{tomato(146, 116, 2)}{tomato(158, 62, 3)}{slices(100, 104, 4, -20, '#f3e9a5', '#7aa93c')}{egg(130, 74, 4)}{spread(9, 16, (x, y, i) => dot(x, y, 4, '#ffcb3f', i), 0, 90, 84)}</>),
  poke: () => (
    <>
      {cup('#24323a', '#fffdf6', 70)}
      {shape(`M${X} ${Y}L${X + 61} ${Y - 14}A63 63 0 0 0 ${X + 4} ${Y - 63}Z`, '#8cc36a')}
      {spread(10, 18, (x, y, i) => box(x - 7, y - 7, 14, 14, 4, i % 2 ? '#f58a63' : '#ff9f7a', i * 33, i), 0, X - 28, Y - 26)}
      {spread(9, 17, (x, y, i) => box(x - 6, y - 6, 12, 12, 3, '#ffc93c', i * 41, i), 0, X + 26, Y + 30)}
      {slices(X - 44, Y + 26, 5, 24, '#eaf2b4', '#7aa93c')}
      {spread(9, 16, (x, y, i) => dot(x, y, 5, '#c8568d', i), 0, X + 32, Y - 24)}
      {spread(24, 56, (x, y, i) => oval(x, y, 2.4, 1.3, '#3a1230', i * 50, i), 3)}
    </>
  ),
  falafel: salad(() => <>{around(5, 30, (x, y, i) => <g key={i}>{dot(x, y, 15, '#7b4a26')}{dot(x - 2, y - 2, 12, '#a0683a')}{dot(x - 5, y - 4, 3, '#c08d5a')}</g>, 0.5)}{dot(X, Y, 16, '#f7e3bb')}{dot(X, Y, 7, '#e7b45a')}{tomato(172, 100, 1)}{tomato(74, 52, 2)}</>),
  yogurt: () => <>{cup('#f3c48b', '#fffaf2', 66)}{spread(11, 24, (x, y, i) => dot(x, y, 7, ['#5b3b8c', '#d6336c', '#7c5bb0'][i % 3], i), 0, X - 18, Y - 14)}{spread(20, 24, (x, y, i) => box(x - 4, y - 3, 8, 6, 2, i % 2 ? '#d99548' : '#b8763a', i * 37, i), 0, X + 24, Y + 20)}{line(`M${X - 40} ${Y + 34}C${X - 20} ${Y + 14} ${X - 4} ${Y + 44} ${X + 14} ${Y - 10}S${X + 44} ${Y - 30} ${X + 40} ${Y - 34}`, '#f0a52c', 5)}{leaf(X - 12, Y - 32, -30, 'm')}</>,
  burger: burger('#7a3f26'),
  double: burger('#6d351f', null, true),
  chicken: burger('#d6883a', box(56, 86, 128, 10, 5, '#fff3dc')),
  veggie: burger('#8a6a3a', box(58, 84, 124, 9, 4, '#7d3c98')),
  fries: () => (
    <>
      <ellipse cx={X} cy="146" rx="52" ry="7" fill="#3a1230" opacity=".15" />
      {[[80, -16], [90, -11], [99, -7], [108, -3], [117, 1], [126, 4], [135, 8], [144, 12], [152, 17]].map(([x, turn], i) => box(x, 22 + (i % 3) * 9, 12, 84, 3, i % 2 ? '#ffc93c' : '#f7b52e', turn, i))}
      {[[86, -13], [104, -5], [121, 3], [139, 10]].map(([x, turn], i) => box(x, 40 + (i % 2) * 8, 12, 66, 3, '#ffd96b', turn, `f${i}`))}
      {shape('M74 78C90 92 150 92 166 78L156 140C155 145 152 147 148 147H92C88 147 85 145 84 140Z', '#d9432f')}
      {shape('M90 89C106 94 134 94 150 89L147 104C130 109 110 109 93 104Z', '#fff')}
    </>
  ),
  rings: () => <>{plate(68)}{[[94, 62, 24], [146, 64, 25], [120, 104, 25], [120, 74, 18]].map(([x, y, r], i) => <g key={i}><circle cx={x} cy={y} r={r} fill="none" stroke="#b36a24" stroke-width="13" /><circle cx={x - 1} cy={y - 1} r={r} fill="none" stroke="#e9a13f" stroke-width="9" /></g>)}</>,
  ramen: noodleBowl('#d9432f', '#e7a955', () => <>{box(136, 28, 26, 40, 3, '#22403a', 18)}{egg(92, 60, 1)}{egg(118, 50, 2)}{[[150, 98], [128, 112]].map(([x, y], i) => <g key={i}>{oval(x, y, 21, 14, '#a85c3a', -20)}{oval(x, y, 15, 9, '#e5a983', -20)}</g>)}{rings(8, 52, 3)}</>),
  'green-ramen': noodleBowl('#1f7a4d', '#dfe0a0', () => <>{around(6, 44, (x, y, i, turn) => leaf(x, y, turn, i, '#3f8a45'), 0.4)}{[[104, 64], [134, 76], [112, 98]].map(([x, y], i) => box(x, y, 20, 20, 4, '#fffaf0', i * 24, i))}{rings(9, 54, 1)}</>),
  'red-ramen': noodleBowl('#24323a', '#d5472b', () => <>{egg(98, 62, 1)}{spread(16, 24, (x, y, i) => dot(x, y, 5, i % 2 ? '#6d351f' : '#8a4a2c', i), 0, 142, 96)}{spread(8, 50, (x, y, i, turn) => oval(x, y, 7, 2.6, '#a5160f', turn, `c${i}`), 2)}{rings(7, 50, 0)}</>),
  noodles: () => <>{plate(70)}{[0, 1, 2, 3, 4].map((i) => <circle key={i} cx={X + (i % 2) * 3} cy={Y} r={8 + i * 9} fill="none" stroke={i % 2 ? '#e9a84a' : '#f4c26d'} stroke-width="8" stroke-dasharray={`${40 + i * 14} 7`} />)}{[[96, 66, 20], [142, 78, 200], [116, 108, 110]].map(([x, y, turn], i) => <path key={i} d="M-13 4C-13-12 12-14 13 2 8-4-4-4-6 6Z" fill="#f58a63" stroke="#fff1e6" stroke-width="1.6" transform={`translate(${x} ${y}) rotate(${turn})`} />)}{spread(7, 46, (x, y, i, turn) => leaf(x, y, turn, i), 1.4)}{shape('M178 104A22 22 0 0 1 162 138Z', '#8cc63f')}{shape('M175 110A17 17 0 0 1 163 134Z', '#dff0a8')}</>,
  dumplings: () => <>{shade(Y + 6, 74, 72)}{dot(X, Y, 71, '#b87a3d')}{dot(X, Y, 66, '#e0ac68')}{dot(X, Y, 59, '#f0d3a0')}{[0, 1, 2, 3, 4].map((i) => line(`M${X - 52} ${Y - 36 + i * 18}H${X + 52}`, '#dfb878', 2.4, i))}{[...around(5, 34, (x, y, i) => [x, y, i], 0.3), [X, Y, 9]].map(([x, y, i]) => <g key={i}>{oval(x + 1, y + 3, 18, 16, '#3a123022')}{oval(x, y, 18, 16, '#fff7ea', i * 20)}{around(5, 9, (a, b, n) => line(`M${x} ${y}L${a} ${b}`, '#e6cfa9', 2, n), i, x, y)}{dot(x, y, 2.4, '#e6cfa9')}</g>)}</>,
  rolls: rolls('#f58a63', '#8cc63f'),
  tuna: rolls('#d63a4a', '#f7b52e'),
  'green-rolls': rolls('#8cc63f', '#4f9a4a'),
  nigiri: nigiri('#f98b5f', '#ffd0b8'),
  'tuna-nigiri': nigiri('#cf3346', '#ee8290'),
  'egg-nigiri': nigiri('#ffc93c', '#fff0b8'),
  tacos: tacos('#a5472a', '#6cb452', '#e2503f', '#ffd873'),
  'fish-tacos': tacos('#f1c27a', '#c8568d', '#fff3dc', '#8cc63f'),
  'green-tacos': tacos('#6cb452', '#8a6a3a', '#a6d274', '#fff3dc'),
  burrito: () => <>{box(30, 34, 180, 104, 16, '#8f5a34')}{box(30, 30, 180, 104, 16, '#b87a48')}{[[84, 82, -24], [150, 82, -24]].map(([x, y, turn], i) => <g key={i} transform={`translate(${x} ${y}) rotate(${turn})`}>{box(-26, -44, 52, 88, 24, '#f2d09a')}{box(-26, 6, 52, 40, 16, '#dfe3e8')}{line('M-24 12L24 20M-24 26L22 36', '#c3c9d1', 2)}{oval(0, -32, 24, 13, '#e6b878')}{oval(0, -32, 19, 9.5, '#fff3dc')}{spread(9, 13, (a, b, n) => dot(a, Math.round(-32 + (b + 32) * 0.55), 3.6, ['#4a2418', '#6cb452', '#e2503f', '#ffc93c'][n % 4], n), i, 0, -32)}{dot(-14, -14, 2, '#d9a75f')}{dot(8, -8, 2.6, '#d9a75f')}</g>)}</>,
  guacamole: () => <>{shade(Y + 6, 82, 70)}{around(13, 60, (x, y, i, turn) => <path key={i} d="M-17 13L0-18 17 13Z" fill={i % 2 ? '#f2b544' : '#ffcf6b'} stroke="#d99a35" stroke-width="1.4" transform={`translate(${x} ${y}) rotate(${turn + 90})`} />, 0.2)}{dot(X, Y, 45, '#24323a')}{dot(X, Y, 38, '#9ac655')}{spread(8, 28, (x, y, i) => dot(x, y, 6, i % 2 ? '#b8da78' : '#83b13f', i))}{spread(7, 28, (x, y, i) => dot(x, y, 3.4, i % 2 ? '#e2503f' : '#fff', i), 1.1)}{leaf(X + 4, Y - 4, 40, 'a')}</>,
  corn: () => <>{box(26, 26, 188, 112, 18, '#24323a')}{[56, 104].map((y, n) => <g key={y} transform={`rotate(${n ? 5 : -7} ${X} ${y})`}>{line(`M22 ${y}H216`, '#d9b98a', 6)}{box(50, y - 19, 140, 38, 19, '#f3ad28')}{Array.from({ length: 27 }, (_, i) => box(58 + (i % 9) * 14, y - 15 + Math.floor(i / 9) * 10.5, 11, 8.5, 3.4, i % 7 === 3 ? '#a8622a' : '#ffd451', 0, i))}{spread(8, 40, (a, b, i) => dot(a, Math.round(y + (b - Y) * 0.32), 1.8, '#d9432f', i))}</g>)}</>,
  churros: () => <>{box(34, 26, 150, 112, 14, '#fff')}{[[70, -20], [88, -12], [106, -4], [124, 6], [142, 14]].map(([x, turn], i) => <g key={i}>{box(x - 6, 30, 15, 100, 7, '#b36a24', turn)}{box(x - 3, 34, 3, 92, 1.5, '#e0a458', turn)}{box(x + 3, 34, 3, 92, 1.5, '#e0a458', turn)}</g>)}{dot(192, 104, 30, '#fff')}{dot(192, 104, 24, '#4a2418')}{line('M180 100C186 92 198 94 202 100', '#7b4a34', 4)}</>,
  curry: curry('#e8862e', '#ffd9a0', '#c9622a'),
  'red-curry': curry('#a52f1f', '#f3b28a', '#5e2016'),
  'green-curry': curry('#4f8a3c', '#d7e8b2', '#fff7e6'),
  'yellow-curry': curry('#f2b632', '#fff0c0', '#fffaf0'),
  samosas: () => <>{plate(70)}{[[96, 66, -16], [146, 72, 24], [114, 108, 6]].map(([x, y, turn], i) => <g key={i} transform={`translate(${x} ${y}) rotate(${turn})`}><path d="M-34 22L0-30 34 22C24 30-24 30-34 22Z" fill="#c9792f" /><path d="M-26 19L0-22 26 19C18 24-18 24-26 19Z" fill="#e9a852" /><path d="M-29 19C-12 26 12 26 29 19" fill="none" stroke="#a85f20" stroke-width="2" stroke-dasharray="5 4" /></g>)}{leaf(168, 108, 20, 1)}{leaf(74, 100, 140, 2)}</>,
  skewers: skewers('#a5562f', '#e2503f', '#ffc93c'),
  'veggie-skewers': skewers('#fff0cf', '#6cb452', '#e2503f'),
  steak: () => <>{plate(72)}{shape('M66 82C62 54 92 42 122 48S176 54 174 84 140 112 118 106 70 112 66 82Z', '#6d2f22')}{shape('M72 82C69 60 94 49 121 54S168 60 166 83 138 105 118 100 75 104 72 82Z', '#98452f')}{[86, 104, 122, 140].map((x) => line(`M${x} 58L${x - 8} 96`, '#4e1f16', 5, x))}{spread(9, 16, (x, y, i, turn) => leaf(x, y, turn, i), 0, 90, 120)}{shape('M158 98A24 24 0 0 1 134 128Z', '#ffd451')}{shape('M154 103A19 19 0 0 1 135 123Z', '#fff3b0')}</>,
  roast: () => <>{plate(72)}{shape('M74 92C66 60 96 44 124 50 152 48 172 70 164 96 156 118 84 122 74 92Z', '#b5651f')}{shape('M80 88C76 64 100 52 124 57 146 56 162 72 156 92 148 108 88 112 80 88Z', '#dc8a34')}{line('M96 72C106 62 120 62 130 66', '#f4bb70', 6)}{line('M160 98L186 118', '#fff7ea', 9)}{dot(188, 116, 6, '#fff7ea')}{dot(184, 122, 6, '#fff7ea')}{leaf(88, 118, 20, 1)}{leaf(106, 124, 170, 2)}{leaf(124, 122, 10, 3)}</>,
  donuts: () => <>{donut(70, 64, '#f58ab0', 0)}{donut(170, 60, '#7b4a34', 1)}{donut(122, 104, '#ffe08a', 2)}</>,
  cookies: () => <>{cookie(72, 62, 0)}{cookie(168, 60, 1)}{cookie(96, 112, 2)}{cookie(150, 112, 3)}{cookie(120, 74, 4)}</>,
  cake: () => <><ellipse cx={X} cy="134" rx="84" ry="13" fill="#fff" /><ellipse cx={X} cy="131" rx="66" ry="8" fill="#efe7e2" />{shape('M66 72L170 54C178 54 180 60 180 66V128H66Z', '#f7d08a')}{shape('M66 92H180V101H66Z', '#fff6ee')}{shape('M66 110H180V117H66Z', '#e8627c')}{shape('M60 76C60 66 66 64 74 62L166 46C178 44 186 52 184 62V74C184 82 174 82 174 74 174 88 160 88 160 76 160 84 146 86 146 78 146 94 130 92 130 80 130 88 114 88 114 82 114 98 98 96 98 84 98 90 84 90 84 84 84 92 60 92 60 76Z', '#fff6ee')}{shape('M126 50C112 44 112 26 124 20 136 14 152 24 150 38 148 50 138 54 126 50Z', '#d9333f')}{[[122, 32], [134, 28], [142, 38], [130, 42]].map(([x, y], i) => dot(x, y, 1.6, '#ffd873', i))}{leaf(130, 19, -20, 1)}{leaf(142, 19, 30, 2)}</>,
  croissant: () => <><ellipse cx={X} cy="132" rx="86" ry="9" fill="#3a1230" opacity=".14" />{[[52, 108, 20, 15, -48], [72, 84, 26, 22, -34], [168, 84, 26, 22, 34], [188, 108, 20, 15, 48], [96, 72, 30, 27, -14], [144, 72, 30, 27, 14], [120, 68, 28, 31, 0]].map(([x, y, rx, ry, turn], i) => <g key={i}>{oval(x, y, rx, ry, '#b8702a', turn)}{oval(x, y - 2, rx - 3, ry - 4, '#e3a04c', turn)}{oval(x - 2, y - ry * 0.4, rx * 0.5, ry * 0.2, '#f6cd8a', turn)}</g>)}</>,
  'rolls-sweet': () => <>{plate(72)}{[[92, 66], [148, 66], [120, 108]].map(([x, y], i) => <g key={i}>{dot(x, y, 29, '#c07a35')}{dot(x, y, 26, '#eebb74')}{line(`M${x} ${y}C${x + 8} ${y - 8} ${x + 12} ${y + 8} ${x} ${y + 10}S${x - 18} ${y - 6} ${x - 4} ${y - 16} ${x + 24} ${y - 2} ${x + 14} ${y + 16}`, '#8a4a20', 4.6)}{line(`M${x - 18} ${y - 10}L${x + 14} ${y - 18}M${x - 20} ${y + 6}L${x + 20} ${y - 4}M${x - 12} ${y + 20}L${x + 16} ${y + 10}`, '#ffffffd0', 3.6)}</g>)}</>,
  pancakes: () => <><ellipse cx={X} cy="138" rx="88" ry="13" fill="#fff" />{[122, 104, 86, 68].map((y, i) => <g key={y}>{box(58 + (i % 2) * 4, y - 6, 122, 20, 10, '#b8702a')}{box(60 + (i % 2) * 4, y - 9, 118, 18, 9, '#efb765')}</g>)}{shape('M74 58C90 50 156 50 166 58 176 66 160 70 160 78V98C160 106 150 106 150 98V80C150 74 142 74 142 80V88C142 95 132 95 132 88V76C120 70 104 74 102 82V108C102 116 91 116 91 108V78C88 70 62 68 74 58Z', '#a5521a')}{box(106, 40, 28, 18, 4, '#ffe78f', -8)}{dot(84, 50, 7, '#4c5fb0')}{dot(152, 48, 7, '#4c5fb0')}{dot(164, 54, 6, '#d6336c')}</>,
  ice: () => <><ellipse cx={X} cy="146" rx="42" ry="6" fill="#3a1230" opacity=".15" />{dot(94, 62, 27, '#f7b52e')}{dot(148, 62, 27, '#ffe08a')}{dot(121, 42, 28, '#ffc93c')}{line('M104 30C110 22 122 20 130 24', '#fff0b8', 5)}{shape('M64 72H178C176 104 156 122 134 124V136H150C156 136 158 146 150 146H92C84 146 86 136 92 136H108V124C86 122 66 104 64 72Z', '#a9d8dc')}{shape('M76 80H92C94 98 102 108 112 114 92 112 78 98 76 80Z', '#dff2f3')}{leaf(136, 18, -50, 1)}{leaf(146, 24, 0, 2)}</>,
  tea: glass('#c9702a', '#ffffff70', ['#ffc93c', '#fff0a8']),
  lemonade: glass('#ffe37a', '#ffffff90', ['#8cc63f', '#e6f3b5']),
  water: glass('#cfeaf2', '#ffffffb0', ['#ffc93c', '#fff0a8']),
  coffee: () => <>{shade(Y + 7, 74, 70)}{dot(X, Y, 70, '#efe7e2')}{dot(X, Y, 66, '#fff')}{box(160, 70, 44, 24, 12, '#fff')}{box(168, 76, 28, 12, 6, '#efe7e2')}{dot(X, Y, 48, '#efe7e2')}{dot(X, Y, 45, '#fff')}{dot(X, Y, 40, '#8a4a2c')}{dot(X, Y, 36, '#b8733f')}{shape(`M${X} ${Y + 26}C${X - 30} ${Y + 4} ${X - 26} ${Y - 22} ${X - 8} ${Y - 18} ${X - 3} ${Y - 17} ${X} ${Y - 12} ${X} ${Y - 8} ${X} ${Y - 12} ${X + 3} ${Y - 17} ${X + 8} ${Y - 18} ${X + 26} ${Y - 22} ${X + 30} ${Y + 4} ${X} ${Y + 26}Z`, '#fff3dc')}{line(`M${X} ${Y - 2}V${Y + 14}`, '#d9a878', 3)}</>,
};

/** The picture of a dish. `bare` leaves out the table so that it can lie on any ground. */
export function Food({ art, tone = 0, bare = false }) {
  const [ground, light] = grounds[tone % grounds.length];
  const draw = drawings[art] || drawings.bowl;
  return (
    <svg class="food" viewBox={bare ? '34 2 172 160' : '0 0 240 160'} preserveAspectRatio={bare ? 'xMidYMid meet' : 'xMidYMid slice'} aria-hidden="true">
      {!bare && <><rect width="240" height="160" fill={ground} />{tone % 2 ? <circle cx={tone % 3 ? 214 : 22} cy="12" r="78" fill={light} /> : <path d="M-10 118L250 74V170H-10Z" fill={light} />}</>}
      {draw()}
    </svg>
  );
}
