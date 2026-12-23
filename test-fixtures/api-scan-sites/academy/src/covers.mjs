// The cover of each course. Flat shapes in one palette on a sheet of 480 by 360.
const pine = '#1d4a42', moss = '#7f9d63', sky = '#a9c8d6', night = '#1b2540', plum = '#6b2447', rose = '#d8909d';
const mustard = '#e3ad3e', clay = '#c25f3c', sand = '#eadfca', ink = '#1f2a2b', paper = '#f8f5ec';

const range = (count) => Array.from({ length: count }, (_, n) => n);
const n = (value) => Number(value.toFixed(1));
const box = (x, y, w, h, fill, more = '') => `<rect x="${n(x)}" y="${n(y)}" width="${n(w)}" height="${n(h)}" fill="${fill}"${more}/>`;
const dot = (x, y, r, fill) => `<circle cx="${n(x)}" cy="${n(y)}" r="${n(r)}" fill="${fill}"/>`;
const ring = (x, y, r, color, width = 2) => `<circle cx="${n(x)}" cy="${n(y)}" r="${n(r)}" fill="none" stroke="${color}" stroke-width="${width}"/>`;
const line = (d, color, width = 3) => `<path d="${d}" fill="none" stroke="${color}" stroke-width="${width}" stroke-linecap="round" stroke-linejoin="round"/>`;
const shape = (d, fill) => `<path d="${d}" fill="${fill}"/>`;
const curve = (points) => points.map(([x, y], i) => `${i ? 'L' : 'M'}${n(x)} ${n(y)}`).join('');
const wave = (count, at) => curve(range(count).map(at));

const covers = {
  // Eight gatherings seen from the spine with the thread that holds them.
  'bookbinding-by-hand': [clay, [
    ...range(8).map((i) => box(92, 64 + i * 29, 296, 24, i % 2 ? paper : sand, ' rx="12"')),
    ...[150, 240, 330].map((x) => box(x - 13, 52, 26, 256, plum)),
    ...range(7).map((i) => line(`M112 ${76 + i * 29}q-16 14 0 29M368 ${76 + i * 29}q16 14 0 29`, ink, 3)),
  ]],
  // A hole in the cloth with half of the new weave in it.
  'mending-clothes': [pine, [
    dot(240, 180, 128, sand),
    ...range(11).map((i) => { const x = 140 + i * 20, h = Math.sqrt(118 ** 2 - (x - 240) ** 2); return line(`M${x} ${n(180 - h)}V${n(180 + h)}`, moss, 7); }),
    ...range(7).map((i) => { const y = 92 + i * 20, h = Math.sqrt(118 ** 2 - (y - 180) ** 2); return `<path d="M${n(240 - h)} ${y}H${n(240 + h)}" stroke="${clay}" stroke-width="7" stroke-dasharray="20 20" stroke-dashoffset="${i % 2 ? 20 : 0}"/>`; }),
    line('M358 212C410 236 418 292 372 322', clay, 5),
    line('M372 322L318 336', paper, 6),
  ]],
  'bread-and-time': [mustard, [
    `<ellipse cx="240" cy="196" rx="164" ry="112" fill="${clay}"/>`,
    `<ellipse cx="240" cy="184" rx="150" ry="96" fill="#d98549"/>`,
    ...range(5).map((i) => line(`M${132 + i * 44} ${n(214 - Math.abs(i - 2) * -8)}q26 -34 18 -${78 - Math.abs(i - 2) * 14}`, paper, 9)),
    ...range(26).map((i) => dot(60 + ((i * 83) % 372), 24 + ((i * 47) % 40), 1.8, paper)),
  ]],
  'reading-the-night-sky': [night, [
    ...range(9).map((i) => `<circle cx="236" cy="168" r="${26 + i * 24}" fill="none" stroke="${i % 3 ? sky : mustard}" stroke-width="2" stroke-dasharray="${40 + i * 17} ${22 + i * 9}" transform="rotate(${i * 41} 236 168)"/>`),
    dot(236, 168, 5, paper),
    shape('M0 300C70 262 130 282 196 268S330 236 480 284V360H0z', '#0f1628'),
    shape('M352 262l10 -34 10 34zM374 264l8 -24 8 24z', '#0f1628'),
  ]],
  'drawing-plants': ['#e4ead9', [
    line('M240 340C236 260 250 180 236 40', pine, 5),
    ...range(6).map((i) => {
      const y = 296 - i * 44, w = 96 - i * 11, side = i % 2 ? 1 : -1, x = 241 - (i > 3 ? 2 : 0);
      return shape(`M${x} ${y}c${side * w * 0.3} ${-44 + i * 3} ${side * w * 0.9} ${-46 + i * 3} ${side * w * 1.3} ${-34 + i * 2}c${side * -w * 0.2} ${36 - i * 3} ${side * -w * 0.8} ${44 - i * 3} ${side * -w * 1.3} ${34 - i * 2}z`, i % 3 === 1 ? moss : pine)
        + line(`M${x} ${y}q${side * w * 0.6} ${-30 + i * 2} ${side * w * 1.1} ${-33 + i * 2}`, '#e4ead9', 2);
    }),
    shape('M236 44c-12 -14 -8 -26 0 -34c8 8 12 20 0 34z', rose),
  ]],
  'mosses-and-lichens': ['#54624c', [
    ...[[120, 110, 58, sand], [262, 88, 44, moss], [372, 142, 66, mustard], [196, 226, 74, moss], [330, 276, 52, sand], [78, 270, 48, rose]].flatMap(([x, y, r, color]) => [
      line(range(18).map((i) => { const a = (i / 18) * Math.PI * 2, far = r * (0.86 + ((i * 7) % 5) / 16); return `M${x} ${y}l${Math.round(Math.cos(a) * far)} ${Math.round(Math.sin(a) * far)}`; }).join(''), color, 11),
      dot(x, y, r * 0.34, '#54624c'), dot(x, y, r * 0.2, color),
    ]),
  ]],
  // A plan: blocks and a river and one street that was there first.
  'how-cities-grew': [sand, [
    ...range(6).flatMap((row) => range(8).map((column) => box(16 + column * 57, 16 + row * 56, 48, 47, (row * 5 + column * 3) % 7 === 0 ? clay : (row + column * 2) % 5 === 0 ? plum : '#cdbf9f'))),
    line('M-10 262C80 226 150 288 236 246S380 150 500 168', sky, 40),
    line('M58 -10L262 252L420 380', sand, 17),
    dot(214, 190, 34, sand), dot(214, 190, 15, pine),
  ]],
  'a-short-history-of-maps': ['#d6e2dc', [
    ...range(7).map((i) => { const r = 150 - i * 21; return `<path d="${wave(49, (_, k) => { const a = (k / 48) * Math.PI * 2; const far = r * (1 + 0.13 * Math.sin(a * 3 + 1) + 0.07 * Math.cos(a * 5)); return [216 + i * 7 + Math.cos(a) * far * 1.2, 186 - i * 5 + Math.sin(a) * far]; })}z" fill="${i % 2 ? '#bcd0c2' : '#d6e2dc'}" stroke="${pine}" stroke-width="1.8"/>`; }),
    `<path d="M40 318C110 300 120 214 190 220S300 160 404 58" fill="none" stroke="${clay}" stroke-width="4" stroke-dasharray="3 11" stroke-linecap="round"/>`,
    dot(40, 318, 8, clay), line('M394 48l20 20M414 48l-20 20', clay, 6),
  ]],
  'reading-old-handwriting': ['#e9dcc0', [
    ...range(6).map((row) => line(wave(92 - row * 6, (_, k) => [56 + k * 4, 76 + row * 44 + Math.sin(k * 0.8 + row) * (8 + 7 * Math.sin(k * 0.27 + row * 2))]), row === 2 ? plum : ink, 2.6)),
    line('M56 92C40 40 96 26 92 74S64 118 58 88', plum, 4),
    dot(392, 296, 26, plum), ring(392, 296, 17, rose, 3),
  ]],
  'reading-music': [paper, [
    ...range(5).map((i) => line(`M36 ${116 + i * 30}H444`, ink, 2)),
    ...[[84, 236, 0], [146, 206, 1], [208, 176, 1], [270, 191, 0], [332, 131, 2], [394, 161, 0]].map(([x, y, kind]) => `<ellipse cx="${x}" cy="${y}" rx="20" ry="14" transform="rotate(-20 ${x} ${y})" fill="${[ink, clay, mustard][kind]}"/>${line(`M${x + 18} ${y - 6}V${y - 84}`, [ink, clay, mustard][kind], 4)}`),
    line('M164 122L226 92', clay, 12),
  ]],
  'how-to-listen-to-a-quartet': [plum, [
    ...[[mustard, 1.6, 96], [rose, 1, 150], [sky, 1.3, 204], [clay, 0.6, 262]].map(([color, speed, y], i) => line(wave(97, (_, k) => [24 + k * 4.5, y + Math.sin(k * 0.13 * speed + i) * 30 * Math.sin((k / 96) * Math.PI)]), color, 13 - i)),
    ...[96, 150, 204, 262].map((y) => dot(24, y, 8, paper)),
  ]],
  'singing-in-parts': [sky, [
    ...[[pine, 292], [moss, 232], [mustard, 172]].map(([color, y], i) => shape(`M0 ${y}C90 ${y - 70 + i * 20} 160 ${y + 26} 250 ${y - 34}S400 ${y - 90 + i * 8} 480 ${y - 52}V${y + 8}C400 ${y - 30} 340 ${y + 34} 250 ${y + 26}S90 ${y - 8} 0 ${y + 60}z`, color)),
    ...[[96, 96], [212, 74], [350, 48]].map(([x, y]) => dot(x, y, 20, paper)),
  ]],
  'letters-worth-keeping': ['#7f93a8', [
    `<g transform="rotate(-7 240 180)">${box(84, 84, 312, 200, paper, ' rx="5"')}${line('M88 90L240 198L392 90', '#c9bfa8', 4)}${line('M88 280L196 168M392 280L284 168', '#c9bfa8', 3)}${dot(240, 194, 23, clay)}${ring(240, 194, 14, sand, 3)}</g>`,
    `<g transform="rotate(9 366 88)">${box(334, 48, 62, 76, mustard)}${box(341, 55, 48, 62, plum)}${dot(365, 82, 14, rose)}</g>`,
  ]],
  'kitchen-chemistry': ['#f0d9b4', [
    ...range(5).flatMap((row) => range(7).map((column) => {
      const x = 42 + column * 72 + (row % 2) * 36, y = 40 + row * 62;
      const color = ['none', clay, 'none', mustard, 'none', 'none', plum, moss][(row * 3 + column * 5) % 8];
      return `<path d="${curve(range(6).map((k) => [x + 36 * Math.sin((k * Math.PI) / 3), y + 36 * Math.cos((k * Math.PI) / 3)]))}z" fill="${color}" stroke="${ink}" stroke-width="2.5"/>`;
    })),
  ]],
  // Balls that fell through a board of pins.
  'thinking-in-odds': [pine, [
    ...range(7).flatMap((row) => range(row + 1).map((i) => dot(240 + (i - row / 2) * 38, 38 + row * 22, 5, sand))),
    ...[1, 3, 6, 8, 6, 3, 1].flatMap((count, column) => range(count).map((i) => dot(240 + (column - 3) * 38, 336 - i * 18, 8.5, column === 3 ? mustard : sky))),
    line('M240 14L240 38L259 60L240 82L221 104L240 126L240 180', mustard, 3),
  ]],
  'the-mathematics-of-tuning': ['#262a33', [
    ...range(3).map((i) => line(`${wave(121, (_, k) => { const a = (k / 120) * Math.PI * 2; return [240 + 176 * Math.sin(3 * a + (i - 1) * 0.1), 180 + 132 * Math.sin(2 * a)]; })}z`, [mustard, rose, sky][i], 2.6)),
  ]],
};

export const drawings = Object.entries(covers).map(([slug, [ground, parts]]) => [
  slug,
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 480 360"><rect width="480" height="360" fill="${ground}"/>${parts.join('')}</svg>\n`,
]);
