import { useEffect, useRef, useState } from 'preact/hooks';
import { get } from '../lib/client.js';
import { useTopic } from '../lib/hooks.js';
import { large, moment, price } from '../lib/format.js';

const SPANS = [['1m', '1m'], ['5m', '5m'], ['15m', '15m'], ['1h', '1H'], ['4h', '4H'], ['1d', '1D']];
const AXIS = 74;
const FOOT = 26;

function draw(canvas, bars, view, cursor) {
  const scale = window.devicePixelRatio || 1;
  const { clientWidth: width, clientHeight: height } = canvas;
  if (canvas.width !== width * scale) canvas.width = width * scale;
  if (canvas.height !== height * scale) canvas.height = height * scale;
  const pen = canvas.getContext('2d');
  pen.setTransform(scale, 0, 0, scale, 0, 0);
  pen.clearRect(0, 0, width, height);
  const plot = width - AXIS;
  const step = plot / view.count;
  const shown = bars.slice(view.from, view.from + view.count);
  if (!shown.length) return null;
  const top = Math.max(...shown.map((bar) => bar[2]));
  const low = Math.min(...shown.map((bar) => bar[3]));
  const most = Math.max(...shown.map((bar) => bar[5]));
  const room = (height - FOOT) * 0.8;
  const y = (value) => 14 + ((top - value) / (top - low || 1)) * (room - 20);
  pen.font = '11px ui-sans-serif, system-ui, sans-serif';
  pen.textBaseline = 'middle';
  for (let line = 0; line <= 5; line += 1) {
    const value = low + ((top - low) * line) / 5;
    pen.fillStyle = '#e8ecf1';
    pen.fillRect(0, Math.round(y(value)), plot, 1);
    pen.fillStyle = '#5d6b7a';
    pen.textAlign = 'left';
    pen.fillText(price(value), plot + 8, y(value));
  }
  const every = Math.ceil(110 / step);
  shown.forEach((bar, i) => {
    const [at, open, high, bottom, close, volume] = bar;
    const x = i * step;
    pen.fillStyle = close >= open ? '#0b8a66' : '#cf3f36';
    pen.fillRect(Math.round(x + step / 2), y(high), 1, Math.max(1, y(bottom) - y(high)));
    pen.fillRect(x + step * 0.16, y(Math.max(open, close)), Math.max(1, step * 0.68), Math.max(1, Math.abs(y(open) - y(close))));
    pen.globalAlpha = 0.22;
    const tall = (volume / most) * (height - FOOT) * 0.15;
    pen.fillRect(x + step * 0.16, height - FOOT - tall, Math.max(1, step * 0.68), tall);
    pen.globalAlpha = 1;
    if ((view.from + i) % every === 0 && x > 30 && x < plot - 40) {
      pen.fillStyle = '#5d6b7a';
      pen.textAlign = 'center';
      pen.fillText(moment(at), x + step / 2, height - FOOT / 2);
    }
  });
  const last = bars[bars.length - 1];
  const level = y(last[4]);
  if (level > 0 && level < height - FOOT) {
    pen.fillStyle = last[4] >= last[1] ? '#0b8a66' : '#cf3f36';
    pen.fillRect(plot, level - 9, AXIS, 18);
    pen.fillStyle = '#fff';
    pen.textAlign = 'left';
    pen.fillText(price(last[4]), plot + 8, level);
  }
  if (cursor && cursor.x < plot && cursor.y < height - FOOT) {
    pen.fillStyle = '#8895a5';
    const index = Math.min(shown.length - 1, Math.floor(cursor.x / step));
    pen.fillRect(Math.round(index * step + step / 2), 0, 1, height - FOOT);
    pen.fillRect(0, Math.round(cursor.y), plot, 1);
    return shown[index];
  }
  return null;
}

export default function Chart({ symbol }) {
  const canvas = useRef(null);
  const older = useRef({ busy: false, done: false });
  const drag = useRef(null);
  const [span, setSpan] = useState('1h');
  const [bars, setBars] = useState([]);
  const [view, setView] = useState({ from: 0, count: 90 });
  const [cursor, setCursor] = useState(null);
  const [legend, setLegend] = useState(null);

  useEffect(() => {
    let live = true;
    older.current = { busy: false, done: false };
    get('/klines', { symbol, interval: span, limit: 180 }).then(({ klines }) => {
      if (!live) return;
      setBars(klines);
      setView((old) => ({ ...old, from: Math.max(0, klines.length - old.count) }));
    }, () => live && setBars([]));
    return () => { live = false; };
  }, [symbol, span]);

  useTopic(`trades:${symbol}`, ({ trades }) => {
    setBars((old) => {
      if (!old.length) return old;
      const [at, open, high, low, , volume] = old[old.length - 1];
      const now = Number(trades[0].price);
      return [...old.slice(0, -1), [at, open, Math.max(high, now), Math.min(low, now), now, volume + Number(trades[0].quantity)]];
    });
  });

  useEffect(() => {
    const paint = () => canvas.current && setLegend(draw(canvas.current, bars, view, cursor));
    paint();
    addEventListener('resize', paint);
    return () => removeEventListener('resize', paint);
  }, [bars, view, cursor]);

  // The bars before the first one come when the view gets near them.
  useEffect(() => {
    if (!bars.length || view.from > 20 || older.current.busy || older.current.done) return;
    older.current.busy = true;
    const mine = older.current;
    get('/klines', { symbol, interval: span, limit: 180, endTime: bars[0][0] }).then(({ klines }) => {
      if (mine !== older.current) return;
      mine.busy = false;
      mine.done = !klines.length;
      setBars((old) => [...klines, ...old]);
      setView((old) => ({ ...old, from: old.from + klines.length }));
    }, () => { mine.busy = false; });
  }, [view.from, bars]);

  const move = (delta) => setView((old) => ({ ...old, from: Math.max(0, Math.min(bars.length - old.count, old.from + delta)) }));
  const zoom = (by) => setView((old) => {
    const count = Math.max(30, Math.min(160, Math.round(old.count * by)));
    return { count, from: Math.max(0, Math.min(bars.length - count, old.from + old.count - count)) };
  });
  const place = (event) => {
    const box = canvas.current.getBoundingClientRect();
    return { x: event.clientX - box.left, y: event.clientY - box.top };
  };
  const bar = legend || bars[bars.length - 1];
  return (
    <div class="chart">
      <div class="bar">
        <div class="tabs small" role="group" aria-label="Interval">
          {SPANS.map(([value, name]) => (
            <button type="button" key={value} aria-pressed={span === value} onClick={() => setSpan(value)}>{name}</button>
          ))}
        </div>
        {bar && (
          <p class="legend">
            <span>O <b>{price(bar[1])}</b></span><span>H <b>{price(bar[2])}</b></span>
            <span>L <b>{price(bar[3])}</b></span><span>C <b>{price(bar[4])}</b></span>
            <span>Vol <b>{large(bar[5])}</b></span>
          </p>
        )}
        <div class="zoom">
          <button type="button" aria-label="Zoom out" onClick={() => zoom(1.35)}>−</button>
          <button type="button" aria-label="Zoom in" onClick={() => zoom(0.74)}>+</button>
        </div>
      </div>
      <canvas
        ref={canvas}
        tabIndex={0}
        aria-label={`Price of ${symbol}. Drag or use the arrow keys to move in time.`}
        onMouseDown={(event) => { drag.current = place(event).x; }}
        onMouseMove={(event) => {
          const at = place(event);
          setCursor(at);
          if (drag.current === null) return;
          const step = (canvas.current.clientWidth - AXIS) / view.count;
          const by = Math.trunc((drag.current - at.x) / step);
          if (by) { move(by); drag.current -= by * step; }
        }}
        onMouseUp={() => { drag.current = null; }}
        onMouseLeave={() => { drag.current = null; setCursor(null); }}
        onWheel={(event) => { event.preventDefault(); move(Math.round((event.deltaX || event.deltaY) / 12)); }}
        onKeyDown={(event) => {
          if (event.key === 'ArrowLeft') move(-10);
          else if (event.key === 'ArrowRight') move(10);
        }}
      />
    </div>
  );
}
