// SHA-256 and HMAC over UTF-8 text. The browser's own crypto is not there on plain http.
const K = [];
const H = [];
for (let n = 2; K.length < 64; n += 1) {
  let prime = true;
  for (let d = 2; d * d <= n; d += 1) if (n % d === 0) prime = false;
  if (!prime) continue;
  if (H.length < 8) H.push((Math.sqrt(n) * 2 ** 32) | 0);
  K.push((Math.cbrt(n) * 2 ** 32) | 0);
}

const turn = (x, n) => (x >>> n) | (x << (32 - n));

function sha256(bytes) {
  const size = bytes.length;
  const data = new Uint8Array(((size + 72) >> 6) << 6);
  data.set(bytes);
  data[size] = 0x80;
  const view = new DataView(data.buffer);
  view.setUint32(data.length - 8, Math.floor(size / 2 ** 29));
  view.setUint32(data.length - 4, size << 3);
  const state = H.slice();
  const w = new Int32Array(64);
  for (let at = 0; at < data.length; at += 64) {
    for (let i = 0; i < 16; i += 1) w[i] = view.getInt32(at + i * 4);
    for (let i = 16; i < 64; i += 1) {
      const a = w[i - 15];
      const b = w[i - 2];
      w[i] = (w[i - 16] + (turn(a, 7) ^ turn(a, 18) ^ (a >>> 3)) + w[i - 7] + (turn(b, 17) ^ turn(b, 19) ^ (b >>> 10))) | 0;
    }
    let [a, b, c, d, e, f, g, h] = state;
    for (let i = 0; i < 64; i += 1) {
      const one = (h + (turn(e, 6) ^ turn(e, 11) ^ turn(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
      const two = ((turn(a, 2) ^ turn(a, 13) ^ turn(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      [h, g, f, e, d, c, b, a] = [g, f, e, (d + one) | 0, c, b, a, (one + two) | 0];
    }
    [a, b, c, d, e, f, g, h].forEach((value, i) => { state[i] = (state[i] + value) | 0; });
  }
  const out = new Uint8Array(32);
  const words = new DataView(out.buffer);
  state.forEach((value, i) => words.setInt32(i * 4, value));
  return out;
}

const utf8 = (text) => new TextEncoder().encode(text);

export function hmac(secret, text) {
  let key = utf8(secret);
  if (key.length > 64) key = sha256(key);
  const pad = (byte, rest) => {
    const block = new Uint8Array(64 + rest.length).fill(byte, 0, 64);
    key.forEach((value, i) => { block[i] ^= value; });
    block.set(rest, 64);
    return sha256(block);
  };
  return Array.from(pad(0x5c, pad(0x36, utf8(text))), (byte) => byte.toString(16).padStart(2, '0')).join('');
}
