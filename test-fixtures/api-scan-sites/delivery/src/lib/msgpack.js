const text = new TextDecoder();

/** Reads a MessagePack body. The types that no service of ours sends are left out. */
export function decode(buffer) {
  const view = new DataView(buffer);
  let at = 0;
  const take = (size, read) => {
    const value = view[read](at);
    at += size;
    return value;
  };
  const string = (size) => {
    const bytes = new Uint8Array(buffer, at, size);
    at += size;
    return text.decode(bytes);
  };
  const list = (size) => Array.from({ length: size }, () => next());
  const map = (size) => {
    const fields = {};
    for (let n = 0; n < size; n += 1) {
      const name = next();
      fields[name] = next();
    }
    return fields;
  };
  function next() {
    const kind = take(1, 'getUint8');
    if (kind < 0x80) return kind;
    if (kind < 0x90) return map(kind & 0x0f);
    if (kind < 0xa0) return list(kind & 0x0f);
    if (kind < 0xc0) return string(kind & 0x1f);
    if (kind >= 0xe0) return kind - 0x100;
    switch (kind) {
      case 0xc0: return null;
      case 0xc2: return false;
      case 0xc3: return true;
      case 0xca: return take(4, 'getFloat32');
      case 0xcb: return take(8, 'getFloat64');
      case 0xcc: return take(1, 'getUint8');
      case 0xcd: return take(2, 'getUint16');
      case 0xce: return take(4, 'getUint32');
      case 0xcf: return Number(take(8, 'getBigUint64'));
      case 0xd0: return take(1, 'getInt8');
      case 0xd1: return take(2, 'getInt16');
      case 0xd2: return take(4, 'getInt32');
      case 0xd3: return Number(take(8, 'getBigInt64'));
      case 0xd9: return string(take(1, 'getUint8'));
      case 0xda: return string(take(2, 'getUint16'));
      case 0xdb: return string(take(4, 'getUint32'));
      case 0xdc: return list(take(2, 'getUint16'));
      case 0xdd: return list(take(4, 'getUint32'));
      case 0xde: return map(take(2, 'getUint16'));
      case 0xdf: return map(take(4, 'getUint32'));
      default: throw new Error(`MessagePack type ${kind} is not known`);
    }
  }
  return next();
}
