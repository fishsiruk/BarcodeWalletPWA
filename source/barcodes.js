// Barcode rendering, no third-party code.
// QR: byte mode, error correction M, versions 1-40
// (same choices as Android QrLogic: EC M, quiet zone 4).
// EC block table + alignment centres extracted from the
// ZXing version Android ships (core 3.5.3).
// 1D: CODE_128 (B/C), CODE_39, CODE_93, EAN_13, EAN_8,
// UPC_A, UPC_E, ITF, CODABAR. AZTEC / DATA_MATRIX /
// PDF_417 are not rendered in PWA v0.1 — the original
// image + value text are shown instead (never faked).

const EC_M = [
[10,1,16],[16,1,28],[26,1,44],[18,2,32],[24,2,43],[16,4,27],
[18,4,31],[22,2,38,2,39],[22,3,36,2,37],[26,4,43,1,44],
[30,1,50,4,51],[22,6,36,2,37],[22,8,37,1,38],[24,4,40,5,41],
[24,5,41,5,42],[28,7,45,3,46],[28,10,46,1,47],[26,9,43,4,44],
[26,3,44,11,45],[26,3,41,13,42],[28,17,42],[28,17,46],
[28,4,47,14,48],[28,6,45,14,46],[28,8,47,13,48],
[28,19,46,4,47],[28,22,45,3,46],[28,3,45,23,46],
[28,21,45,7,46],[28,19,47,10,48],[28,2,46,29,47],
[28,10,46,23,47],[28,14,46,21,47],[28,14,46,23,47],
[28,12,47,26,48],[28,6,47,34,48],[28,29,46,14,47],
[28,13,46,32,47],[28,40,47,7,48],[28,18,47,31,48]];
const ALIGN = [
[],[6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],
[6,26,46],[6,28,50],[6,30,54],[6,32,58],[6,34,62],
[6,26,46,66],[6,26,48,70],[6,26,50,74],[6,30,54,78],
[6,30,56,82],[6,30,58,86],[6,34,62,90],[6,28,50,72,94],
[6,26,50,74,98],[6,30,54,78,102],[6,28,54,80,106],
[6,32,58,84,110],[6,30,58,86,114],[6,34,62,90,118],
[6,26,50,74,98,122],[6,30,54,78,102,126],
[6,26,52,78,104,130],[6,30,56,82,108,134],
[6,34,60,86,112,138],[6,30,58,86,114,142],
[6,34,62,90,118,146],[6,30,54,78,102,126,150],
[6,24,50,76,102,128,154],[6,28,54,80,106,132,158],
[6,32,58,84,110,136,162],[6,26,54,82,110,138,166],
[6,30,58,86,114,142,170]];
const REMAINDER_BITS = [
0,7,7,7,7,7,0,0,0,0,0,0,0,3,3,3,3,3,3,3,
4,4,4,4,4,4,4,3,3,3,3,3,3,3,0,0,0,0,0,0];

// GF(256) with primitive 0x11d
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x; GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
}
function gfMul(a, b) {
  return a && b ? GF_EXP[GF_LOG[a] + GF_LOG[b]] : 0;
}
function rsGenerator(degree) {
  let poly = [1];
  for (let i = 0; i < degree; i++) {
    const next = new Array(poly.length + 1).fill(0);
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= gfMul(poly[j], GF_EXP[i]);
      next[j + 1] ^= poly[j];
    }
    poly = next;
  }
  return poly; // coefficients, highest degree last-ish
}
function rsEncode(data, ecLen) {
  const gen = rsGenerator(ecLen);
  const res = new Array(ecLen).fill(0);
  for (const byte of data) {
    const factor = byte ^ res.shift();
    res.push(0);
    for (let i = 0; i < ecLen; i++) {
      res[i] ^= gfMul(gen[ecLen - 1 - i], factor);
    }
  }
  return res;
}

function qrDataCodewords(version) {
  const e = EC_M[version - 1];
  let total = 0;
  for (let i = 1; i < e.length; i += 2) total += e[i] * e[i + 1];
  return total;
}
function qrCapacityBytes(version) {
  const bits = qrDataCodewords(version) * 8;
  const countBits = version <= 9 ? 8 : 16;
  return Math.floor((bits - 4 - countBits) / 8);
}

export function qrMatrix(text) {
  const data = new TextEncoder().encode(text);
  let version = 0;
  for (let v = 1; v <= 40; v++) {
    if (data.length <= qrCapacityBytes(v)) { version = v; break; }
  }
  if (!version) throw new Error("too much data for QR code");
  const size = version * 4 + 17;
  const totalData = qrDataCodewords(version);

  // Bitstream: mode 0100, count, data, terminator, pad.
  const bits = [];
  const push = (val, n) => {
    for (let i = n - 1; i >= 0; i--) bits.push((val >> i) & 1);
  };
  push(0b0100, 4);
  push(data.length, version <= 9 ? 8 : 16);
  for (const b of data) push(b, 8);
  const capBits = totalData * 8;
  push(0, Math.min(4, capBits - bits.length));
  while (bits.length % 8) bits.push(0);
  const codewords = [];
  for (let i = 0; i < bits.length; i += 8) {
    let v = 0;
    for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
    codewords.push(v);
  }
  for (let pad = 0xec; codewords.length < totalData; pad ^= 0xec ^ 0x11) {
    codewords.push(pad);
  }

  // Split into blocks, EC, interleave.
  const e = EC_M[version - 1];
  const ecLen = e[0];
  const blocks = [];
  let pos = 0;
  for (let i = 1; i < e.length; i += 2) {
    for (let b = 0; b < e[i]; b++) {
      const dc = codewords.slice(pos, pos + e[i + 1]);
      pos += e[i + 1];
      blocks.push({ data: dc, ec: rsEncode(dc, ecLen) });
    }
  }
  const finalBits = [];
  const maxData = Math.max(...blocks.map((b) => b.data.length));
  for (let i = 0; i < maxData; i++) {
    for (const b of blocks) {
      if (i < b.data.length) pushFinal(b.data[i]);
    }
  }
  for (let i = 0; i < ecLen; i++) {
    for (const b of blocks) pushFinal(b.ec[i]);
  }
  function pushFinal(byte) {
    for (let i = 7; i >= 0; i--) finalBits.push((byte >> i) & 1);
  }
  for (let i = 0; i < REMAINDER_BITS[version - 1]; i++) finalBits.push(0);

  // Matrix with function patterns; -1 = unset.
  const m = Array.from({ length: size }, () => new Int8Array(size).fill(-1));
  const set = (x, y, v) => { if (x >= 0 && x < size && y >= 0 && y < size) m[y][x] = v; };
  const finder = (x0, y0) => {
    for (let dy = -1; dy <= 7; dy++) {
      for (let dx = -1; dx <= 7; dx++) {
        const x = x0 + dx, y = y0 + dy;
        if (x < 0 || x >= size || y < 0 || y >= size) continue;
        const inRing = dx >= 0 && dx <= 6 && dy >= 0 && dy <= 6 &&
          (dx === 0 || dx === 6 || dy === 0 || dy === 6);
        const inCore = dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4;
        set(x, y, inRing || inCore ? 1 : 0);
      }
    }
  };
  finder(0, 0); finder(size - 7, 0); finder(0, size - 7);
  // Timing
  for (let i = 8; i < size - 8; i++) {
    set(i, 6, i % 2 === 0 ? 1 : 0);
    set(6, i, i % 2 === 0 ? 1 : 0);
  }
  // Alignment
  const centers = ALIGN[version - 1];
  for (const cy of centers) {
    for (const cx of centers) {
      const first = centers[0], last = centers[centers.length - 1];
      if ((cx === first && cy === first) ||
          (cx === first && cy === last) ||
          (cx === last && cy === first)) continue;
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) {
          set(cx + dx, cy + dy,
            Math.max(Math.abs(dx), Math.abs(dy)) === 1 ? 0 : 1);
        }
      }
    }
  }
  // Reserve format info + dark module
  for (let i = 0; i < 9; i++) {
    if (m[8][i] === -1) m[8][i] = 0;
    if (m[i][8] === -1) m[i][8] = 0;
  }
  for (let i = 0; i < 8; i++) {
    if (m[8][size - 1 - i] === -1) m[8][size - 1 - i] = 0;
    if (m[size - 1 - i][8] === -1) m[size - 1 - i][8] = 0;
  }
  set(8, size - 8, 1);
  // Version info
  if (version >= 7) {
    let rem = version;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ (((rem >> 11) & 1) ? 0x1f25 : 0);
    const vbits = (version << 12) | (rem & 0xfff);
    for (let i = 0; i < 18; i++) {
      const bit = (vbits >> i) & 1;
      set(Math.floor(i / 3), size - 11 + (i % 3), bit);
      set(size - 11 + (i % 3), Math.floor(i / 3), bit);
    }
  }

  // Place data bits (zigzag), remembering data cells.
  const isData = Array.from({ length: size }, () => new Uint8Array(size));
  let bitIdx = 0;
  let upward = true;
  for (let col = size - 1; col > 0; col -= 2) {
    if (col === 6) col = 5;
    for (let i = 0; i < size; i++) {
      const y = upward ? size - 1 - i : i;
      for (const x of [col, col - 1]) {
        if (m[y][x] === -1) {
          m[y][x] = bitIdx < finalBits.length ? finalBits[bitIdx++] : 0;
          isData[y][x] = 1;
        }
      }
    }
    upward = !upward;
  }

  const maskFn = [
    (x, y) => (x + y) % 2 === 0,
    (x, y) => y % 2 === 0,
    (x, y) => x % 3 === 0,
    (x, y) => (x + y) % 3 === 0,
    (x, y) => (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0,
    (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
    (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
    (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
  ];
  const formatBits = (mask) => {
    const data5 = (0b00 << 3) | mask; // EC level M = 00
    let rem = data5;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ (((rem >> 9) & 1) ? 0x537 : 0);
    return ((data5 << 10) | (rem & 0x3ff)) ^ 0x5412;
  };
  const applyFormat = (mat, mask) => {
    const f = formatBits(mask);
    const bit = (i) => (f >> i) & 1;
    // Around top-left
    const posA = [[8,0],[8,1],[8,2],[8,3],[8,4],[8,5],[8,7],[8,8],
      [7,8],[5,8],[4,8],[3,8],[2,8],[1,8],[0,8]];
    for (let i = 0; i < 15; i++) mat[posA[i][1]][posA[i][0]] = bit(i);
    for (let i = 0; i < 8; i++) mat[8][size - 1 - i] = bit(i);
    for (let i = 8; i < 15; i++) mat[size - 15 + i][8] = bit(i);
    mat[size - 8][8] = 1;
  };
  const penalty = (mat) => {
    let score = 0;
    const lines = [];
    for (let y = 0; y < size; y++) lines.push([...mat[y]]);
    for (let x = 0; x < size; x++) lines.push(mat.map((r) => r[x]));
    for (const line of lines) {
      let run = 1;
      for (let i = 1; i <= size; i++) {
        if (i < size && line[i] === line[i - 1]) run++;
        else {
          if (run >= 5) score += 3 + (run - 5);
          run = 1;
        }
      }
      // Finder-like pattern
      const s = line.join("");
      for (let i = 0; i + 11 <= size; i++) {
        const w = s.substr(i, 11);
        if (w === "10111010000" || w === "00001011101") score += 40;
      }
    }
    for (let y = 0; y < size - 1; y++) {
      for (let x = 0; x < size - 1; x++) {
        const v = mat[y][x];
        if (v === mat[y][x + 1] && v === mat[y + 1][x] && v === mat[y + 1][x + 1]) {
          score += 3;
        }
      }
    }
    let dark = 0;
    for (const row of mat) for (const v of row) if (v === 1) dark++;
    const pct = (dark * 100) / (size * size);
    score += Math.floor(Math.abs(pct - 50) / 5) * 10;
    return score;
  };

  let best = null, bestScore = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    const cand = m.map((r) => Int8Array.from(r));
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        if (isData[y][x] && maskFn[mask](x, y)) cand[y][x] ^= 1;
      }
    }
    applyFormat(cand, mask);
    const sc = penalty(cand);
    if (sc < bestScore) { bestScore = sc; best = cand; }
  }
  return { size, version, modules: best.map((r) => [...r]) };
}
const C128_PATTERNS = [[2, 1, 2, 2, 2, 2], [2, 2, 2, 1, 2, 2], [2, 2, 2, 2, 2, 1], [1, 2, 1, 2, 2, 3], [1, 2, 1, 3, 2, 2], [1, 3, 1, 2, 2, 2], [1, 2, 2, 2, 1, 3], [1, 2, 2, 3, 1, 2], [1, 3, 2, 2, 1, 2], [2, 2, 1, 2, 1, 3], [2, 2, 1, 3, 1, 2], [2, 3, 1, 2, 1, 2], [1, 1, 2, 2, 3, 2], [1, 2, 2, 1, 3, 2], [1, 2, 2, 2, 3, 1], [1, 1, 3, 2, 2, 2], [1, 2, 3, 1, 2, 2], [1, 2, 3, 2, 2, 1], [2, 2, 3, 2, 1, 1], [2, 2, 1, 1, 3, 2], [2, 2, 1, 2, 3, 1], [2, 1, 3, 2, 1, 2], [2, 2, 3, 1, 1, 2], [3, 1, 2, 1, 3, 1], [3, 1, 1, 2, 2, 2], [3, 2, 1, 1, 2, 2], [3, 2, 1, 2, 2, 1], [3, 1, 2, 2, 1, 2], [3, 2, 2, 1, 1, 2], [3, 2, 2, 2, 1, 1], [2, 1, 2, 1, 2, 3], [2, 1, 2, 3, 2, 1], [2, 3, 2, 1, 2, 1], [1, 1, 1, 3, 2, 3], [1, 3, 1, 1, 2, 3], [1, 3, 1, 3, 2, 1], [1, 1, 2, 3, 1, 3], [1, 3, 2, 1, 1, 3], [1, 3, 2, 3, 1, 1], [2, 1, 1, 3, 1, 3], [2, 3, 1, 1, 1, 3], [2, 3, 1, 3, 1, 1], [1, 1, 2, 1, 3, 3], [1, 1, 2, 3, 3, 1], [1, 3, 2, 1, 3, 1], [1, 1, 3, 1, 2, 3], [1, 1, 3, 3, 2, 1], [1, 3, 3, 1, 2, 1], [3, 1, 3, 1, 2, 1], [2, 1, 1, 3, 3, 1], [2, 3, 1, 1, 3, 1], [2, 1, 3, 1, 1, 3], [2, 1, 3, 3, 1, 1], [2, 1, 3, 1, 3, 1], [3, 1, 1, 1, 2, 3], [3, 1, 1, 3, 2, 1], [3, 3, 1, 1, 2, 1], [3, 1, 2, 1, 1, 3], [3, 1, 2, 3, 1, 1], [3, 3, 2, 1, 1, 1], [3, 1, 4, 1, 1, 1], [2, 2, 1, 4, 1, 1], [4, 3, 1, 1, 1, 1], [1, 1, 1, 2, 2, 4], [1, 1, 1, 4, 2, 2], [1, 2, 1, 1, 2, 4], [1, 2, 1, 4, 2, 1], [1, 4, 1, 1, 2, 2], [1, 4, 1, 2, 2, 1], [1, 1, 2, 2, 1, 4], [1, 1, 2, 4, 1, 2], [1, 2, 2, 1, 1, 4], [1, 2, 2, 4, 1, 1], [1, 4, 2, 1, 1, 2], [1, 4, 2, 2, 1, 1], [2, 4, 1, 2, 1, 1], [2, 2, 1, 1, 1, 4], [4, 1, 3, 1, 1, 1], [2, 4, 1, 1, 1, 2], [1, 3, 4, 1, 1, 1], [1, 1, 1, 2, 4, 2], [1, 2, 1, 1, 4, 2], [1, 2, 1, 2, 4, 1], [1, 1, 4, 2, 1, 2], [1, 2, 4, 1, 1, 2], [1, 2, 4, 2, 1, 1], [4, 1, 1, 2, 1, 2], [4, 2, 1, 1, 1, 2], [4, 2, 1, 2, 1, 1], [2, 1, 2, 1, 4, 1], [2, 1, 4, 1, 2, 1], [4, 1, 2, 1, 2, 1], [1, 1, 1, 1, 4, 3], [1, 1, 1, 3, 4, 1], [1, 3, 1, 1, 4, 1], [1, 1, 4, 1, 1, 3], [1, 1, 4, 3, 1, 1], [4, 1, 1, 1, 1, 3], [4, 1, 1, 3, 1, 1], [1, 1, 3, 1, 4, 1], [1, 1, 4, 1, 3, 1], [3, 1, 1, 1, 4, 1], [4, 1, 1, 1, 3, 1], [2, 1, 1, 4, 1, 2], [2, 1, 1, 2, 1, 4], [2, 1, 1, 2, 3, 2], [2, 3, 3, 1, 1, 1, 2]];
const C39_ENCODINGS = [52, 289, 97, 352, 49, 304, 112, 37, 292, 100, 265, 73, 328, 25, 280, 88, 13, 268, 76, 28, 259, 67, 322, 19, 274, 82, 7, 262, 70, 22, 385, 193, 448, 145, 400, 208, 133, 388, 196, 168, 162, 138, 42];
const C93_ENCODINGS = [276, 328, 324, 322, 296, 292, 290, 336, 274, 266, 424, 420, 418, 404, 402, 394, 360, 356, 354, 308, 282, 344, 332, 326, 300, 278, 436, 434, 428, 422, 406, 410, 364, 358, 310, 314, 302, 468, 466, 458, 366, 374, 430, 294, 474, 470, 306, 350];
const UPCEAN_L = [[3, 2, 1, 1], [2, 2, 2, 1], [2, 1, 2, 2], [1, 4, 1, 1], [1, 1, 3, 2], [1, 2, 3, 1], [1, 1, 1, 4], [1, 3, 1, 2], [1, 2, 1, 3], [3, 1, 1, 2]];
const UPCEAN_LG = [[3, 2, 1, 1], [2, 2, 2, 1], [2, 1, 2, 2], [1, 4, 1, 1], [1, 1, 3, 2], [1, 2, 3, 1], [1, 1, 1, 4], [1, 3, 1, 2], [1, 2, 1, 3], [3, 1, 1, 2], [1, 1, 2, 3], [1, 2, 2, 2], [2, 2, 1, 2], [1, 1, 4, 1], [2, 3, 1, 1], [1, 3, 2, 1], [4, 1, 1, 1], [2, 1, 3, 1], [3, 1, 2, 1], [2, 1, 1, 3]];
const CODABAR_ENCODINGS = [3, 6, 9, 96, 18, 66, 33, 36, 48, 72, 12, 24, 69, 81, 84, 21, 26, 41, 11, 14];
const ITF_PATTERNS = [[1, 1, 2, 2, 1], [2, 1, 1, 1, 2], [1, 2, 1, 1, 2], [2, 2, 1, 1, 1], [1, 1, 2, 1, 2], [2, 1, 2, 1, 1], [1, 2, 2, 1, 1], [1, 1, 1, 2, 2], [2, 1, 1, 2, 1], [1, 2, 1, 2, 1], [1, 1, 3, 3, 1], [3, 1, 1, 1, 3], [1, 3, 1, 1, 3], [3, 3, 1, 1, 1], [1, 1, 3, 1, 3], [3, 1, 3, 1, 1], [1, 3, 3, 1, 1], [1, 1, 1, 3, 3], [3, 1, 1, 3, 1], [1, 3, 1, 3, 1]];
const UPCE_PATTERNS = [[56, 52, 50, 49, 44, 38, 35, 42, 41, 37], [7, 11, 13, 14, 19, 25, 28, 21, 22, 26]];
const EAN13_FIRST = [0, 11, 13, 14, 19, 25, 28, 21, 22, 26];

// Each 1D encoder returns an array of module widths
// starting and ending with a bar (bar, space, bar, ...),
// or throws for values the format cannot carry.
function widthsToModules(widths) {
  const out = [];
  let bar = true;
  for (const w of widths) {
    for (let i = 0; i < w; i++) out.push(bar ? 1 : 0);
    bar = !bar;
  }
  return out;
}
export function code128Widths(value) {
  // Subset B for text, C for long digit runs (like ZXing
  // chooseMode simplified): start C if all digits and
  // even length >= 4; switch to C for digit runs >= 6.
  const codes = [];
  const isDigit = (c) => c >= "0" && c <= "9";
  let i = 0;
  let mode;
  const digitRun = (from) => {
    let n = 0;
    while (from + n < value.length && isDigit(value[from + n])) n++;
    return n;
  };
  if (digitRun(0) === value.length && value.length >= 4 &&
      value.length % 2 === 0) {
    mode = "C"; codes.push(105);
  } else { mode = "B"; codes.push(104); }
  while (i < value.length) {
    if (mode === "C") {
      if (digitRun(i) >= 2) {
        codes.push(parseInt(value.substr(i, 2), 10));
        i += 2;
      } else { codes.push(100); mode = "B"; }
    } else {
      const run = digitRun(i);
      if (run >= 6 && (run % 2 === 0 || i + run === value.length)) {
        if (run % 2 === 1) {
          codes.push(value.charCodeAt(i) - 32);
          i++;
        }
        codes.push(99); mode = "C";
      } else {
        const c = value.charCodeAt(i);
        if (c < 32 || c > 127) throw new Error("character not in Code 128");
        codes.push(c - 32);
        i++;
      }
    }
  }
  let check = codes[0];
  for (let k = 1; k < codes.length; k++) check += codes[k] * k;
  codes.push(check % 103);
  codes.push(106);
  const widths = [];
  for (const code of codes) {
    const pat = C128_PATTERNS[code];
    if (code === 106) widths.push(...pat, 2);
    else widths.push(...pat);
  }
  return widths;
}
const C39_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-. $/+%";
export function code39Widths(value) {
  const v = value.toUpperCase();
  const widths = [];
  const emit = (ch) => {
    const idx = ch === "*" ? -1 : C39_ALPHABET.indexOf(ch);
    if (ch !== "*" && idx < 0) throw new Error("character not in Code 39");
    const enc = ch === "*" ? 148 : C39_ENCODINGS[idx];
    for (let i = 8; i >= 0; i--) {
      widths.push(((enc >> i) & 1) ? 2 : 1);
    }
    widths.push(1); // inter-character gap
  };
  emit("*");
  for (const ch of v) emit(ch);
  emit("*");
  widths.pop();
  return widths;
}
const C93_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-. $/+%abcd*";
export function code93Widths(value) {
  const v = value.toUpperCase();
  const codes = [];
  for (const ch of v) {
    const idx = C93_ALPHABET.indexOf(ch);
    if (idx < 0 || idx > 42) throw new Error("character not in Code 93");
    codes.push(idx);
  }
  const check = (weights) => {
    let sum = 0;
    for (let i = 0; i < codes.length; i++) {
      sum += codes[codes.length - 1 - i] * weights[i % weights.length];
    }
    return sum % 47;
  };
  const c = check([1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20]);
  codes.push(c);
  const k = check([1,2,3,4,5,6,7,8,9,10,11,12,13,14,15]);
  codes.push(k);
  const widths = [];
  const emit = (idx) => {
    let enc = C93_ENCODINGS[idx];
    const w = [];
    for (let i = 0; i < 9; i++) { w.push((enc & 1) ? 1 : 0); enc >>= 1; }
    w.reverse();
    // Convert module bits to run widths.
    let run = 1;
    for (let i = 1; i <= 9; i++) {
      if (i < 9 && w[i] === w[i - 1]) run++;
      else { widths.push(run); run = 1; }
    }
  };
  emit(47); // *
  for (const code of codes) emit(code);
  emit(47);
  widths.push(1); // termination bar
  return widths;
}
function upceanDigitWidths(digit, lgIndex) {
  // lgIndex 0..9 = L, 10..19 = G; R = complement of L.
  return UPCEAN_LG[lgIndex];
}
function rWidths(digit) {
  return UPCEAN_L[digit].map((w) => w); // R pattern widths same runs, inverted start
}
export function ean13Widths(value) {
  const v = value.replace(/\D/g, "");
  if (v.length !== 13) throw new Error("EAN-13 needs 13 digits");
  const widths = [1, 1, 1];
  const first = parseInt(v[0], 10);
  const enc = EAN13_FIRST[first];
  for (let i = 0; i < 6; i++) {
    const d = parseInt(v[1 + i], 10);
    const useG = (enc >> (5 - i)) & 1;
    widths.push(...UPCEAN_LG[useG ? d + 10 : d]);
  }
  widths.push(1, 1, 1, 1, 1);
  for (let i = 0; i < 6; i++) {
    const d = parseInt(v[7 + i], 10);
    widths.push(...UPCEAN_L[d]);
  }
  widths.push(1, 1, 1);
  return widths;
}
export function ean8Widths(value) {
  const v = value.replace(/\D/g, "");
  if (v.length !== 8) throw new Error("EAN-8 needs 8 digits");
  const widths = [1, 1, 1];
  for (let i = 0; i < 4; i++) widths.push(...UPCEAN_L[parseInt(v[i], 10)]);
  widths.push(1, 1, 1, 1, 1);
  for (let i = 4; i < 8; i++) widths.push(...UPCEAN_L[parseInt(v[i], 10)]);
  widths.push(1, 1, 1);
  return widths;
}
export function upcaWidths(value) {
  const v = value.replace(/\D/g, "");
  if (v.length !== 12) throw new Error("UPC-A needs 12 digits");
  return ean13Widths("0" + v);
}
export function upceWidths(value) {
  const v = value.replace(/\D/g, "");
  if (v.length !== 8) throw new Error("UPC-E needs 8 digits");
  const numsys = parseInt(v[0], 10);
  if (numsys > 1) throw new Error("UPC-E number system must be 0 or 1");
  const check = parseInt(v[7], 10);
  const enc = UPCE_PATTERNS[numsys][check];
  const widths = [1, 1, 1];
  for (let i = 0; i < 6; i++) {
    const d = parseInt(v[1 + i], 10);
    const useG = (enc >> (5 - i)) & 1;
    widths.push(...UPCEAN_LG[useG ? d + 10 : d]);
  }
  widths.push(1, 1, 1, 1, 1, 1);
  return widths;
}
export function itfWidths(value) {
  const v = value.replace(/\D/g, "");
  if (!v.length || v.length % 2) throw new Error("ITF needs an even number of digits");
  const widths = [1, 1, 1, 1];
  for (let i = 0; i < v.length; i += 2) {
    const bars = ITF_PATTERNS[parseInt(v[i], 10)];
    const spaces = ITF_PATTERNS[parseInt(v[i + 1], 10)];
    for (let j = 0; j < 5; j++) widths.push(bars[j], spaces[j]);
  }
  widths.push(2, 1, 1);
  return widths;
}
const CODABAR_ALPHABET = "0123456789-$:/.+ABCD";
export function codabarWidths(value) {
  let v = value.toUpperCase();
  if (!/^[ABCD]/.test(v)) v = "A" + v;
  if (!/[ABCD]$/.test(v)) v = v + "A";
  const widths = [];
  for (const ch of v) {
    const idx = CODABAR_ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error("character not in Codabar");
    let enc = CODABAR_ENCODINGS[idx];
    const bits = [];
    for (let i = 0; i < 7; i++) { bits.push((enc >> (6 - i)) & 1); }
    for (const b of bits) widths.push(b ? 2 : 1);
    widths.push(1);
  }
  widths.pop();
  return widths;
}

export const RENDERABLE_1D = ["CODE_128", "CODE_39", "CODE_93",
  "EAN_13", "EAN_8", "UPC_A", "UPC_E", "ITF", "CODABAR"];
// Returns {type:"qr",size,modules} or
// {type:"1d",modules:[0/1...]} or throws.
export function renderBarcode(value, format) {
  const fmt = (format || "CODE_128").toUpperCase();
  if (fmt === "QR_CODE") {
    const q = qrMatrix(value);
    return { type: "qr", size: q.size, version: q.version, modules: q.modules };
  }
  let widths;
  switch (fmt) {
    case "CODE_128": widths = code128Widths(value); break;
    case "CODE_39": widths = code39Widths(value); break;
    case "CODE_93": widths = code93Widths(value); break;
    case "EAN_13": widths = ean13Widths(value); break;
    case "EAN_8": widths = ean8Widths(value); break;
    case "UPC_A": widths = upcaWidths(value); break;
    case "UPC_E": widths = upceWidths(value); break;
    case "ITF": widths = itfWidths(value); break;
    case "CODABAR": widths = codabarWidths(value); break;
    default:
      throw new Error(fmt + " cannot be re-rendered in PWA v0.1");
  }
  return { type: "1d", modules: widthsToModules(widths) };
}
