'use strict';
/* Strict structural check of a JPEG file, with no dependencies. It does not decode the picture; it refuses everything that is not
   shaped like a real JPEG: a different file type wearing a JPEG start/end marker, truncated files, files that claim an absurd size
   (decompression bombs), and anything with data after the end marker.
   Returns { width, height } or throws Error(reason). */
const SOF_OK = new Set([0xc0, 0xc1, 0xc2]);          // baseline, extended sequential, progressive (Huffman)
const SOF_ANY = new Set([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf]);

function inspectJpeg(buf, limits) {
  const { maxSide = 8192, maxPixels = 40e6, minBytes = 100 } = limits || {};
  const fail = r => { throw new Error(r); };
  if (!Buffer.isBuffer(buf) || buf.length < minBytes) fail('too small to be a photo');
  if (buf[0] !== 0xff || buf[1] !== 0xd8) fail('missing JPEG start');
  if (buf[buf.length - 2] !== 0xff || buf[buf.length - 1] !== 0xd9) fail('missing JPEG end');
  let i = 2, size = null, scans = 0;
  while (i < buf.length) {
    if (buf[i] !== 0xff) fail('unexpected data between JPEG segments');
    while (buf[i] === 0xff) i++;                      // fill bytes
    const m = buf[i++];
    if (m === 0xd9) return i === buf.length ? finish() : fail('data after the JPEG end');
    if (m === 0x00 || m === 0x01 || (m >= 0xd0 && m <= 0xd8)) continue; // stuffing / TEM / RSTn / SOI carry no length
    if (i + 2 > buf.length) fail('truncated segment');
    const len = buf.readUInt16BE(i);
    if (len < 2 || i + len > buf.length) fail('invalid segment length');
    if (SOF_ANY.has(m)) {
      if (!SOF_OK.has(m)) fail('unsupported JPEG type');
      if (size) fail('more than one frame header');
      if (len < 8) fail('invalid frame header');
      const precision = buf[i + 2], height = buf.readUInt16BE(i + 3), width = buf.readUInt16BE(i + 5), comps = buf[i + 7];
      if (precision !== 8 || ![1, 3].includes(comps) || len !== 8 + 3 * comps) fail('invalid frame header');
      if (!width || !height) fail('invalid picture size');
      if (width > maxSide || height > maxSide || width * height > maxPixels) fail('picture dimensions are too large');
      size = { width, height };
    }
    i += len;
    if (m === 0xda) {                                 // SOS: entropy-coded data follows until the next real marker
      if (!size) fail('scan before frame header');
      scans++;
      const start = i;
      while (i < buf.length - 1) {
        if (buf[i] === 0xff && buf[i + 1] !== 0x00 && !(buf[i + 1] >= 0xd0 && buf[i + 1] <= 0xd7)) break;
        i++;
      }
      if (i - start < 8) fail('picture data is missing');
    }
  }
  fail('missing JPEG end');
  function finish() { if (!size || !scans) fail('picture data is missing'); return size; }
}
module.exports = { inspectJpeg };
