import { deflateSync } from 'node:zlib';
import { mkdirSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

/* global Buffer, process */

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buffer) {
  let crc = 0xffffffff;
  for (const byte of buffer) crc = CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length, 0);
  const typeBuffer = Buffer.from(type, 'ascii');
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([typeBuffer, data])), 0);
  return Buffer.concat([length, typeBuffer, data, crc]);
}

function png(width, height, pixels) {
  const signature = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const scanlines = [];
  for (let y = 0; y < height; y += 1) {
    scanlines.push(0);
    for (let x = 0; x < width; x += 1) {
      const index = (y * width + x) * 4;
      scanlines.push(pixels[index], pixels[index + 1], pixels[index + 2], pixels[index + 3]);
    }
  }
  return Buffer.concat([
    signature,
    chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(Buffer.from(scanlines), { level: 9 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

function createCanvas(size) {
  return Buffer.alloc(size * size * 4);
}

function setPixel(canvas, size, x, y, color) {
  if (x < 0 || y < 0 || x >= size || y >= size) return;
  const index = (y * size + x) * 4;
  canvas[index] = color[0];
  canvas[index + 1] = color[1];
  canvas[index + 2] = color[2];
  canvas[index + 3] = color[3];
}

function fillPolygon(canvas, size, points, color) {
  let minX = Infinity;
  let maxX = -Infinity;
  let minY = Infinity;
  let maxY = -Infinity;
  for (const [x, y] of points) {
    minX = Math.min(minX, x);
    maxX = Math.max(maxX, x);
    minY = Math.min(minY, y);
    maxY = Math.max(maxY, y);
  }
  for (let y = Math.max(0, minY); y <= Math.min(size - 1, maxY); y += 1) {
    for (let x = Math.max(0, minX); x <= Math.min(size - 1, maxX); x += 1) {
      let inside = false;
      for (let i = 0, j = points.length - 1; i < points.length; j = i, i += 1) {
        const [xi, yi] = points[i];
        const [xj, yj] = points[j];
        if (yi > y !== yj > y && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi) {
          inside = !inside;
        }
      }
      if (inside) setPixel(canvas, size, x, y, color);
    }
  }
}

function drawArt(canvas, size, scale) {
  const cx = size / 2;
  const cy = size / 2;
  const s = (size * scale) / 512;
  const polygon = (points) => points.map(([x, y]) => [cx + (x - 256) * s, cy + (y - 256) * s]);
  const background = [16, 17, 14, 255];
  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) setPixel(canvas, size, x, y, background);
  }
  fillPolygon(
    canvas,
    size,
    polygon([
      [100, 8],
      [139, 71],
      [105, 71],
      [99, 61],
      [38, 170],
      [4, 170],
    ]),
    [217, 218, 220, 255]
  );
  fillPolygon(
    canvas,
    size,
    polygon([
      [129, 86],
      [148, 86],
      [169, 123],
      [134, 123],
      [125, 109],
    ]),
    [217, 218, 220, 255]
  );
  fillPolygon(
    canvas,
    size,
    polygon([
      [132, 138],
      [177, 138],
      [197, 170],
      [112, 170],
    ]),
    [217, 218, 220, 255]
  );
  fillPolygon(
    canvas,
    size,
    polygon([
      [106, 86],
      [142, 86],
      [94, 170],
      [56, 170],
    ]),
    [255, 201, 60, 255]
  );
}

function writeIcon(name, size, scale) {
  const canvas = createCanvas(size);
  drawArt(canvas, size, scale);
  writeFileSync(resolve(process.cwd(), 'public/icons', name), png(size, size, canvas));
}

mkdirSync(resolve(process.cwd(), 'public/icons'), { recursive: true });
writeIcon('icon-192.png', 192, 0.92);
writeIcon('icon-512.png', 512, 0.92);
writeIcon('icon-180.png', 180, 0.92);
writeIcon('maskable-512.png', 512, 0.72);
