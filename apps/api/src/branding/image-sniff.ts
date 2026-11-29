/**
 * Identifies an uploaded image from its bytes (never from the declared Content-Type or the
 * file name) and reads its pixel size, so oversized images are refused before any browser
 * decodes them. Raster formats only: SVG is text that can carry scripts and is refused.
 */
export type SniffedType = 'image/png' | 'image/jpeg' | 'image/webp' | 'image/x-icon';

export interface SniffedImage {
  contentType: SniffedType;
  width: number;
  height: number;
}

export type SniffResult = { ok: true; image: SniffedImage } | { ok: false; reason: string };

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

function png(data: Buffer): SniffedImage | null {
  // Signature, then the IHDR chunk first: length (4), "IHDR", width (4), height (4).
  if (data.length < 24 || !data.subarray(0, 8).equals(PNG_SIGNATURE)) return null;
  if (data.toString('latin1', 12, 16) !== 'IHDR') return null;
  return { contentType: 'image/png', width: data.readUInt32BE(16), height: data.readUInt32BE(20) };
}

function jpeg(data: Buffer): SniffedImage | null {
  if (data.length < 4 || data[0] !== 0xff || data[1] !== 0xd8 || data[2] !== 0xff) return null;
  // Walk the segments to the first start-of-frame (SOF0..SOF15, except DHT/JPG/DAC).
  let offset = 2;
  while (offset + 9 < data.length) {
    if (data[offset] !== 0xff) return null;
    const marker = data[offset + 1] ?? 0;
    if (marker === 0xff) {
      offset += 1;
      continue;
    }
    const length = data.readUInt16BE(offset + 2);
    if (length < 2) return null;
    const isSof = marker >= 0xc0 && marker <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(marker);
    if (isSof) {
      return {
        contentType: 'image/jpeg',
        height: data.readUInt16BE(offset + 5),
        width: data.readUInt16BE(offset + 7),
      };
    }
    offset += 2 + length;
  }
  return null;
}

function webp(data: Buffer): SniffedImage | null {
  if (data.length < 30) return null;
  if (data.toString('latin1', 0, 4) !== 'RIFF' || data.toString('latin1', 8, 12) !== 'WEBP')
    return null;
  const chunk = data.toString('latin1', 12, 16);
  if (chunk === 'VP8X') {
    return {
      contentType: 'image/webp',
      width: 1 + data.readUIntLE(24, 3),
      height: 1 + data.readUIntLE(27, 3),
    };
  }
  if (chunk === 'VP8 ') {
    return {
      contentType: 'image/webp',
      width: data.readUInt16LE(26) & 0x3fff,
      height: data.readUInt16LE(28) & 0x3fff,
    };
  }
  if (chunk === 'VP8L' && data[20] === 0x2f) {
    const bits = data.readUInt32LE(21);
    return {
      contentType: 'image/webp',
      width: 1 + (bits & 0x3fff),
      height: 1 + ((bits >> 14) & 0x3fff),
    };
  }
  return null;
}

function ico(data: Buffer): SniffedImage | null {
  // ICONDIR: reserved 0, type 1, count >= 1; then the first ICONDIRENTRY (0 means 256 px).
  if (data.length < 22 || data.readUInt16LE(0) !== 0 || data.readUInt16LE(2) !== 1) return null;
  const count = data.readUInt16LE(4);
  if (count < 1 || count > 64 || data.length < 6 + 16 * count) return null;
  return {
    contentType: 'image/x-icon',
    width: data[6] === 0 ? 256 : (data[6] ?? 0),
    height: data[7] === 0 ? 256 : (data[7] ?? 0),
  };
}

function looksLikeSvg(data: Buffer): boolean {
  const head = data.subarray(0, 1024).toString('utf8').trimStart().toLowerCase();
  return head.startsWith('<svg') || head.startsWith('<?xml') || head.includes('<svg');
}

export function sniffImage(
  data: Buffer,
  allowed: readonly string[],
  maxPixels: number,
): SniffResult {
  if (looksLikeSvg(data)) {
    return { ok: false, reason: 'SVG is not accepted (it can contain scripts). Use PNG or JPEG.' };
  }
  const image = png(data) ?? jpeg(data) ?? webp(data) ?? ico(data);
  if (!image) return { ok: false, reason: 'Not a recognized image. Use PNG, JPEG, or WebP.' };
  if (!allowed.includes(image.contentType)) {
    return {
      ok: false,
      reason: `${image.contentType} is not accepted here. Accepted: ${allowed.join(', ')}.`,
    };
  }
  if (image.width < 1 || image.height < 1) return { ok: false, reason: 'The image has no size.' };
  if (image.width > maxPixels || image.height > maxPixels) {
    return {
      ok: false,
      reason: `The image is ${String(image.width)}×${String(image.height)} pixels; the limit is ${String(maxPixels)}×${String(maxPixels)}.`,
    };
  }
  return { ok: true, image };
}
