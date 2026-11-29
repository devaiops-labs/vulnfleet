import { describe, expect, it } from 'vitest';
import { sniffImage } from '../../src/branding/image-sniff.js';
import {
  icoWithPng,
  jpegHeader,
  makePng,
  pngHeaderOnly,
  SVG_WITH_SCRIPT,
} from '../helpers/images.js';

const LOGO = ['image/png', 'image/jpeg', 'image/webp'];

describe('sniffImage', () => {
  it('identifies PNG, JPEG, and ICO from their bytes, with their pixel size', () => {
    expect(sniffImage(makePng(120, 40, [0, 0, 0]), LOGO, 2048)).toEqual({
      ok: true,
      image: { contentType: 'image/png', width: 120, height: 40 },
    });
    expect(sniffImage(jpegHeader(640, 200), LOGO, 2048)).toEqual({
      ok: true,
      image: { contentType: 'image/jpeg', width: 640, height: 200 },
    });
    expect(sniffImage(icoWithPng(32), ['image/png', 'image/x-icon'], 2048)).toEqual({
      ok: true,
      image: { contentType: 'image/x-icon', width: 32, height: 32 },
    });
  });

  it('identifies WebP (lossless) from its bytes', () => {
    const webp = Buffer.alloc(30);
    webp.write('RIFF', 0, 'latin1');
    webp.write('WEBP', 8, 'latin1');
    webp.write('VP8L', 12, 'latin1');
    webp[20] = 0x2f;
    webp.writeUInt32LE((99 & 0x3fff) | ((49 & 0x3fff) << 14), 21);
    expect(sniffImage(webp, LOGO, 2048)).toEqual({
      ok: true,
      image: { contentType: 'image/webp', width: 100, height: 50 },
    });
  });

  it('refuses SVG, unknown bytes, the wrong type for the slot, and oversized images', () => {
    expect(sniffImage(SVG_WITH_SCRIPT, LOGO, 2048)).toMatchObject({ ok: false, reason: /SVG/ });
    expect(sniffImage(Buffer.from('<html><script>x</script>'), LOGO, 2048)).toMatchObject({
      ok: false,
      reason: /Not a recognized image/,
    });
    expect(sniffImage(icoWithPng(32), LOGO, 2048)).toMatchObject({
      ok: false,
      reason: /image\/x-icon is not accepted/,
    });
    expect(sniffImage(pngHeaderOnly(4096, 10), LOGO, 2048)).toMatchObject({
      ok: false,
      reason: /4096×10 pixels; the limit is 2048×2048/,
    });
    expect(sniffImage(pngHeaderOnly(0, 10), LOGO, 2048)).toMatchObject({ ok: false });
  });
});
