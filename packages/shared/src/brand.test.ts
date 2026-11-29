import { describe, expect, it } from 'vitest';
import { BRAND } from './brand.js';

describe('BRAND', () => {
  it('exposes the product name and tagline', () => {
    expect(BRAND.name).toBe('Vulnfleet');
    expect(BRAND.tagline).toBe('Every Trivy report. One fleet-wide view.');
  });

  it('is immutable', () => {
    expect(Object.isFrozen(BRAND)).toBe(true);
  });
});
