import { describe, expect, it } from 'vitest';
import { formatDateTime, formatNumber } from './format';

describe('format', () => {
  it('formats numbers with the en-US locale', () => {
    expect(formatNumber(1234567)).toBe('1,234,567');
  });

  it('always includes a time zone on timestamps', () => {
    expect(formatDateTime('2026-11-28T20:00:00Z')).toMatch(/(UTC|GMT|[A-Z]{2,4}T)/);
  });

  it('handles invalid input', () => {
    expect(formatDateTime('not a date')).toBe('Invalid date');
  });
});
