import { describe, expect, it } from 'vitest';
import {
  accentContrastIssues,
  accentForeground,
  contrastRatio,
  updateBrandingSchema,
} from './branding.js';

describe('branding colors', () => {
  it('computes WCAG contrast ratios', () => {
    expect(contrastRatio('#000000', '#ffffff')).toBeCloseTo(21, 1);
    expect(contrastRatio('#2563eb', '#ffffff')).toBeCloseTo(5.17, 2);
  });

  it('accepts accents that stand out in both themes and refuses the rest', () => {
    expect(accentContrastIssues('#2563eb')).toEqual([]);
    expect(accentContrastIssues('#ffcc00')).toEqual([expect.stringMatching(/^Too light/)]);
    expect(accentContrastIssues('#111111')).toEqual([expect.stringMatching(/^Too dark/)]);
  });

  it('picks a readable text color for the accent', () => {
    expect(accentForeground('#2563eb')).toBe('#ffffff');
    expect(accentForeground('#16a34a')).toBe('#0a0a0a');
  });

  it('validates the settings', () => {
    const base = {
      productName: 'Acme Security',
      tagline: '',
      accentColor: '#2563EB',
      defaultTheme: 'dark',
      loginMessage: 'Authorized use only.\nContact the SOC.',
    };
    expect(updateBrandingSchema.parse(base).accentColor).toBe('#2563eb');
    expect(updateBrandingSchema.safeParse({ ...base, productName: '' }).success).toBe(false);
    expect(updateBrandingSchema.safeParse({ ...base, productName: 'A\nB' }).success).toBe(false);
    expect(updateBrandingSchema.safeParse({ ...base, accentColor: 'red' }).success).toBe(false);
    expect(updateBrandingSchema.safeParse({ ...base, accentColor: '#fafafa' }).success).toBe(false);
    expect(updateBrandingSchema.safeParse({ ...base, defaultTheme: 'blue' }).success).toBe(false);
    expect(updateBrandingSchema.safeParse({ ...base, loginMessage: 'x'.repeat(501) }).success).toBe(
      false,
    );
  });
});
