import { describe, expect, it } from 'vitest';
import { csvCell, csvRow } from '../../src/dashboard/csv.js';
import { containsPattern } from '../../src/dashboard/dashboard.repository.js';
import { imageReference } from '../../src/dashboard/image-reference.js';

describe('CSV', () => {
  it('quotes separators, quotes, and line breaks', () => {
    expect(csvCell('plain')).toBe('plain');
    expect(csvCell('a,b')).toBe('"a,b"');
    expect(csvCell('say "hi"')).toBe('"say ""hi"""');
    expect(csvCell('two\nlines')).toBe('"two\nlines"');
    expect(csvCell(null)).toBe('');
    expect(csvCell(9.8)).toBe('9.8');
  });

  it('neutralizes cells a spreadsheet would evaluate', () => {
    expect(csvCell('=HYPERLINK("http://x")')).toBe(`"'=HYPERLINK(""http://x"")"`);
    expect(csvCell('+1')).toBe("'+1");
    expect(csvCell('-1+2')).toBe("'-1+2");
    expect(csvCell('@SUM(A1)')).toBe("'@SUM(A1)");
    expect(csvCell('\tcmd')).toBe("'\tcmd");
  });

  it('ends rows with CRLF', () => {
    expect(csvRow(['a', 1, null])).toBe('a,1,\r\n');
  });
});

describe('search pattern', () => {
  it('escapes LIKE wildcards', () => {
    expect(containsPattern('50%_off\\')).toBe('%50\\%\\_off\\\\%');
  });
});

describe('image reference', () => {
  it('formats registry, repository, tag, or digest', () => {
    const base = { registry: 'ghcr.io', repository: 'acme/app', tag: '1.0', digest: 'sha256:ab' };
    expect(imageReference(base)).toBe('ghcr.io/acme/app:1.0');
    expect(imageReference({ ...base, tag: '' })).toBe('ghcr.io/acme/app@sha256:ab');
    expect(imageReference({ ...base, registry: '', tag: '', digest: '' })).toBe('acme/app');
  });
});
