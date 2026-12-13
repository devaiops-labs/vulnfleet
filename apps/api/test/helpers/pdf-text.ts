import { inflateSync } from 'node:zlib';
import type { Test } from 'supertest';

/**
 * The text of a PDF made by PDFKit with the standard fonts, for assertions: every content
 * stream is inflated and the hex strings of its text operators decoded (WinAnsi). Pieces of
 * one TJ array are joined; operators are separated by a new line.
 */
export function pdfText(pdf: Buffer): string {
  const source = pdf.toString('latin1');
  const lines: string[] = [];
  // Each stream is read by its /Length: compressed bytes may contain "endstream" by chance.
  const streams = /\/Length (\d+)[^>]*>>\s*stream\r?\n/g;
  for (const match of source.matchAll(streams)) {
    const start = match.index + match[0].length;
    const data = pdf.subarray(start, start + Number(match[1]));
    let body: string;
    try {
      body = inflateSync(data).toString('latin1');
    } catch {
      continue;
    }
    for (const operator of body.matchAll(/\[([^\]]*)\]\s*TJ|(<[0-9a-fA-F]*>)\s*Tj/g)) {
      const pieces = (operator[1] ?? operator[2] ?? '').match(/<([0-9a-fA-F]*)>/g) ?? [];
      lines.push(
        pieces.map((piece) => Buffer.from(piece.slice(1, -1), 'hex').toString('latin1')).join(''),
      );
    }
  }
  return lines.join('\n');
}

/** Number of pages. */
export function pdfPages(pdf: Buffer): number {
  return pdf.toString('latin1').match(/\/Type \/Page\b/g)?.length ?? 0;
}

/** supertest parser that keeps a binary body (a PDF) as a Buffer. */
type Parser = Extract<Parameters<Test['parse']>[0], (res: never, callback: never) => void>;
export const binaryBody: Parser = (response, callback) => {
  const chunks: Buffer[] = [];
  response.on('data', (chunk: Buffer) => chunks.push(chunk));
  response.on('end', () => {
    callback(null, Buffer.concat(chunks));
  });
};
