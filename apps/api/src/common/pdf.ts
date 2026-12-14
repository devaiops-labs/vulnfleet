import type { Response } from 'express';
import PDFDocument from 'pdfkit';

/**
 * Small layer over PDFKit for the PDF reports (docs/adr/0022): a header with the branding,
 * label/value lines, headline tiles, horizontal bars, and tables that continue on the next
 * page with their header. Only the PDF standard fonts are used (Helvetica): nothing is read
 * from disk or the network, and text is reduced to what those fonts can print.
 */
export type Pdf = PDFKit.PDFDocument;

export const INK = '#111827';
export const MUTED = '#6b7280';
export const LINE = '#e5e7eb';
export const SUBTLE = '#f9fafb';
const DEFAULT_ACCENT = '#2563eb';
const HEX = /^#[0-9a-f]{6}$/i;

/** Severity colors of the web (index.css, light theme); the label is always printed too. */
export const SEVERITY_COLOR = {
  CRITICAL: '#9e1618',
  HIGH: '#cc3430',
  MEDIUM: '#e36c61',
  LOW: '#f19f95',
  UNKNOWN: '#a3a3a3',
} as const;

/** Categorical slots in fixed order (validated palette, light); "Other" is gray. */
export const SERIES = ['#257de0', '#f47230', '#00b894', '#f2a600', '#ee7fac', '#008a17'] as const;
export const OTHER = '#a3a3a3';

/**
 * Text the standard fonts can print (WinAnsi): accents are kept where Latin-1 has them,
 * other characters become "?", control characters are dropped.
 */
export function pdfText(value: string | null | undefined): string {
  if (!value) return '';
  let out = '';
  for (const char of value.normalize('NFC')) {
    const code = char.codePointAt(0) ?? 0;
    if (code === 0x09 || code === 0x0a) out += ' ';
    else if (code < 0x20 || (code >= 0x7f && code < 0xa0)) continue;
    else if (code <= 0xff) out += char;
    else {
      const plain = char.normalize('NFKD').replace(/[̀-ͯ]/g, '');
      out += /^[\u0020-\u00ff]+$/.test(plain) ? plain : '?';
    }
  }
  return out;
}

export function accentOf(color: string | null | undefined): string {
  return color && HEX.test(color) ? color : DEFAULT_ACCENT;
}

const numberFormat = new Intl.NumberFormat('en-US');
export const n = (value: number): string => numberFormat.format(value);

const dateFormat = new Intl.DateTimeFormat('en-US', {
  dateStyle: 'medium',
  timeStyle: 'short',
  timeZone: 'UTC',
});
export const formatDate = (date: Date): string => `${dateFormat.format(date)} UTC`;

/** The logo configured in Branding, when PDF can embed it (PNG or JPEG). */
export interface PdfLogo {
  data: Buffer;
}

/** Identity printed on the pages: the configured logo (or the built-in mark). */
export interface PdfBrand {
  tagline: string;
  accent: string;
  logo: PdfLogo | null;
}

export interface PdfMeta {
  title: string;
  productName: string;
  author: string;
  landscape?: boolean;
  /**
   * A header on every page: the logo on the left, the title and `subject` on the right, over
   * a line in the accent color. `cover` leaves the first page without the header and footer.
   * The product name is not printed: the report is about the project, not the tool.
   */
  running?: { brand: PdfBrand; subject: string; cover?: boolean };
}

/** The built-in mark (the favicon): a dark rounded square with a sky-blue V. */
function drawMark(doc: Pdf, x: number, y: number, size: number): void {
  const unit = size / 32;
  doc.save();
  doc.roundedRect(x, y, size, size, 7 * unit).fill('#0f172a');
  doc
    .moveTo(x + 8 * unit, y + 10 * unit)
    .lineTo(x + 16 * unit, y + 23 * unit)
    .lineTo(x + 24 * unit, y + 10 * unit)
    .lineWidth(3.2 * unit)
    .lineCap('round')
    .lineJoin('round')
    .strokeColor('#38bdf8')
    .stroke();
  doc.restore();
}

/**
 * The configured logo scaled to `height` (at most `maxWidth` wide), or the built-in mark
 * when there is none or it cannot be read. Returns the width used.
 */
export function drawLogo(
  doc: Pdf,
  logo: PdfLogo | null,
  x: number,
  y: number,
  height: number,
  maxWidth = height * 6,
): number {
  if (logo) {
    try {
      // PDFKit decodes the image once; its typings do not declare openImage().
      const image = (
        doc as unknown as { openImage(data: Buffer): { width: number; height: number } }
      ).openImage(logo.data);
      const scale = Math.min(height / image.height, maxWidth / image.width);
      const width = image.width * scale;
      doc.image(image as unknown as Buffer, x, y + (height - image.height * scale) / 2, { width });
      return width;
    } catch {
      // Not an image PDFKit can embed: fall back to the built-in mark.
    }
  }
  drawMark(doc, x, y, height);
  return height;
}

/** Content width between the margins. */
export function contentWidth(doc: Pdf): number {
  return doc.page.width - doc.page.margins.left - doc.page.margins.right;
}

function bottom(doc: Pdf): number {
  return doc.page.height - doc.page.margins.bottom;
}

/**
 * Cuts `text` (already through pdfText) to one line of `width` points in the current font,
 * ending in "..." when cut. PDFKit's own `lineBreak: false` still wraps a word longer than
 * the width (an image reference, a long namespace), which drew over the next line.
 */
export function fitLine(doc: Pdf, text: string, width: number): string {
  const room = Math.max(0, width - 1);
  if (doc.widthOfString(text) <= room) return text;
  const ellipsis = '...';
  let low = 0;
  let high = text.length;
  while (low < high) {
    const middle = Math.ceil((low + high) / 2);
    if (doc.widthOfString(`${text.slice(0, middle)}${ellipsis}`) <= room) low = middle;
    else high = middle - 1;
  }
  return `${text.slice(0, low).trimEnd()}${ellipsis}`;
}

/** Starts a new page when less than `height` is left. */
export function ensureSpace(doc: Pdf, height: number): void {
  if (doc.y + height > bottom(doc)) doc.addPage();
}

/**
 * Builds a PDF in memory. `draw` lays out the content; the footer (product, title, page
 * numbers) is added to every page afterwards.
 */
export function renderPdf(meta: PdfMeta, draw: (doc: Pdf) => void): Promise<Buffer> {
  const doc = new PDFDocument({
    size: 'A4',
    layout: meta.landscape ? 'landscape' : 'portrait',
    margins: { top: meta.running ? 66 : 40, bottom: 48, left: 40, right: 40 },
    bufferPages: true,
    info: {
      Title: pdfText(meta.running ? `${meta.title}: ${meta.running.subject}` : meta.title),
      Author: pdfText(meta.author),
      Creator: pdfText(meta.productName),
      Producer: pdfText(meta.productName),
    },
  });
  const chunks: Buffer[] = [];
  const done = new Promise<Buffer>((resolve, reject) => {
    doc.on('data', (chunk: Buffer) => chunks.push(chunk));
    doc.on('end', () => {
      resolve(Buffer.concat(chunks));
    });
    doc.on('error', reject);
  });
  doc.font('Helvetica').fontSize(10).fillColor(INK);
  draw(doc);
  const range = doc.bufferedPageRange();
  for (let index = range.start; index < range.start + range.count; index += 1) {
    if (meta.running?.cover && index === range.start) continue;
    doc.switchToPage(index);
    const y = doc.page.height - 30;
    const left = doc.page.margins.left;
    const width = contentWidth(doc);
    if (meta.running) {
      const { brand, subject } = meta.running;
      const top = doc.page.margins.top;
      doc.page.margins.top = 0;
      drawLogo(doc, brand.logo, left, 20, 20);
      doc.font('Helvetica').fontSize(8.5).fillColor(MUTED);
      doc.text(
        fitLine(doc, pdfText(`${meta.title}  |  ${subject}`), width / 2),
        left + width / 2,
        26,
        {
          width: width / 2,
          align: 'right',
          lineBreak: false,
        },
      );
      doc.rect(left, 46, width, 1.5).fill(brand.accent);
      doc.page.margins.top = top;
    }
    // Below the bottom margin: lift it so the footer does not open a new page.
    const margin = doc.page.margins.bottom;
    doc.page.margins.bottom = 0;
    doc.font('Helvetica').fontSize(8).fillColor(MUTED);
    doc
      .text(fitLine(doc, pdfText(meta.title), width / 2), left, y, {
        width: width / 2,
        lineBreak: false,
      })
      .text(`Page ${String(index + 1)} of ${String(range.count)}`, left + width / 2, y, {
        width: width / 2,
        align: 'right',
        lineBreak: false,
      });
    doc.page.margins.bottom = margin;
  }
  doc.end();
  return done;
}

/** Label/value lines (cluster, namespace, filters, generated). */
export function metaLines(doc: Pdf, lines: readonly (readonly [string, string])[]): void {
  const left = doc.page.margins.left;
  const labelWidth = 90;
  const width = contentWidth(doc) - labelWidth;
  for (const [label, value] of lines) {
    const y = doc.y;
    doc.font('Helvetica').fontSize(9.5).fillColor(MUTED).text(pdfText(label), left, y, {
      width: labelWidth,
    });
    doc
      .font('Helvetica')
      .fontSize(9.5)
      .fillColor(INK)
      .text(pdfText(value), left + labelWidth, y, { width });
    doc.y = Math.max(doc.y, y + 13);
  }
  doc.moveDown(0.6);
}

export interface Tile {
  value: number | string;
  label: string;
  /** A small square of this color before the label (severity, series). */
  mark?: string;
}

/** A row of headline numbers, wrapping to more rows when needed. */
export function tiles(doc: Pdf, items: readonly Tile[], perRow = items.length): void {
  const left = doc.page.margins.left;
  const gap = 8;
  const width = (contentWidth(doc) - gap * (perRow - 1)) / perRow;
  const height = 46;
  for (let start = 0; start < items.length; start += perRow) {
    ensureSpace(doc, height + gap);
    const y = doc.y;
    items.slice(start, start + perRow).forEach((tile, index) => {
      const x = left + index * (width + gap);
      doc.roundedRect(x, y, width, height, 4).lineWidth(0.75).strokeColor(LINE).stroke();
      const value = typeof tile.value === 'number' ? n(tile.value) : tile.value;
      doc.font('Helvetica-Bold').fontSize(16).fillColor(INK);
      doc.text(fitLine(doc, pdfText(value), width - 18), x + 9, y + 8, {
        width: width - 18,
        lineBreak: false,
      });
      let labelX = x + 9;
      if (tile.mark) {
        doc.rect(labelX, y + 31, 6, 6).fill(tile.mark);
        labelX += 10;
      }
      const labelWidth = x + width - 9 - labelX;
      doc.font('Helvetica').fontSize(8).fillColor(MUTED);
      doc.text(fitLine(doc, pdfText(tile.label), labelWidth), labelX, y + 30, {
        width: labelWidth,
        lineBreak: false,
      });
    });
    doc.y = y + height + gap;
  }
  doc.x = left;
  doc.moveDown(0.4);
}

/** A section heading, kept with at least `keep` points of what follows. */
export function section(doc: Pdf, title: string, meta?: string, keep = 60): void {
  ensureSpace(doc, 24 + keep);
  const left = doc.page.margins.left;
  doc.moveDown(0.4);
  const y = doc.y;
  doc.font('Helvetica-Bold').fontSize(12).fillColor(INK).text(pdfText(title), left, y);
  if (meta) {
    doc
      .font('Helvetica')
      .fontSize(8.5)
      .fillColor(MUTED)
      .text(pdfText(meta), left, y + 2, { width: contentWidth(doc), align: 'right' });
  }
  doc.y = y + 18;
}

export interface Bar {
  label: string;
  value: number;
  color?: string;
}

/**
 * Horizontal bars scaled to the largest value, with the value printed after each bar
 * (one series: no legend). Bars start at the same baseline and have rounded ends. A long
 * label (an image reference) wraps, and its row grows to fit it: nothing is cut, nothing
 * overlaps the next row.
 */
export function bars(
  doc: Pdf,
  items: readonly Bar[],
  options: { x?: number; width?: number; labelWidth?: number; color?: string } = {},
): void {
  const x = options.x ?? doc.page.margins.left;
  const width = options.width ?? contentWidth(doc);
  const labelWidth = options.labelWidth ?? Math.min(150, width * 0.38);
  const valueWidth = 44;
  const barWidth = width - labelWidth - valueWidth - 8;
  const max = Math.max(1, ...items.map((item) => item.value));
  const minRow = 16;
  for (const item of items) {
    const label = pdfText(item.label);
    doc.font('Helvetica').fontSize(8.5);
    const labelHeight = doc.heightOfString(label || ' ', { width: labelWidth - 6 });
    const row = Math.max(minRow, Math.ceil(labelHeight) + 5);
    ensureSpace(doc, row);
    const y = doc.y;
    doc.fillColor(INK).text(label, x, y + 2, { width: labelWidth - 6 });
    const length = Math.max(2, (item.value / max) * barWidth);
    doc.rect(x + labelWidth, y + 3, barWidth, 8).fill(SUBTLE);
    doc
      .roundedRect(x + labelWidth, y + 3, length, 8, 2)
      .fill(item.color ?? options.color ?? SERIES[0]);
    doc
      .font('Helvetica')
      .fontSize(8.5)
      .fillColor(MUTED)
      .text(n(item.value), x + labelWidth + barWidth + 8, y + 2, {
        width: valueWidth,
        align: 'right',
        lineBreak: false,
      });
    doc.y = y + row;
  }
  doc.y += 6;
  doc.x = doc.page.margins.left;
}

/**
 * One bar split into parts (part of a whole), with a 2-point gap between parts and a
 * legend with each part's value and share: identity is never conveyed by color alone.
 */
export function composition(doc: Pdf, items: readonly Bar[]): void {
  const left = doc.page.margins.left;
  const width = contentWidth(doc);
  const total = items.reduce((sum, item) => sum + item.value, 0);
  if (total === 0) return;
  ensureSpace(doc, 30 + Math.ceil(items.length / 3) * 14);
  const y = doc.y;
  const gap = 2;
  const usable = width - gap * (items.length - 1);
  let x = left;
  for (const item of items) {
    const length = Math.max(1, (item.value / total) * usable);
    doc.rect(x, y, length, 14).fill(item.color ?? SERIES[0]);
    x += length + gap;
  }
  const legendY = y + 22;
  const column = width / 3;
  items.forEach((item, index) => {
    const cx = left + (index % 3) * column;
    const cy = legendY + Math.floor(index / 3) * 14;
    doc.rect(cx, cy + 2, 7, 7).fill(item.color ?? SERIES[0]);
    const share = `${((item.value / total) * 100).toFixed(1)}%`;
    doc.font('Helvetica').fontSize(8.5).fillColor(INK);
    const legend = pdfText(`${item.label}  ${n(item.value)} (${share})`);
    doc.text(fitLine(doc, legend, column - 14), cx + 11, cy, {
      width: column - 14,
      lineBreak: false,
    });
  });
  doc.y = legendY + Math.ceil(items.length / 3) * 14 + 6;
  doc.x = left;
}

export interface Cell {
  text: string;
  /** A second, smaller line in gray. */
  sub?: string;
  bold?: boolean;
  mono?: boolean;
  color?: string;
  /** A small square of this color before the text. */
  mark?: string;
  align?: 'left' | 'right';
}

export interface Column<T> {
  header: string;
  /** Share of the table width. */
  weight: number;
  align?: 'left' | 'right';
  cell: (row: T) => Cell;
}

/**
 * A table whose rows wrap; it continues on the next page with its header. `compact` uses
 * smaller type and padding, for long inventories.
 */
export function table<T>(
  doc: Pdf,
  columns: readonly Column<T>[],
  rows: readonly T[],
  options: { compact?: boolean } = {},
): void {
  const left = doc.page.margins.left;
  const width = contentWidth(doc);
  const totalWeight = columns.reduce((sum, column) => sum + column.weight, 0);
  const widths = columns.map((column) => (column.weight / totalWeight) * width);
  const pad = options.compact ? 3 : 5;
  const size = options.compact ? 7.5 : 8.5;
  const subSize = options.compact ? 6.5 : 7.5;

  const drawHeader = () => {
    const y = doc.y;
    doc.rect(left, y, width, 18).fill(SUBTLE);
    let x = left;
    columns.forEach((column, index) => {
      doc
        .font('Helvetica-Bold')
        .fontSize(8)
        .fillColor(MUTED)
        .text(pdfText(column.header).toUpperCase(), x + pad, y + 5, {
          width: (widths[index] ?? 0) - pad * 2,
          align: column.align ?? 'left',
          lineBreak: false,
        });
      x += widths[index] ?? 0;
    });
    doc
      .moveTo(left, y + 18)
      .lineTo(left + width, y + 18)
      .lineWidth(0.75)
      .strokeColor(LINE)
      .stroke();
    doc.y = y + 18;
  };

  const font = (cell: Cell) => (cell.mono ? 'Courier' : cell.bold ? 'Helvetica-Bold' : 'Helvetica');

  const measure = (cell: Cell, cellWidth: number) => {
    const inner = cellWidth - pad * 2 - (cell.mark ? 10 : 0);
    doc.font(font(cell)).fontSize(size);
    let height = doc.heightOfString(pdfText(cell.text) || ' ', { width: inner });
    if (cell.sub) {
      doc.font('Helvetica').fontSize(subSize);
      height += 1 + doc.heightOfString(pdfText(cell.sub), { width: inner });
    }
    return height;
  };

  ensureSpace(doc, 18 + 24);
  drawHeader();
  for (const row of rows) {
    const cells = columns.map((column) => column.cell(row));
    const height =
      Math.max(...cells.map((cell, index) => measure(cell, widths[index] ?? 0))) + pad * 2;
    if (doc.y + height > bottom(doc)) {
      doc.addPage();
      drawHeader();
    }
    const y = doc.y;
    let x = left;
    cells.forEach((cell, index) => {
      const cellWidth = widths[index] ?? 0;
      const align = cell.align ?? columns[index]?.align ?? 'left';
      let tx = x + pad;
      const inner = cellWidth - pad * 2 - (cell.mark ? 10 : 0);
      if (cell.mark) {
        doc.rect(tx, y + pad + 1, 6, 6).fill(cell.mark);
        tx += 10;
      }
      doc
        .font(font(cell))
        .fontSize(size)
        .fillColor(cell.color ?? INK)
        .text(pdfText(cell.text) || '-', tx, y + pad, { width: inner, align });
      if (cell.sub) {
        doc
          .font('Helvetica')
          .fontSize(subSize)
          .fillColor(MUTED)
          .text(pdfText(cell.sub), tx, doc.y + 1, { width: inner, align });
      }
      x += cellWidth;
    });
    doc
      .moveTo(left, y + height)
      .lineTo(left + width, y + height)
      .lineWidth(0.5)
      .strokeColor(LINE)
      .stroke();
    doc.y = y + height;
  }
  doc.y += 6;
  doc.x = left;
}

/** A paragraph in a tinted box (notes, truncation). */
export function callout(doc: Pdf, text: string, options: { link?: string | null } = {}): void {
  const left = doc.page.margins.left;
  const width = contentWidth(doc);
  doc.font('Helvetica').fontSize(9);
  const body = pdfText(text);
  const height =
    doc.heightOfString(body, { width: width - 20 }) +
    (options.link ? doc.heightOfString(pdfText(options.link), { width: width - 20 }) + 4 : 0) +
    14;
  ensureSpace(doc, height + 6);
  const y = doc.y + 6;
  doc.rect(left, y, width, height).fill('#fffbeb');
  doc.rect(left, y, 3, height).fill('#f2a600');
  doc.fillColor('#374151').text(body, left + 12, y + 7, { width: width - 20 });
  if (options.link) {
    doc.fillColor('#1d4ed8').text(pdfText(options.link), left + 12, doc.y + 4, {
      width: width - 20,
      link: options.link,
      underline: true,
    });
  }
  doc.y = y + height + 4;
  doc.x = left;
}

/** Starts a numbered chapter on a new page, with a bookmark. */
export function chapter(doc: Pdf, title: string, meta?: string): void {
  doc.addPage();
  doc.outline.addItem(title);
  const left = doc.page.margins.left;
  doc.y = doc.page.margins.top;
  doc.font('Helvetica-Bold').fontSize(17).fillColor(INK).text(pdfText(title), left);
  if (meta) doc.font('Helvetica').fontSize(9.5).fillColor(MUTED).text(pdfText(meta), left);
  doc.moveDown(0.6);
}

export interface CoverOptions {
  /** Small capitals above the title ("SOFTWARE BILL OF MATERIALS"). */
  kicker: string;
  /** The project: the namespace. */
  title: string;
  subtitle: string;
  /** Label/value lines under "Document". */
  facts: readonly (readonly [string, string])[];
  /** One line at the bottom of the page. */
  note: string;
}

/**
 * The cover: the logo configured in Branding, the project as the title, and the document
 * facts in two columns. No product name: the report is about the project.
 */
export function coverPage(doc: Pdf, brand: PdfBrand, options: CoverOptions): void {
  doc.outline.addItem('Cover');
  const left = doc.page.margins.left + 16;
  const width = contentWidth(doc) - 16;
  doc.rect(0, 0, 14, doc.page.height).fill(brand.accent);
  drawLogo(doc, brand.logo, left, 36, 36);
  if (brand.tagline) {
    doc.font('Helvetica').fontSize(9).fillColor(MUTED);
    doc.text(fitLine(doc, pdfText(brand.tagline), width), left, 50, {
      width,
      align: 'right',
      lineBreak: false,
    });
  }
  doc
    .font('Helvetica-Bold')
    .fontSize(11)
    .fillColor(brand.accent)
    .text(pdfText(options.kicker), left, 130, { characterSpacing: 1.5, lineBreak: false });
  doc.font('Helvetica-Bold').fontSize(40).fillColor(INK);
  doc.text(fitLine(doc, pdfText(options.title), width), left, 150, { width, lineBreak: false });
  doc.font('Helvetica').fontSize(13).fillColor(MUTED);
  doc.text(fitLine(doc, pdfText(options.subtitle), width), left, 202, { width, lineBreak: false });
  doc.rect(left, 236, width, 0.75).fill(LINE);

  doc.font('Helvetica-Bold').fontSize(10).fillColor(INK).text('Document', left, 256, {
    lineBreak: false,
  });
  const column = width / 2 - 20;
  const perColumn = Math.ceil(options.facts.length / 2);
  options.facts.forEach(([label, value], index) => {
    const x = index < perColumn ? left : left + width / 2 + 20;
    const y = 276 + (index % perColumn) * 17;
    doc
      .font('Helvetica')
      .fontSize(9.5)
      .fillColor(MUTED)
      .text(fitLine(doc, pdfText(label), 88), x, y, {
        width: 90,
        lineBreak: false,
      });
    doc.font('Helvetica').fontSize(9.5).fillColor(INK);
    doc.text(fitLine(doc, pdfText(value), column - 90), x + 90, y, {
      width: column - 90,
      lineBreak: false,
    });
  });

  // Below the bottom margin: lift it so the note does not open a new page.
  const bottomMargin = doc.page.margins.bottom;
  doc.page.margins.bottom = 0;
  doc.rect(left, doc.page.height - 66, width, 0.75).fill(LINE);
  doc.font('Helvetica').fontSize(8).fillColor(MUTED);
  doc.text(fitLine(doc, pdfText(options.note), width), left, doc.page.height - 56, {
    width,
    lineBreak: false,
  });
  doc.page.margins.bottom = bottomMargin;
}

/** Sends a PDF as a download: never cached, never sniffed, with a safe file name. */
export function sendPdf(response: Response, filename: string, pdf: Buffer): void {
  response.status(200);
  response.setHeader('Content-Type', 'application/pdf');
  response.setHeader(
    'Content-Disposition',
    `attachment; filename="${filename.replace(/[^A-Za-z0-9._-]/g, '_')}"`,
  );
  response.setHeader('Cache-Control', 'no-store');
  response.setHeader('X-Content-Type-Options', 'nosniff');
  response.end(pdf);
}
