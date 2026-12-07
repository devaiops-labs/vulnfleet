import type { AddressInfo } from 'node:net';
import { SMTPServer } from 'smtp-server';

export interface ReceivedMail {
  from: string;
  to: string[];
  /** The message with quoted-printable parts decoded, enough for text assertions. */
  raw: string;
}

/** Undoes quoted-printable soft line breaks and escapes (UTF-8). */
export function decodeQuotedPrintable(raw: string): string {
  return Buffer.from(
    raw
      .replace(/=\r?\n/g, '')
      .replace(/=([0-9A-F]{2})/g, (_, hex: string) => `%${hex}`)
      .split(/(%[0-9A-F]{2}(?:%[0-9A-F]{2})*)/)
      .map((part) => (part.startsWith('%') ? decodeURIComponent(part) : part))
      .join(''),
    'utf8',
  ).toString('utf8');
}

/**
 * A local SMTP server without TLS for tests (security NONE, loopback). Collects messages;
 * `reject` makes the next messages fail with a permanent error.
 */
export class FakeSmtpServer {
  readonly messages: ReceivedMail[] = [];
  reject: string | null = null;
  private readonly server = new SMTPServer({
    authOptional: true,
    disabledCommands: ['STARTTLS', 'AUTH'],
    logger: false,
    size: 60 * 1024 * 1024,
    onData: (stream, session, callback) => {
      const chunks: Buffer[] = [];
      stream.on('data', (chunk: Buffer) => chunks.push(chunk));
      stream.on('end', () => {
        if (this.reject) {
          const error = new Error(this.reject) as Error & { responseCode: number };
          error.responseCode = 550;
          callback(error);
          return;
        }
        this.messages.push({
          from: session.envelope.mailFrom ? session.envelope.mailFrom.address : '',
          to: session.envelope.rcptTo.map((rcpt) => rcpt.address),
          raw: decodeQuotedPrintable(Buffer.concat(chunks).toString('utf8')),
        });
        callback();
      });
    },
  });

  port = 0;

  async start(): Promise<void> {
    await new Promise<void>((resolve) => {
      this.server.listen(0, '127.0.0.1', () => {
        resolve();
      });
    });
    this.port = (this.server.server.address() as AddressInfo).port;
  }

  async stop(): Promise<void> {
    await new Promise<void>((resolve) => {
      this.server.close(() => {
        resolve();
      });
    });
  }
}
