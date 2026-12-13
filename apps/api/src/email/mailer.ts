import nodemailer from 'nodemailer';
import type { SmtpSecurity } from '@vulnfleet/shared';
import { AddressPolicy } from '../k8s/address-policy.js';

/** An SMTP server and the account Vulnfleet signs in with. Never leaves the api process. */
export interface SmtpConnection {
  host: string;
  port: number;
  security: SmtpSecurity;
  username: string | null;
  password: string | null;
}

export interface OutgoingMessage {
  from: { address: string; name: string | null };
  to: string;
  subject: string;
  text: string;
  /** HTML alternative of the text, when there is one. */
  html?: string;
  /** `cid` makes an inline image, referenced from the HTML as `cid:<id>`. */
  attachments?: {
    filename: string;
    content: string | Buffer;
    contentType: string;
    cid?: string;
  }[];
}

/** Sends one message; replaced in tests. */
export type MailSender = (connection: SmtpConnection, message: OutgoingMessage) => Promise<void>;

// Loopback is allowed (a relay sidecar or a development server); link-local and cloud
// metadata addresses are not.
const SMTP_ADDRESSES = new AddressPolicy({ allowLoopback: true });

/** Why the SMTP host may not be contacted, or undefined. */
export function smtpHostProblem(host: string): string | undefined {
  return SMTP_ADDRESSES.checkHostname(host);
}

const CONNECTION_TIMEOUT_MS = 10_000;
const SOCKET_TIMEOUT_MS = 60_000;

/**
 * nodemailer transport options. TLS verification is never disabled (a private CA goes in
 * NODE_EXTRA_CA_CERTS); STARTTLS is required, not opportunistic; credentials are only
 * sent over TLS.
 */
export function transportOptions(connection: SmtpConnection) {
  const auth =
    connection.username !== null && connection.security !== 'NONE'
      ? { user: connection.username, pass: connection.password ?? '' }
      : undefined;
  return {
    host: connection.host,
    port: connection.port,
    secure: connection.security === 'TLS',
    requireTLS: connection.security === 'STARTTLS',
    ignoreTLS: connection.security === 'NONE',
    ...(auth ? { auth } : {}),
    tls: { minVersion: 'TLSv1.2' as const, rejectUnauthorized: true },
    connectionTimeout: CONNECTION_TIMEOUT_MS,
    greetingTimeout: CONNECTION_TIMEOUT_MS,
    socketTimeout: SOCKET_TIMEOUT_MS,
    disableFileAccess: true,
    disableUrlAccess: true,
  };
}

export const sendWithSmtp: MailSender = async (connection, message) => {
  const problem = smtpHostProblem(connection.host);
  if (problem) throw new Error(`SMTP server refused: ${problem}`);
  const transport = nodemailer.createTransport(transportOptions(connection));
  try {
    await transport.sendMail({
      from: { address: message.from.address, name: message.from.name ?? '' },
      to: message.to,
      subject: message.subject,
      text: message.text,
      ...(message.html ? { html: message.html } : {}),
      attachments: message.attachments ?? [],
      disableFileAccess: true,
      disableUrlAccess: true,
    });
  } finally {
    transport.close();
  }
};

/**
 * A failure as a short message for the admin: the server's reply or the network error,
 * never the credentials (nodemailer does not include them).
 */
export function describeMailError(error: unknown): string {
  if (!(error instanceof Error)) return 'Unknown error';
  const details = error as Error & { code?: string; responseCode?: number; response?: string };
  const text = (details.response ?? error.message).replace(/\s+/g, ' ').trim().slice(0, 300);
  return details.code ? `${details.code}: ${text}` : text;
}

export const MAIL_SENDER = Symbol('MAIL_SENDER');
