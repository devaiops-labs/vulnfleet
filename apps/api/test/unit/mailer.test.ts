import { describe, expect, it } from 'vitest';
import {
  recipientAllowed,
  sendFindingsReportSchema,
  updateEmailSettingsSchema,
} from '@vulnfleet/shared';
import { describeMailError, smtpHostProblem, transportOptions } from '../../src/email/mailer.js';

const connection = {
  host: 'smtp.example.com',
  port: 587,
  username: 'mailer',
  password: 'secret-value',
} as const;

describe('transportOptions', () => {
  it('require STARTTLS, never opportunistic', () => {
    const options = transportOptions({ ...connection, security: 'STARTTLS' });
    expect(options).toMatchObject({ secure: false, requireTLS: true, ignoreTLS: false });
    expect(options.tls).toEqual({ minVersion: 'TLSv1.2', rejectUnauthorized: true });
    expect(options.auth).toEqual({ user: 'mailer', pass: 'secret-value' });
  });

  it('use implicit TLS', () => {
    expect(transportOptions({ ...connection, port: 465, security: 'TLS' })).toMatchObject({
      secure: true,
      requireTLS: false,
    });
  });

  it('never send credentials without TLS', () => {
    const options = transportOptions({ ...connection, port: 25, security: 'NONE' });
    expect(options).toMatchObject({ secure: false, ignoreTLS: true });
    expect(options.auth).toBeUndefined();
  });

  it('never read local files or URLs into a message', () => {
    expect(transportOptions({ ...connection, security: 'TLS' })).toMatchObject({
      disableFileAccess: true,
      disableUrlAccess: true,
    });
  });
});

describe('smtpHostProblem', () => {
  it('refuses link-local and metadata hosts, allows private and loopback relays', () => {
    expect(smtpHostProblem('169.254.169.254')).toBeDefined();
    expect(smtpHostProblem('metadata.google.internal')).toBeDefined();
    expect(smtpHostProblem('10.0.0.25')).toBeUndefined();
    expect(smtpHostProblem('localhost')).toBeUndefined();
    expect(smtpHostProblem('smtp.office365.com')).toBeUndefined();
  });
});

describe('describeMailError', () => {
  it('keeps the server reply and the code', () => {
    const error = Object.assign(new Error('Message failed'), {
      code: 'EENVELOPE',
      response: '550 5.7.1\n  Relay denied',
    });
    expect(describeMailError(error)).toBe('EENVELOPE: 550 5.7.1 Relay denied');
    expect(describeMailError('x')).toBe('Unknown error');
  });
});

describe('recipientAllowed', () => {
  it('allows any domain when none is listed', () => {
    expect(recipientAllowed('a@anything.test', [])).toBe(true);
  });

  it('allows the listed domains and their subdomains only', () => {
    expect(recipientAllowed('a@example.com', ['example.com'])).toBe(true);
    expect(recipientAllowed('a@SEC.Example.com', ['example.com'])).toBe(true);
    expect(recipientAllowed('a@notexample.com', ['example.com'])).toBe(false);
    expect(recipientAllowed('a@example.com.evil.test', ['example.com'])).toBe(false);
  });
});

describe('email schemas', () => {
  const base = {
    enabled: true,
    host: 'smtp.example.com',
    port: 587,
    security: 'STARTTLS',
    fromAddress: 'vulnfleet@example.com',
  };

  it('refuse credentials without TLS', () => {
    expect(updateEmailSettingsSchema.safeParse({ ...base, security: 'NONE' }).success).toBe(true);
    expect(
      updateEmailSettingsSchema.safeParse({ ...base, security: 'NONE', username: 'mailer' })
        .success,
    ).toBe(false);
  });

  it('normalize the allowed domains', () => {
    const parsed = updateEmailSettingsSchema.parse({
      ...base,
      allowedDomains: ['B.example', 'a.example', 'b.example'],
    });
    expect(parsed.allowedDomains).toEqual(['a.example', 'b.example']);
  });

  it('need one recipient, a cluster, and a namespace for a report', () => {
    const report = {
      clusterId: '6f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f',
      namespace: 'payments',
      to: 'team@example.com',
    };
    expect(sendFindingsReportSchema.safeParse(report).success).toBe(true);
    expect(sendFindingsReportSchema.safeParse({ ...report, namespace: '' }).success).toBe(false);
    expect(sendFindingsReportSchema.safeParse({ ...report, clusterId: undefined }).success).toBe(
      false,
    );
    expect(
      sendFindingsReportSchema.safeParse({ ...report, to: 'a@example.com\r\nBcc: b@x.test' })
        .success,
    ).toBe(false);
    expect(sendFindingsReportSchema.safeParse({ ...report, extra: 1 }).success).toBe(false);
  });
});
