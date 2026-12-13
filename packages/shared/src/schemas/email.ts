import { z } from 'zod';
import { findingExportQuerySchema } from './dashboard.js';

/**
 * Outgoing email (docs/adr/0019): SMTP settings configured by platform admins in
 * System > Settings > Email, and findings reports sent by email from the Findings page.
 */

export const SMTP_SECURITY = ['TLS', 'STARTTLS', 'NONE'] as const;
export const smtpSecuritySchema = z.enum(SMTP_SECURITY);
export type SmtpSecurity = z.infer<typeof smtpSecuritySchema>;

/** Most domains a report may be restricted to. */
export const EMAIL_ALLOWED_DOMAINS_MAX = 50;

/** A single mailbox, no display name: "someone@example.com". */
export const emailAddressSchema = z
  .string()
  .trim()
  .max(254)
  .pipe(z.email({ error: 'Must be an email address such as someone@example.com' }));

const hostnameInput = z
  .string()
  .trim()
  .toLowerCase()
  .min(1, 'Enter the SMTP server')
  .max(253)
  .regex(
    /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$|^\[?[0-9a-f:.]+\]?$/,
    'Must be a host name or IP address, without a scheme or port',
  );

const domainInput = z
  .string()
  .trim()
  .toLowerCase()
  .regex(
    /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/,
    'Must be a domain such as example.com',
  );

const nullableText = (max: number) =>
  z
    .string()
    .trim()
    .max(max)
    .nullable()
    .transform((value) => (value === '' ? null : value));

/** What a platform admin edits. The password is write-only. */
export const updateEmailSettingsSchema = z
  .strictObject({
    enabled: z.boolean(),
    host: hostnameInput,
    port: z.number().int().min(1).max(65_535),
    security: smtpSecuritySchema,
    username: nullableText(256).default(null),
    /** Omitted: keep the stored password. null: no password. A string: replace it. */
    password: z.string().min(1).max(512).nullable().optional(),
    fromAddress: emailAddressSchema,
    fromName: nullableText(100).default(null),
    /** Reports may only be sent to these domains (and their subdomains); empty: any. */
    allowedDomains: z
      .array(domainInput)
      .max(EMAIL_ALLOWED_DOMAINS_MAX)
      .default([])
      .transform((domains) => [...new Set(domains)].sort()),
  })
  .superRefine((value, ctx) => {
    if (
      value.security === 'NONE' &&
      (value.username !== null || typeof value.password === 'string')
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['security'],
        message: 'Credentials are only sent over TLS or STARTTLS',
      });
    }
  });
export type UpdateEmailSettingsInput = z.infer<typeof updateEmailSettingsSchema>;
/** What a client sends (defaults filled in by the API). */
export type UpdateEmailSettingsBody = z.input<typeof updateEmailSettingsSchema>;

export const emailSettingsSchema = z.object({
  enabled: z.boolean(),
  host: z.string(),
  port: z.number().int(),
  security: smtpSecuritySchema,
  username: z.string().nullable(),
  passwordSet: z.boolean(),
  fromAddress: z.string(),
  fromName: z.string().nullable(),
  allowedDomains: z.array(z.string()),
  updatedAt: z.iso.datetime(),
});
export type EmailSettingsDto = z.infer<typeof emailSettingsSchema>;

/** Admin view: the settings (null until saved once) and the report limits. */
export const adminEmailSettingsSchema = z.object({
  settings: emailSettingsSchema.nullable(),
  limits: z.object({
    maxRows: z.number().int().min(1),
    maxAttachmentBytes: z.number().int().min(1),
    perUserPerHour: z.number().int().min(1),
  }),
});
export type AdminEmailSettingsDto = z.infer<typeof adminEmailSettingsSchema>;

/** Sends a test message with the values in the form (the stored password if none typed). */
export const testEmailSettingsSchema = z.strictObject({
  settings: updateEmailSettingsSchema,
  to: emailAddressSchema,
});
export type TestEmailSettingsInput = z.infer<typeof testEmailSettingsSchema>;
export type TestEmailSettingsBody = z.input<typeof testEmailSettingsSchema>;

export const emailTestResultSchema = z.object({
  ok: z.boolean(),
  message: z.string(),
});
export type EmailTestResultDto = z.infer<typeof emailTestResultSchema>;

/** For every signed-in user: whether reports can be emailed, and to which domains. */
export const emailStatusSchema = z.object({
  enabled: z.boolean(),
  allowedDomains: z.array(z.string()),
});
export type EmailStatusDto = z.infer<typeof emailStatusSchema>;

/**
 * Emails the findings that match the Findings page filters, as a CSV attachment. A cluster
 * and a namespace are both required, to keep reports small.
 */
const reportLocation = {
  clusterId: z.uuid({ error: 'Select a cluster' }),
  namespace: z
    .string()
    .min(1, 'Select a namespace')
    .max(63)
    .regex(/^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/, 'Must be a namespace name'),
};

/**
 * The findings report of one namespace of one cluster, filtered like the Findings page:
 * emailed, or downloaded as a PDF (GET /api/v1/findings/report.pdf, docs/adr/0022).
 */
export const findingsReportQuerySchema = findingExportQuerySchema.extend(reportLocation);
export type FindingsReportQuery = z.infer<typeof findingsReportQuerySchema>;

export const sendFindingsReportSchema = z.strictObject({
  ...findingExportQuerySchema.shape,
  ...reportLocation,
  to: emailAddressSchema,
  /** Added to the message body. */
  note: nullableText(500).default(null),
});
export type SendFindingsReportInput = z.infer<typeof sendFindingsReportSchema>;
export type SendFindingsReportBody = z.input<typeof sendFindingsReportSchema>;

export const findingsReportResultSchema = z.object({
  to: z.string(),
  rows: z.number().int().min(0),
  attachmentBytes: z.number().int().min(0),
});
export type FindingsReportResultDto = z.infer<typeof findingsReportResultSchema>;

/** Whether an address is in one of the allowed domains (or a subdomain); empty allows all. */
export function recipientAllowed(address: string, allowedDomains: readonly string[]): boolean {
  if (allowedDomains.length === 0) return true;
  const domain = address.slice(address.lastIndexOf('@') + 1).toLowerCase();
  return allowedDomains.some((allowed) => domain === allowed || domain.endsWith(`.${allowed}`));
}
