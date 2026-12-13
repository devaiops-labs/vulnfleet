# 0019. Outgoing email and findings reports sent by email

- Status: accepted
- Date: 2026-12-07

## Context

People asked to send the findings of a namespace to the team that owns it, by email, without
giving that team access to the portal or exporting a CSV and attaching it by hand. Reports
must stay small, must not leak data outside the sender's scope, and the mail server
credentials must be handled like the other secrets.

## Decision

- **SMTP settings in the database**, edited by platform admins in System > Settings > Email
  (`/api/v1/admin/settings/email`), one row (`email_settings`, `id = 1`): enabled, host, port,
  security, optional user name and password, sender address and name, and optional allowed
  recipient domains. Every read goes to the database, so all api replicas apply a change at
  once.
- **The password** is encrypted with AES-256-GCM and `TOKEN_ENCRYPTION_KEYS`, bound to the
  row, re-encrypted with the active key when read with an older one, and write-only: never
  returned (the API answers `passwordSet`), logged, or audited. A stored password is reused
  only for the same host and user name, so changing the host cannot send it elsewhere.
- **Transport** (nodemailer): `STARTTLS` is required, not opportunistic; `TLS` is implicit TLS;
  `NONE` is for a relay on the same host or a trusted network and refuses credentials.
  Certificates are always verified (TLSv1.2 or later; a private CA goes in
  `NODE_EXTRA_CA_CERTS`). Link-local and cloud metadata hosts are refused, loopback is allowed
  (a relay sidecar). Messages never read local files or URLs. Timeouts are short.
- **Test message**: the settings page sends one with the values in the form, before saving;
  the result shows the server's answer and is audited.
- **Reports** (`POST /api/v1/findings/email`), from the Findings page, for any signed-in user:
  - a cluster **and** a namespace are required, plus the Findings page filters (severity, fix
    available, search, vulnerability, image);
  - the data goes through `AccessScope` like the CSV export; a cluster or namespace outside
    the caller's scope answers 404;
  - one recipient, validated as an address, and within the allowed domains (or their
    subdomains) when the admin listed any;
  - the report is in the body of the message, as HTML with inline styles only (mail clients
    drop style sheets and scripts): the cluster, namespace, and filters, the totals by
    severity and fixable findings, an optional note, and a table of the **50 most severe**
    findings (severity, then score, then vulnerability id) with the columns Severity,
    Vulnerability, Package, Workload, and Image. A line says how many findings are left out,
    and a button opens the full report in the portal when `PUBLIC_URL` is set. Every value is
    HTML-escaped; links only point to `PUBLIC_URL`; no images are loaded (the logo is not
    embedded, so the message never fetches anything);
  - the same report as plain text in the same message (`multipart/alternative`), for clients
    that do not show HTML;
  - every matching finding in a CSV attachment, with the export's columns and its formula
    neutralization. The table keeps the message short; the CSV keeps the report complete
    for whoever has no account in the portal;
  - limits: `EMAIL_REPORT_MAX_ROWS` (20,000) and `EMAIL_REPORT_MAX_BYTES` (10 MB) answer
    422; `EMAIL_REPORTS_PER_HOUR` (20) per person answers 429, counted from the audit log so
    every replica sees the same count;
  - every attempt is audited (`report.emailed`) with the recipient, the filters, the size,
    and the outcome. An SMTP failure answers 502 without details; the reason is in the log
    and the audit record.
- The SMTP connection is made by the **api**, not the collector: it is not a cluster, and the
  user is waiting for the result. With the chart's NetworkPolicies on, `networkPolicy.smtp`
  opens the api (only) to the mail server.

## Consequences

- No queue: a report is sent while the request waits, which the limits keep short. Scheduled
  reports and notifications would need a queue and remain future work.
- Recipients do not need an account, so the allowed domains are the admin's control over
  where data may go.

## Update (0.7.0)

The same report can be downloaded as a PDF from the Findings page, without email
([ADR 0022](0022-pdf-reports.md)). Both read the findings through one code path, so the
scope check, the filters, and the content stay the same.

The message was redesigned with the PDF: it is a report about the project (the namespace),
with the logo configured in Branding attached inline, the totals, findings by severity, the
most affected images and packages, and the most severe findings. The cluster name, the
product name, and the link to the Findings page were removed; the subject is
`Vulnerability report: <namespace> (<date>)` and the CSV is
`vulnfleet-findings-<namespace>-<date>.csv`.
