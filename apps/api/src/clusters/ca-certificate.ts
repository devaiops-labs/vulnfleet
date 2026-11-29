import { X509Certificate } from 'node:crypto';

export interface CaCertificateInfo {
  fingerprintSha256: string;
  notAfter: Date;
}

const PEM_BLOCK = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;

/**
 * Parses a PEM bundle (one or more certificates). Returns undefined when any block
 * is not a valid X.509 certificate. notAfter is the earliest expiry in the bundle.
 */
export function inspectCaBundle(pem: string): CaCertificateInfo | undefined {
  const blocks = pem.match(PEM_BLOCK);
  if (!blocks || blocks.length === 0 || blocks.length > 20) return undefined;
  try {
    const certificates = blocks.map((block) => new X509Certificate(block));
    const first = certificates[0];
    if (!first) return undefined;
    const notAfter = new Date(
      Math.min(...certificates.map((certificate) => new Date(certificate.validTo).getTime())),
    );
    return { fingerprintSha256: first.fingerprint256, notAfter };
  } catch {
    return undefined;
  }
}
