import { ExternalLink as ExternalLinkIcon } from 'lucide-react';
import type { ReactNode } from 'react';

export function ExternalLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noreferrer"
      className="inline-flex items-center gap-1 text-sm font-medium underline underline-offset-4"
    >
      {children}
      <ExternalLinkIcon aria-hidden className="size-3.5" />
      <span className="sr-only">(opens in a new tab)</span>
    </a>
  );
}

export function NotAffiliated() {
  return (
    <p className="text-xs text-muted-foreground">
      Trivy and the Trivy Operator are open source projects of Aqua Security. Vulnfleet is an
      independent project, not affiliated with or endorsed by Aqua Security.
    </p>
  );
}
