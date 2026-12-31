import { useEffect, useState, type ReactNode } from 'react';
import { BrandMark, useBranding, useBrandingSettled } from '@/features/branding/branding';

/** How long the redirect may take before the page offers other ways in. */
export const REDIRECT_HELP_DELAY_MS = 6_000;

/**
 * Full-page wait before the application or the identity provider takes over: checking the
 * session, then the automatic single sign-on redirect. Both use this one layout, so the
 * only thing that changes on screen between them is the text.
 */
export function AuthScreen({
  title,
  description,
  help,
}: {
  title: string;
  description?: string;
  /** Shown once the wait gets long, for example links to continue by hand. */
  help?: ReactNode;
}) {
  const branding = useBranding();
  const brandingSettled = useBrandingSettled();
  const [late, setLate] = useState(false);
  const hasHelp = help !== undefined;

  useEffect(() => {
    if (!hasHelp) return;
    const timer = setTimeout(() => {
      setLate(true);
    }, REDIRECT_HELP_DELAY_MS);
    return () => {
      clearTimeout(timer);
    };
  }, [hasHelp]);

  return (
    <main
      data-testid="auth-screen"
      className="flex min-h-screen flex-col items-center justify-center gap-8 px-6 py-12 text-center"
    >
      {/* The space is kept while the branding loads: no default logo flashes first. */}
      <div className="flex min-h-20 flex-col items-center justify-end gap-3">
        {brandingSettled && (
          <>
            <BrandMark
              branding={branding}
              className="h-auto max-h-14 w-auto max-w-[min(20rem,80vw)] [&:is(svg)]:size-10"
            />
            <span className="text-lg leading-tight font-semibold tracking-tight [overflow-wrap:anywhere]">
              {branding.productName}
            </span>
          </>
        )}
      </div>
      <div
        aria-hidden
        className="h-1 w-48 overflow-hidden rounded-full bg-muted motion-reduce:hidden"
      >
        <div className="h-full w-1/3 animate-auth-progress rounded-full bg-primary" />
      </div>
      <div role="status" className="grid max-w-md gap-2">
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        {description && <p className="text-sm text-balance text-muted-foreground">{description}</p>}
      </div>
      <div className="min-h-16 text-sm">{late && help}</div>
    </main>
  );
}
