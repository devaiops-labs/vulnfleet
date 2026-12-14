import { TriangleAlert } from 'lucide-react';
import { Link } from 'react-router';
import { useCurrentUser } from '@/features/auth/queries';
import { useSecretStatus } from './queries';

/**
 * Says which clusters show no exposed secrets, and why: missing RBAC or CRD ("unavailable"),
 * or a failed listing (the previous reports are shown). Nothing when every cluster is fine.
 */
export function SecretNotice() {
  const status = useSecretStatus();
  const me = useCurrentUser();
  const problems = (status.data?.clusters ?? []).filter(
    (cluster) => cluster.status === 'UNAVAILABLE' || cluster.status === 'FAILED',
  );
  if (problems.length === 0) return null;
  return (
    <section
      role="status"
      aria-label="Exposed secrets availability"
      className="flex gap-3 rounded-lg border border-amber-500/40 bg-amber-500/5 p-4 text-sm"
    >
      <TriangleAlert className="mt-0.5 size-4 shrink-0 text-amber-600" aria-hidden />
      <div className="flex flex-col gap-1.5">
        {problems.map((cluster) => (
          <p key={cluster.id}>
            <span className="font-medium">{cluster.displayName}</span>:{' '}
            {cluster.status === 'UNAVAILABLE'
              ? 'exposed secrets unavailable. The reader needs list access to exposedsecretreports, and the Trivy Operator must scan for secrets.'
              : 'the last exposed secret listing failed; the reports of the previous sync are shown.'}
            {cluster.error && (
              <span className="block text-xs text-muted-foreground">{cluster.error}</span>
            )}
          </p>
        ))}
        {me.data?.isPlatformAdmin && (
          <p className="text-xs text-muted-foreground">
            Apply the current RBAC from the cluster setup commands in{' '}
            <Link to="/system/clusters" className="underline">
              System &gt; Clusters
            </Link>
            .
          </p>
        )}
      </div>
    </section>
  );
}
