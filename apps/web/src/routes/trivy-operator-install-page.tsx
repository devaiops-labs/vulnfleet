import { ArrowRight, TriangleAlert } from 'lucide-react';
import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { DataTable, rowClass, Td, Th, theadClass } from '@/components/dashboard/table';
import { buttonVariants } from '@/components/ui/button';
import { CodeBlock } from '@/components/ui/code-block';
import { useCurrentUser } from '@/features/auth/queries';
import * as guide from '@/features/trivy-operator/install';
import { ExternalLink, NotAffiliated } from '@/features/trivy-operator/shared';

const SECTIONS = [
  { id: 'before-you-begin', title: 'Before you begin' },
  { id: 'values', title: 'Create the values file' },
  { id: 'install', title: 'Install the chart' },
  { id: 'verify', title: 'Check that it works' },
  { id: 'next', title: 'Register the cluster' },
  { id: 'settings', title: 'What the values do' },
  { id: 'upgrade', title: 'Change or upgrade' },
  { id: 'troubleshooting', title: 'Troubleshooting' },
  { id: 'uninstall', title: 'Uninstall' },
] as const;

type SectionId = (typeof SECTIONS)[number]['id'];

function Section({ id, children }: { id: SectionId; children: ReactNode }) {
  return (
    // The margin keeps the heading clear of the sticky header after a jump.
    <section aria-labelledby={id} className="grid min-w-0 gap-4">
      <h2 id={id} className="scroll-mt-20 text-xl font-semibold tracking-tight">
        {SECTIONS.find((section) => section.id === id)?.title}
      </h2>
      {children}
    </section>
  );
}

function P({ children }: { children: ReactNode }) {
  return <p className="max-w-prose leading-relaxed text-foreground/90">{children}</p>;
}

function Code({ children }: { children: ReactNode }) {
  return (
    <code className="rounded bg-muted px-1 py-0.5 font-mono text-[0.85em] [overflow-wrap:anywhere]">
      {children}
    </code>
  );
}

function Warning({ children }: { children: ReactNode }) {
  return (
    <div
      role="note"
      className="flex max-w-prose items-start gap-3 rounded-md border bg-muted/50 p-3 text-sm"
    >
      <TriangleAlert aria-hidden className="mt-0.5 size-4 shrink-0" />
      <p className="leading-relaxed">
        <strong className="font-medium">Warning:</strong> {children}
      </p>
    </div>
  );
}

const SETTINGS: readonly { name: string; value: string; effect: ReactNode }[] = [
  {
    name: 'operator.builtInTrivyServer',
    value: 'true',
    effect:
      'Runs a Trivy server in the cluster that keeps the vulnerability database. Scan jobs ask it instead of each downloading the database.',
  },
  {
    name: 'trivy.mode',
    value: 'ClientServer',
    effect: 'Makes scan jobs use that server. The chart sets its address by itself.',
  },
  {
    name: 'operator.scannerReportTTL',
    value: '24h',
    effect:
      'Reports expire after a day and the workload is scanned again, so newly published vulnerabilities show up.',
  },
  {
    name: 'operator.scanJobsConcurrentLimit',
    value: '2',
    effect:
      'At most two scans at a time (the chart default is 10). Gentler on the cluster; the first round takes longer.',
  },
  {
    name: 'operator.scanNodeCollectorLimit',
    value: '1',
    effect: 'Checks one node at a time for the infrastructure assessment.',
  },
  {
    name: 'operator.*ScannerEnabled, sbomGenerationEnabled',
    value: 'true',
    effect:
      'Turns on every kind of report. Vulnfleet shows vulnerabilities, SBOM, exposed secrets, and config audit; the RBAC and infrastructure reports stay in the cluster.',
  },
  {
    name: 'trivy.severity',
    value: 'HIGH,CRITICAL',
    effect:
      'Only these severities are reported. Medium and low vulnerabilities never reach Vulnfleet. Add MEDIUM,LOW to see them too.',
  },
  {
    name: 'trivy.ignoreUnfixed',
    value: 'true',
    effect:
      'Leaves out vulnerabilities that have no fix yet, so the list is what you can act on. Set it to false to see everything.',
  },
  {
    name: 'trivy.image.tag',
    value: guide.TRIVY_VERSION,
    effect: 'The Trivy version used by the server and the scan jobs.',
  },
  {
    name: 'trivy.resources',
    value: '100m–500m CPU, 128–512Mi',
    effect:
      'Requests and limits of each scan job. Raise the memory limit if jobs of large images are stopped (OOMKilled).',
  },
];

const PROBLEMS: readonly { symptom: string; answer: ReactNode }[] = [
  {
    symptom: 'The trivy-server pod stays in Pending',
    answer: (
      <>
        It asks for a 5Gi volume and the cluster has no default StorageClass. Set{' '}
        <Code>trivy.storageClassName</Code> to one that exists, or{' '}
        <Code>trivy.storageClassEnabled: false</Code> to keep the database in temporary storage.
      </>
    ),
  },
  {
    symptom: 'The server or the scan jobs cannot download anything',
    answer: (
      <>
        Images and databases come from <Code>mirror.gcr.io</Code>. Allow it in your firewall, or
        point <Code>trivy.dbRegistry</Code> and the image registries to a mirror of your own.
      </>
    ),
  },
  {
    symptom: 'Scan jobs end with OOMKilled',
    answer: (
      <>
        The image is large. Raise <Code>trivy.resources.limits.memory</Code>, for example to{' '}
        <Code>1Gi</Code>.
      </>
    ),
  },
  {
    symptom: 'Images of a private registry are not scanned',
    answer: (
      <>
        Scan jobs use the <Code>imagePullSecrets</Code> of the workload. If it has none (the nodes
        pull with their own credentials), list a secret in{' '}
        <Code>operator.privateRegistryScanSecretsNames</Code>.
      </>
    ),
  },
  {
    symptom: 'There are reports, but fewer vulnerabilities than expected',
    answer: (
      <>
        The values above keep only high and critical vulnerabilities that have a fix. See{' '}
        <a href="#settings" className="font-medium underline underline-offset-4">
          What the values do
        </a>
        .
      </>
    ),
  },
];

/** How to install the Trivy Operator with its Helm chart, as documentation. */
export function TrivyOperatorInstallPage() {
  const admin = useCurrentUser().data?.isPlatformAdmin === true;
  return (
    <div className="mx-auto grid w-full max-w-6xl min-w-0 gap-10 xl:grid-cols-[minmax(0,1fr)_14rem]">
      <article className="grid min-w-0 content-start gap-12">
        <header className="grid gap-3">
          <h1 className="text-3xl font-semibold tracking-tight">Install the Trivy Operator</h1>
          <p className="max-w-prose text-lg text-muted-foreground">
            Install it with Helm in every cluster you want to see in Vulnfleet. It takes a few
            minutes, plus the time of the first scans.
          </p>
          <p className="text-sm text-muted-foreground">
            Chart {guide.CHART_VERSION}, Trivy Operator {guide.OPERATOR_VERSION}, Trivy{' '}
            {guide.TRIVY_VERSION}.{' '}
            <Link
              to="/trivy-operator"
              className="font-medium text-foreground underline underline-offset-4"
            >
              What is the Trivy Operator?
            </Link>
          </p>
        </header>

        <details className="rounded-md border p-4 xl:hidden">
          <summary className="cursor-pointer text-sm font-medium">On this page</summary>
          <Contents className="mt-3" />
        </details>

        <Section id="before-you-begin">
          <P>You need:</P>
          <ul className="grid max-w-prose list-disc gap-2 pl-5 leading-relaxed">
            <li>
              <Code>kubectl</Code> and <Code>helm</Code> on your computer, and administrator access
              to the cluster: the chart creates custom resource definitions and cluster roles.
            </li>
            <li>
              A default StorageClass, for the 5Gi volume where the Trivy server keeps its database.
            </li>
            <li>
              Outbound HTTPS from the cluster to <Code>mirror.gcr.io</Code> (images and databases)
              and to the registries your workloads use.
            </li>
          </ul>
          <P>Check that you are on the right cluster and that one StorageClass is the default:</P>
          <CodeBlock title="Terminal" label="cluster check" code={guide.CHECK_CLUSTER} />
        </Section>

        <Section id="values">
          <P>
            Save this as <Code>values.yaml</Code>. It turns on every kind of report, keeps the load
            on the cluster low, and reports only high and critical vulnerabilities that have a fix.
          </P>
          <CodeBlock title="values.yaml" label="values.yaml" code={guide.VALUES_YAML} />
          <P>
            Each value is explained in{' '}
            <a href="#settings" className="font-medium underline underline-offset-4">
              What the values do
            </a>
            .
          </P>
        </Section>

        <Section id="install">
          <P>Add the chart repository:</P>
          <CodeBlock title="Terminal" label="repository commands" code={guide.ADD_REPOSITORY} />
          <P>
            Install the chart in the <Code>trivy-system</Code> namespace. Vulnfleet’s setup commands
            use the same one.
          </P>
          <CodeBlock title="Terminal" label="install command" code={guide.INSTALL} />
          <details className="max-w-prose min-w-0 text-sm">
            <summary className="cursor-pointer font-medium">
              Without adding a repository (OCI registry)
            </summary>
            <div className="mt-3 grid min-w-0">
              <CodeBlock title="Terminal" label="OCI install command" code={guide.INSTALL_OCI} />
            </div>
          </details>
        </Section>

        <Section id="verify">
          <P>Wait for the operator and the Trivy server to be ready:</P>
          <CodeBlock title="Terminal" label="readiness commands" code={guide.VERIFY_PODS} />
          <P>
            The operator then scans what is already running, two workloads at a time. The first
            reports appear within minutes; a large cluster can take a few hours to finish.
          </P>
          <CodeBlock title="Terminal" label="report commands" code={guide.VERIFY_REPORTS} />
        </Section>

        <Section id="next">
          <P>
            Vulnfleet does not find clusters by itself. In <strong>System &gt; Clusters</strong>, an
            administrator clicks <strong>Register cluster</strong> and runs the setup commands shown
            there: they create a read-only account in <Code>trivy-system</Code> and print the values
            the form asks for.
          </P>
          {admin && (
            <div>
              <Link to="/system/clusters" className={buttonVariants()}>
                Go to Clusters
                <ArrowRight aria-hidden />
              </Link>
            </div>
          )}
        </Section>

        <Section id="settings">
          <DataTable>
            <thead className={theadClass}>
              <tr>
                <Th>Value</Th>
                <Th>Here</Th>
                <Th>Effect</Th>
              </tr>
            </thead>
            <tbody>
              {SETTINGS.map((setting) => (
                <tr key={setting.name} className={rowClass}>
                  <Td className="min-w-64 font-mono text-xs whitespace-normal">{setting.name}</Td>
                  <Td className="max-w-40 font-mono text-xs whitespace-normal">{setting.value}</Td>
                  <Td className="min-w-64 whitespace-normal">{setting.effect}</Td>
                </tr>
              ))}
            </tbody>
          </DataTable>
          <P>
            <ExternalLink href="https://github.com/aquasecurity/trivy-operator/blob/main/deploy/helm/values.yaml">
              Every value of the chart
            </ExternalLink>
          </P>
        </Section>

        <Section id="upgrade">
          <P>
            To change a value, edit <Code>values.yaml</Code> and apply it again:
          </P>
          <CodeBlock title="Terminal" label="change command" code={guide.APPLY_VALUES} />
          <P>
            To move to another version, read its release notes, set <Code>trivy.image.tag</Code> to
            the Trivy version it was tested with, and run:
          </P>
          <CodeBlock title="Terminal" label="upgrade commands" code={guide.UPGRADE} />
          <P>
            <ExternalLink href="https://github.com/aquasecurity/trivy-operator/releases">
              Trivy Operator releases
            </ExternalLink>
          </P>
        </Section>

        <Section id="troubleshooting">
          <P>Start with the logs and the state of the pods:</P>
          <CodeBlock title="Terminal" label="diagnostic commands" code={guide.LOGS} />
          <dl className="grid max-w-prose gap-5">
            {PROBLEMS.map((problem) => (
              <div key={problem.symptom} className="grid gap-1">
                <dt className="font-medium">{problem.symptom}</dt>
                <dd className="leading-relaxed text-foreground/90">{problem.answer}</dd>
              </div>
            ))}
          </dl>
        </Section>

        <Section id="uninstall">
          <CodeBlock title="Terminal" label="uninstall command" code={guide.UNINSTALL} />
          <P>
            Helm keeps the custom resource definitions, and with them the reports already written.
            To remove those too:
          </P>
          <CodeBlock title="Terminal" label="CRD removal command" code={guide.DELETE_CRDS} />
          <Warning>
            This deletes every Trivy report in the cluster. If the cluster is registered in
            Vulnfleet, disable or remove it there as well.
          </Warning>
        </Section>
        <NotAffiliated />
      </article>

      <aside className="hidden xl:block">
        <div className="sticky top-22 grid gap-3">
          <p aria-hidden className="text-sm font-medium">
            On this page
          </p>
          <Contents />
        </div>
      </aside>
    </div>
  );
}

function Contents({ className }: { className?: string }) {
  return (
    <nav aria-label="On this page" className={className}>
      <ul className="grid gap-2 border-l text-sm">
        {SECTIONS.map((section) => (
          <li key={section.id}>
            <a
              href={`#${section.id}`}
              className="-ml-px block border-l border-transparent pl-3 text-muted-foreground hover:border-foreground hover:text-foreground"
            >
              {section.title}
            </a>
          </li>
        ))}
      </ul>
    </nav>
  );
}
