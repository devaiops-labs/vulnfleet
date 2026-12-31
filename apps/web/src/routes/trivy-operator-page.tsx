import { ArrowRight } from 'lucide-react';
import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { DataTable, rowClass, Td, Th, theadClass } from '@/components/dashboard/table';
import { buttonVariants } from '@/components/ui/button';
import {
  ArchitectureDrawing,
  ImageLayersDrawing,
  ReportLifeDrawing,
} from '@/features/trivy-operator/diagrams';
import { ExternalLink, NotAffiliated } from '@/features/trivy-operator/shared';

function Section({
  title,
  intro,
  children,
}: {
  title: string;
  intro: string;
  children: ReactNode;
}) {
  return (
    <section className="grid min-w-0 gap-6">
      <div className="grid max-w-3xl gap-2">
        <h2 className="text-2xl font-semibold tracking-tight text-balance">{title}</h2>
        <p className="text-muted-foreground">{intro}</p>
      </div>
      {children}
    </section>
  );
}

const STEPS = [
  {
    title: 'It watches your workloads',
    text: 'Every new or changed Deployment, StatefulSet, DaemonSet, Job, or Pod is noticed without anyone asking for a scan.',
  },
  {
    title: 'It starts a scan job',
    text: 'A short-lived job runs Trivy against the images of that workload, a few at a time so the cluster is not overloaded.',
  },
  {
    title: 'Trivy looks for known problems',
    text: 'The job reads the image and compares what is inside with the vulnerability database, kept up to date by the Trivy server.',
  },
  {
    title: 'The result becomes a report',
    text: 'The operator stores it as a Kubernetes resource next to the workload. Anything that can read the Kubernetes API can use it.',
  },
  {
    title: 'Vulnfleet collects the reports',
    text: 'With read-only access, from every registered cluster, so you search and compare all of them here.',
  },
] as const;

const COMPARISON = [
  { topic: 'What it is', trivy: 'A command-line scanner', operator: 'A controller in the cluster' },
  { topic: 'When it scans', trivy: 'When someone runs it', operator: 'Whenever workloads change' },
  {
    topic: 'What it looks at',
    trivy: 'One image, folder, or repository',
    operator: 'Everything running in the cluster',
  },
  {
    topic: 'Where results go',
    trivy: 'The terminal or a file',
    operator: 'Reports in the Kubernetes API',
  },
  {
    topic: 'Good for',
    trivy: 'Pipelines, before an image ships',
    operator: 'Production, after it is deployed',
  },
] as const;

interface ReportKind {
  name: string;
  kinds: string;
  answers: string;
  to?: string;
  linkLabel?: string;
}

const REPORTS: readonly ReportKind[] = [
  {
    name: 'Vulnerabilities',
    kinds: 'VulnerabilityReport, ClusterVulnerabilityReport',
    answers: 'Which known vulnerabilities are in my images, and is there a fix?',
    to: '/',
    linkLabel: 'Vulnerabilities',
  },
  {
    name: 'SBOM',
    kinds: 'SbomReport, ClusterSbomReport',
    answers: 'Which components, versions, and licenses do my images contain?',
    to: '/sbom',
    linkLabel: 'SBOM',
  },
  {
    name: 'Exposed secrets',
    kinds: 'ExposedSecretReport',
    answers: 'Did a password, key, or token end up inside an image?',
    to: '/secrets',
    linkLabel: 'Exposed Secrets',
  },
  {
    name: 'Configuration audit',
    kinds: 'ConfigAuditReport, ClusterConfigAuditReport',
    answers: 'Are my workloads configured safely (root user, limits, capabilities)?',
    to: '/config-audit',
    linkLabel: 'Config Audit',
  },
  {
    name: 'RBAC assessment',
    kinds: 'RbacAssessmentReport, ClusterRbacAssessmentReport',
    answers: 'Do any roles grant more than they should?',
  },
  {
    name: 'Infrastructure assessment',
    kinds: 'InfraAssessmentReport, ClusterInfraAssessmentReport',
    answers: 'Are the control plane and the nodes set up safely?',
  },
  {
    name: 'Compliance',
    kinds: 'ClusterComplianceReport',
    answers: 'How does the cluster measure against benchmarks such as CIS and NSA?',
  },
];

/** What Trivy and the Trivy Operator are, and where Vulnfleet fits. */
export function TrivyOperatorPage() {
  return (
    <article className="mx-auto grid w-full max-w-6xl min-w-0 gap-16 pt-4 pb-10">
      <header className="grid min-w-0 items-center gap-10 xl:grid-cols-[minmax(0,5fr)_minmax(0,6fr)]">
        <div className="grid gap-5">
          <h1 className="text-4xl leading-[1.1] font-semibold tracking-tight text-balance">
            The scanner behind the numbers in this portal
          </h1>
          <p className="max-w-prose text-lg text-muted-foreground">
            Trivy finds known security problems in container images. The Trivy Operator runs it
            continuously inside your Kubernetes cluster. Vulnfleet brings the results of all your
            clusters together.
          </p>
          <div className="flex flex-wrap items-center gap-3">
            <Link to="/trivy-operator/install" className={buttonVariants()}>
              Install the Trivy Operator
              <ArrowRight aria-hidden />
            </Link>
          </div>
        </div>
        <div className="min-w-0 rounded-xl border bg-muted/30 p-4 sm:p-6">
          <ImageLayersDrawing />
        </div>
      </header>

      <Section
        title="Trivy and the Trivy Operator"
        intro="They share the same engine. Trivy answers “is this image safe?” when you ask. The operator keeps asking, for everything that is running."
      >
        <DataTable>
          <thead className={theadClass}>
            <tr>
              <Th>
                <span className="sr-only">Topic</span>
              </Th>
              <Th>Trivy</Th>
              <Th>Trivy Operator</Th>
            </tr>
          </thead>
          <tbody>
            {COMPARISON.map((row) => (
              <tr key={row.topic} className={rowClass}>
                <th
                  scope="row"
                  className="px-3 py-3 text-left font-normal whitespace-nowrap text-muted-foreground"
                >
                  {row.topic}
                </th>
                <Td className="py-3 whitespace-normal">{row.trivy}</Td>
                <Td className="py-3 whitespace-normal">{row.operator}</Td>
              </tr>
            ))}
          </tbody>
        </DataTable>
      </Section>

      <Section
        title="How a scan happens"
        intro="From a new deployment to a line in Vulnfleet, with nobody pressing a button. The numbers match the drawing."
      >
        <div className="min-w-0 rounded-xl border p-3 sm:p-6">
          <ArchitectureDrawing />
        </div>
        <ol className="grid gap-x-8 gap-y-6 sm:grid-cols-2 lg:grid-cols-3">
          {STEPS.map((step, index) => (
            <li key={step.title} className="flex gap-3">
              <span
                aria-hidden
                className="flex size-6 shrink-0 items-center justify-center rounded-full bg-foreground text-xs font-semibold text-background"
              >
                {index + 1}
              </span>
              <div className="grid content-start gap-1">
                <h3 className="font-medium">{step.title}</h3>
                <p className="text-sm text-muted-foreground">{step.text}</p>
              </div>
            </li>
          ))}
        </ol>
      </Section>

      <Section
        title="Reports stay fresh"
        intro="New vulnerabilities are published every day, so an image that was clean yesterday may not be today. With the values of the installation guide, each report lasts 24 hours and the workload is then scanned again."
      >
        <div className="min-w-0 rounded-xl border p-3 sm:p-6">
          <ReportLifeDrawing />
        </div>
      </Section>

      <Section
        title="What the reports tell you"
        intro="The operator writes several kinds of report. Vulnfleet shows the first four."
      >
        <DataTable>
          <thead className={theadClass}>
            <tr>
              <Th>Report</Th>
              <Th>The question it answers</Th>
              <Th>In Vulnfleet</Th>
            </tr>
          </thead>
          <tbody>
            {REPORTS.map((report) => (
              <tr key={report.name} className={rowClass}>
                <Td className="whitespace-normal">
                  <div className="font-medium">{report.name}</div>
                  <div className="font-mono text-xs [overflow-wrap:anywhere] text-muted-foreground">
                    {report.kinds}
                  </div>
                </Td>
                <Td className="min-w-56 whitespace-normal">{report.answers}</Td>
                <Td>
                  {report.to ? (
                    <Link to={report.to} className="font-medium underline underline-offset-4">
                      {report.linkLabel}
                    </Link>
                  ) : (
                    <span className="text-muted-foreground">Not shown yet</span>
                  )}
                </Td>
              </tr>
            ))}
          </tbody>
        </DataTable>
      </Section>

      <section className="grid gap-4 rounded-xl border bg-muted/30 p-6 sm:p-8">
        <div className="grid max-w-3xl gap-2">
          <h2 className="text-2xl font-semibold tracking-tight">Ready to scan a cluster?</h2>
          <p className="text-muted-foreground">
            The installation takes one Helm chart and a small values file. Once the first reports
            appear, register the cluster in Vulnfleet.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
          <Link to="/trivy-operator/install" className={buttonVariants()}>
            Install the Trivy Operator
            <ArrowRight aria-hidden />
          </Link>
          <ExternalLink href="https://trivy.dev/">Trivy website</ExternalLink>
          <ExternalLink href="https://aquasecurity.github.io/trivy-operator/latest/">
            Trivy Operator documentation
          </ExternalLink>
        </div>
      </section>
      <NotAffiliated />
    </article>
  );
}
