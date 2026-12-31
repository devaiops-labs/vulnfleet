import type { ReactNode } from 'react';

/**
 * Original drawings for the Trivy Operator pages, as inline SVG: they follow the light and
 * dark theme and load nothing from outside. No Trivy or Aqua Security logos (CLAUDE.md).
 */

const box = 'fill-card stroke-border';
const boxTitle = 'fill-foreground text-[15px] font-semibold';
const boxText = 'fill-muted-foreground text-[12.5px]';
const accentBox = 'fill-series-1/10 stroke-series-1';
const line = 'fill-none stroke-muted-foreground';

/** Keeps the text of a drawing readable: on narrow screens it scrolls sideways instead. */
function Drawing({
  label,
  viewBox,
  className,
  children,
}: {
  label: string;
  viewBox: string;
  className: string;
  children: ReactNode;
}) {
  return (
    <div className="relative overflow-x-auto" tabIndex={0} role="region" aria-label={label}>
      <svg viewBox={viewBox} role="img" aria-label={label} className={className}>
        {children}
      </svg>
    </div>
  );
}

function ArrowHead({ id }: { id: string }) {
  return (
    <defs>
      <marker
        id={id}
        viewBox="0 0 10 10"
        refX="9"
        refY="5"
        markerWidth="7"
        markerHeight="7"
        orient="auto-start-reverse"
      >
        <path d="M0 0 L10 5 L0 10 z" className="fill-muted-foreground" />
      </marker>
    </defs>
  );
}

function Node({
  x,
  y,
  w,
  h = 64,
  title,
  text,
  accent = false,
}: {
  x: number;
  y: number;
  w: number;
  h?: number;
  title: string;
  text: string;
  accent?: boolean;
}) {
  return (
    <g>
      <rect x={x} y={y} width={w} height={h} rx="8" className={accent ? accentBox : box} />
      <text x={x + 14} y={y + 27} className={boxTitle}>
        {title}
      </text>
      <text x={x + 14} y={y + 47} className={boxText}>
        {text}
      </text>
    </g>
  );
}

/** The number of a step, on its arrow; the text next to the drawing explains it. */
function Step({ x, y, n }: { x: number; y: number; n: number }) {
  return (
    <g>
      <circle cx={x} cy={y} r="12" className="fill-foreground" />
      <text
        x={x}
        y={y + 4.5}
        textAnchor="middle"
        className="fill-background text-[13px] font-semibold"
      >
        {n}
      </text>
    </g>
  );
}

const LAYERS = [
  { y: 40, title: 'Your application', text: 'Binaries, configuration files', find: 'Secrets' },
  {
    y: 104,
    title: 'Libraries',
    text: 'npm, Maven, pip, Go modules…',
    find: 'Library vulnerabilities',
  },
  { y: 168, title: 'System packages', text: 'openssl, glibc, curl…', find: 'OS vulnerabilities' },
  {
    y: 232,
    title: 'Base image',
    text: 'Debian, Alpine, Red Hat…',
    find: 'End-of-life versions',
  },
] as const;

/** A container image opened into its layers, and what Trivy looks for in each. */
export function ImageLayersDrawing() {
  return (
    <Drawing
      label="The layers of a container image and what Trivy finds in each: secrets in the application, vulnerabilities in libraries and system packages, and end-of-life base images"
      viewBox="0 0 620 304"
      className="w-full min-w-[34rem]"
    >
      <ArrowHead id="layers-arrow" />
      <text x="20" y="22" className={boxText}>
        Container image
      </text>
      <text x="410" y="22" className={boxText}>
        What Trivy finds
      </text>
      {LAYERS.map((layer) => (
        <g key={layer.title}>
          <rect x="20" y={layer.y} width="270" height="54" rx="6" className={box} />
          <rect x="20" y={layer.y + 12} width="3" height="30" rx="1.5" className="fill-series-1" />
          <text x="38" y={layer.y + 23} className={boxTitle}>
            {layer.title}
          </text>
          <text x="38" y={layer.y + 42} className={boxText}>
            {layer.text}
          </text>
          <path
            d={`M298 ${String(layer.y + 27)} H400`}
            strokeWidth="1.5"
            className={line}
            markerEnd="url(#layers-arrow)"
          />
          <text x="410" y={layer.y + 32} className="fill-foreground text-[14px] font-medium">
            {layer.find}
          </text>
        </g>
      ))}
      {/* The scan line crosses every layer. */}
      <line
        x1="349"
        y1="34"
        x2="349"
        y2="292"
        strokeWidth="2"
        strokeDasharray="5 5"
        className="stroke-series-1"
      />
    </Drawing>
  );
}

/** How the operator, its scan jobs, and Vulnfleet fit together. */
export function ArchitectureDrawing() {
  return (
    <Drawing
      label="In the cluster, the Trivy Operator watches workloads, starts scan jobs, and stores the results as reports. Scan jobs pull images from the registry and match them against the vulnerability database of the Trivy server. Vulnfleet, outside the cluster, only reads the reports."
      viewBox="0 0 960 424"
      className="w-full min-w-[52rem]"
    >
      <ArrowHead id="architecture-arrow" />
      <rect
        x="8"
        y="8"
        width="690"
        height="408"
        rx="12"
        strokeDasharray="6 5"
        className="fill-muted/40 stroke-border"
      />
      <text x="26" y="34" className="fill-muted-foreground text-[13px] font-medium">
        Your Kubernetes cluster
      </text>

      <Node x={32} y={56} w={230} title="Workloads" text="Deployments, Jobs, Pods…" />
      <Node x={32} y={190} w={230} title="Trivy Operator" text="Runs in trivy-system" accent />
      <Node x={440} y={56} w={232} title="Scan job" text="One per workload, then removed" />
      <Node x={440} y={190} w={232} title="Trivy server" text="Keeps the database in one place" />
      <Node
        x={32}
        y={326}
        w={640}
        h={68}
        title="Reports"
        text="Vulnerabilities, SBOM, exposed secrets, config audit: stored as Kubernetes resources"
      />

      <Node x={748} y={56} w={204} title="Image registry" text="Where your images live" />
      <Node x={748} y={190} w={204} title="Trivy database" text="Known vulnerabilities" />
      <Node
        x={748}
        y={326}
        w={204}
        h={68}
        title="Vulnfleet"
        text="Every cluster, one place"
        accent
      />

      <g strokeWidth="1.5" className={line}>
        <path d="M147 190 V124" markerEnd="url(#architecture-arrow)" />
        <path d="M262 222 H351 V88 H436" markerEnd="url(#architecture-arrow)" />
        <path d="M748 88 H676" markerEnd="url(#architecture-arrow)" />
        <path
          d="M556 124 V186"
          markerStart="url(#architecture-arrow)"
          markerEnd="url(#architecture-arrow)"
        />
        <path d="M748 222 H676" markerEnd="url(#architecture-arrow)" />
        <path d="M147 254 V322" markerEnd="url(#architecture-arrow)" />
        <path d="M672 360 H744" markerEnd="url(#architecture-arrow)" />
      </g>

      <Step x={147} y={157} n={1} />
      <Step x={351} y={155} n={2} />
      <Step x={556} y={155} n={3} />
      <Step x={147} y={288} n={4} />
      <Step x={710} y={360} n={5} />
    </Drawing>
  );
}

const LIFE = [
  { x: 90, title: 'Deploy', text: 'A workload appears' },
  { x: 300, title: 'Scan', text: 'A job checks its images' },
  { x: 510, title: 'Report', text: 'The result is stored' },
  { x: 720, title: '24 hours later', text: 'The report expires' },
] as const;

/** The life of a report with scannerReportTTL: 24h. */
export function ReportLifeDrawing() {
  return (
    <Drawing
      label="The life of a report: a workload is deployed, a job scans it, the report is stored, and after 24 hours it expires and the workload is scanned again"
      viewBox="0 0 810 170"
      className="w-full min-w-[44rem]"
    >
      <ArrowHead id="life-arrow" />
      <path d="M90 90 H720" strokeWidth="2" className="stroke-border" />
      <path
        d="M720 74 V34 Q720 22 708 22 H312 Q300 22 300 34 V72"
        strokeWidth="1.5"
        strokeDasharray="5 5"
        className={line}
        markerEnd="url(#life-arrow)"
      />
      <text x="510" y="14" textAnchor="middle" className={boxText}>
        Scanned again with the latest database
      </text>
      {LIFE.map((stage) => (
        <g key={stage.title}>
          <circle
            cx={stage.x}
            cy="90"
            r="9"
            strokeWidth="3"
            className="fill-background stroke-series-1"
          />
          <text x={stage.x} y="126" textAnchor="middle" className={boxTitle}>
            {stage.title}
          </text>
          <text x={stage.x} y="147" textAnchor="middle" className={boxText}>
            {stage.text}
          </text>
        </g>
      ))}
    </Drawing>
  );
}
