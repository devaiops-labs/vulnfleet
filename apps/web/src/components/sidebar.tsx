import { useState } from 'react';
import {
  BookOpen,
  Boxes,
  ChevronRight,
  ClipboardCheck,
  KeyRound,
  LayoutDashboard,
  Settings2,
  ShieldAlert,
  type LucideIcon,
} from 'lucide-react';
import { Link, useLocation } from 'react-router';
import { useConfigAuditStatus } from '@/features/config-audit/queries';
import { useCurrentUser } from '@/features/auth/queries';
import { useSbomStatus } from '@/features/sbom/queries';
import { useSecretStatus } from '@/features/secrets/queries';
import { cn } from '@/lib/utils';

/** Whether an item is the current page, from the path and the query string. */
type Match = (pathname: string, search: URLSearchParams) => boolean;

export interface NavItem {
  to: string;
  label: string;
  match: Match;
  /** Shown only when the SBOM feature is on. */
  sbom?: boolean;
  /** Shown only when the exposed secrets feature is on. */
  secrets?: boolean;
  /** Shown only when the config audit feature is on. */
  configAudit?: boolean;
}

export interface NavSection {
  /** A heading inside a group (System > Settings). */
  title?: string;
  items: readonly NavItem[];
}

export interface NavGroup {
  key:
    | 'overview'
    | 'vulnerabilities'
    | 'sbom'
    | 'secrets'
    | 'configAudit'
    | 'trivyOperator'
    | 'system';
  label: string;
  icon: LucideIcon;
  sections: readonly NavSection[];
}

const under =
  (prefix: string): Match =>
  (pathname) =>
    pathname === prefix || pathname.startsWith(`${prefix}/`);

/** The image page belongs to the SBOM group when its SBOM tab is open. */
const imageSbomTab: Match = (pathname, search) =>
  pathname.startsWith('/images/') && search.get('tab') === 'sbom';

/** The image page belongs to the Exposed Secrets group when its secrets tab is open. */
const imageSecretsTab: Match = (pathname, search) =>
  pathname.startsWith('/images/') && search.get('tab') === 'secrets';

/**
 * The side menu (docs/adr/0021): Overview (one overview per report type), then one group
 * per report type, then the Trivy Operator documentation, then System. Each group expands in
 * place; a new report type (Compliance...) adds its overview to the Overview group and a
 * group of its own.
 */
export const NAV_GROUPS: readonly NavGroup[] = [
  {
    key: 'overview',
    label: 'Overview',
    icon: LayoutDashboard,
    sections: [
      {
        items: [
          { to: '/', label: 'Vulnerabilities', match: (pathname) => pathname === '/' },
          { to: '/sbom', label: 'SBOM', match: (pathname) => pathname === '/sbom', sbom: true },
          {
            to: '/secrets',
            label: 'Exposed Secrets',
            match: (pathname) => pathname === '/secrets',
            secrets: true,
          },
          {
            to: '/config-audit',
            label: 'Config Audit',
            match: (pathname) => pathname === '/config-audit',
            configAudit: true,
          },
        ],
      },
    ],
  },
  {
    key: 'vulnerabilities',
    label: 'Vulnerabilities',
    icon: ShieldAlert,
    sections: [
      {
        items: [
          { to: '/findings', label: 'Findings', match: under('/findings') },
          { to: '/vulnerabilities', label: 'Vulnerabilities', match: under('/vulnerabilities') },
          {
            to: '/images',
            label: 'Images',
            match: (pathname, search) =>
              under('/images')(pathname, search) &&
              !imageSbomTab(pathname, search) &&
              !imageSecretsTab(pathname, search),
          },
        ],
      },
    ],
  },
  {
    key: 'sbom',
    label: 'SBOM',
    icon: Boxes,
    sections: [
      {
        items: [
          { to: '/sbom/components', label: 'Components', match: under('/sbom/components') },
          {
            to: '/sbom/images',
            label: 'Images',
            match: (pathname, search) =>
              under('/sbom/images')(pathname, search) || imageSbomTab(pathname, search),
          },
        ],
      },
    ],
  },
  {
    key: 'secrets',
    label: 'Exposed Secrets',
    icon: KeyRound,
    sections: [
      {
        items: [
          { to: '/secrets/findings', label: 'Findings', match: under('/secrets/findings') },
          {
            to: '/secrets/images',
            label: 'Images',
            match: (pathname, search) =>
              under('/secrets/images')(pathname, search) || imageSecretsTab(pathname, search),
          },
        ],
      },
    ],
  },
  {
    key: 'configAudit',
    label: 'Config Audit',
    icon: ClipboardCheck,
    sections: [
      {
        items: [
          {
            to: '/config-audit/findings',
            label: 'Misconfigurations',
            match: under('/config-audit/findings'),
          },
          {
            to: '/config-audit/resources',
            label: 'Resources',
            match: under('/config-audit/resources'),
          },
        ],
      },
    ],
  },
  {
    // Documentation, for every signed-in user: no report data.
    key: 'trivyOperator',
    label: 'Trivy Operator',
    icon: BookOpen,
    sections: [
      {
        items: [
          {
            to: '/trivy-operator',
            label: 'About',
            match: (pathname) => pathname === '/trivy-operator',
          },
          {
            to: '/trivy-operator/install',
            label: 'Installation',
            match: under('/trivy-operator/install'),
          },
        ],
      },
    ],
  },
  {
    key: 'system',
    label: 'System',
    icon: Settings2,
    sections: [
      {
        items: [
          { to: '/system/clusters', label: 'Clusters', match: under('/system/clusters') },
          { to: '/system/users', label: 'Users', match: under('/system/users') },
          { to: '/system/groups', label: 'Groups', match: under('/system/groups') },
          { to: '/system/audit', label: 'Audit', match: under('/system/audit') },
        ],
      },
      {
        title: 'Settings',
        items: [
          {
            to: '/system/settings/branding',
            label: 'Branding',
            match: under('/system/settings/branding'),
          },
          {
            to: '/system/settings/severities',
            label: 'Severity levels',
            match: under('/system/settings/severities'),
          },
          {
            to: '/system/settings/suppressions',
            label: 'Suppressions',
            match: under('/system/settings/suppressions'),
          },
          {
            to: '/system/settings/sso',
            label: 'Single sign on',
            match: under('/system/settings/sso'),
          },
          { to: '/system/settings/email', label: 'Email', match: under('/system/settings/email') },
          {
            to: '/system/settings/api-tokens',
            label: 'API tokens',
            match: under('/system/settings/api-tokens'),
          },
        ],
      },
    ],
  },
];

const itemClass = (active: boolean) =>
  cn(
    'block rounded-md px-2.5 py-1.5 text-sm whitespace-nowrap',
    active
      ? 'bg-accent font-medium text-foreground shadow-[inset_2px_0_0_var(--primary)]'
      : 'text-muted-foreground hover:bg-accent/60 hover:text-foreground',
  );

const headerClass = (active: boolean) =>
  cn(
    'flex w-full items-center gap-2 rounded-md px-2.5 py-2 text-left text-sm',
    active
      ? 'font-medium text-foreground'
      : 'text-muted-foreground hover:bg-accent/60 hover:text-foreground',
  );

function groupIsActive(group: NavGroup, pathname: string, search: URLSearchParams): boolean {
  return group.sections.some((section) =>
    section.items.some((item) => item.match(pathname, search)),
  );
}

/**
 * Always-visible side menu. Overview, Vulnerabilities, SBOM, Exposed Secrets, Config Audit,
 * Trivy Operator, and System are groups that expand when clicked. The group of the current page starts expanded.
 * SBOM, Exposed Secrets, and Config Audit are hidden when the API says they are off, System for
 * anyone but platform admins.
 */
export function Sidebar({
  collapsed = false,
  onExpand,
  onNavigate,
}: {
  /** Icons only (the arrow at the bottom of the menu); a group click expands the menu. */
  collapsed?: boolean;
  onExpand?: () => void;
  onNavigate?: () => void;
}) {
  const me = useCurrentUser();
  const sbom = useSbomStatus();
  const secrets = useSecretStatus();
  const configAudit = useConfigAuditStatus();
  const location = useLocation();
  const search = new URLSearchParams(location.search);
  // Groups the person opened or closed; the others follow the current page.
  const [toggled, setToggled] = useState<Partial<Record<NavGroup['key'], boolean>>>({});

  const sbomEnabled = sbom.data?.enabled === true;
  const secretsEnabled = secrets.data?.enabled === true;
  const configAuditEnabled = configAudit.data?.enabled === true;
  const groups = NAV_GROUPS.filter((group) => {
    if (group.key === 'sbom') return sbomEnabled;
    if (group.key === 'secrets') return secretsEnabled;
    if (group.key === 'configAudit') return configAuditEnabled;
    if (group.key === 'system') return me.data?.isPlatformAdmin === true;
    return true;
  }).map((group) => ({
    ...group,
    sections: group.sections.map((section) => ({
      ...section,
      items: section.items.filter(
        (item) =>
          (sbomEnabled || !item.sbom) &&
          (secretsEnabled || !item.secrets) &&
          (configAuditEnabled || !item.configAudit),
      ),
    })),
  }));

  return (
    <nav aria-label="Main" className="flex flex-col gap-1">
      {groups.map((group) => {
        const active = groupIsActive(group, location.pathname, search);
        const open = toggled[group.key] ?? active;
        const listId = `nav-group-${group.key}`;
        if (collapsed) {
          return (
            <button
              key={group.key}
              type="button"
              aria-label={group.label}
              aria-expanded={false}
              title={group.label}
              onClick={() => {
                setToggled((current) => ({ ...current, [group.key]: true }));
                onExpand?.();
              }}
              className={cn(
                headerClass(active),
                'justify-center px-0',
                active && 'bg-accent shadow-[inset_2px_0_0_var(--primary)]',
              )}
            >
              <group.icon aria-hidden className="size-4 shrink-0" />
            </button>
          );
        }
        return (
          <div key={group.key}>
            <button
              type="button"
              aria-expanded={open}
              aria-controls={listId}
              onClick={() => {
                setToggled((current) => ({ ...current, [group.key]: !open }));
              }}
              className={headerClass(active)}
            >
              <group.icon aria-hidden className="size-4 shrink-0" />
              <span className="flex-1">{group.label}</span>
              <ChevronRight
                aria-hidden
                className={cn('size-4 shrink-0 transition-transform', open && 'rotate-90')}
              />
            </button>
            {open && (
              <div id={listId} className="mt-1 mb-2 ml-4 flex flex-col gap-2 border-l pl-2">
                {group.sections.map((section, index) => (
                  <ul
                    key={section.title ?? index}
                    aria-label={section.title ? `${group.label} ${section.title}` : group.label}
                    className="flex flex-col gap-0.5"
                  >
                    {section.title && (
                      <li
                        aria-hidden
                        className="px-2.5 pt-1 pb-0.5 text-xs font-medium tracking-wide text-muted-foreground uppercase"
                      >
                        {section.title}
                      </li>
                    )}
                    {section.items.map((item) => {
                      const current = item.match(location.pathname, search);
                      return (
                        <li key={item.to}>
                          <Link
                            to={item.to}
                            onClick={onNavigate}
                            aria-current={current ? 'page' : undefined}
                            className={itemClass(current)}
                          >
                            {item.label}
                          </Link>
                        </li>
                      );
                    })}
                  </ul>
                ))}
              </div>
            )}
          </div>
        );
      })}
    </nav>
  );
}
