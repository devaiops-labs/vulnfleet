import { Navigate, useLocation, type RouteObject } from 'react-router';
import { AppLayout } from '@/components/app-layout';
import { SystemLayout } from '@/components/system-layout';
import { LoginPage } from '@/routes/login-page';
import { ErrorPage } from '@/routes/error-page';
import { NotFoundPage } from '@/routes/not-found-page';
import { OverviewPage } from '@/routes/overview-page';

/** /admin/... (0.1.x) to /system/..., keeping the rest of the address. */
function LegacyAdminRedirect() {
  const location = useLocation();
  return (
    <Navigate
      to={`${location.pathname.replace(/^\/admin/, '/system')}${location.search}`}
      replace
    />
  );
}

// The landing page ships in the main bundle; other screens load on first visit.
export const routes: RouteObject[] = [
  { path: 'login', element: <LoginPage />, errorElement: <ErrorPage /> },
  {
    path: 'change-password',
    errorElement: <ErrorPage />,
    lazy: async () => ({
      Component: (await import('@/routes/change-password-page')).ChangePasswordPage,
    }),
  },
  {
    element: <AppLayout />,
    errorElement: <ErrorPage />,
    children: [
      { index: true, element: <OverviewPage /> },
      {
        path: 'clusters/:id',
        lazy: async () => ({ Component: (await import('@/routes/cluster-page')).ClusterPage }),
      },
      {
        path: 'findings',
        lazy: async () => ({ Component: (await import('@/routes/findings-page')).FindingsPage }),
      },
      {
        path: 'vulnerabilities',
        lazy: async () => ({
          Component: (await import('@/routes/vulnerabilities-page')).VulnerabilitiesPage,
        }),
      },
      {
        path: 'vulnerabilities/:id',
        lazy: async () => ({
          Component: (await import('@/routes/vulnerability-page')).VulnerabilityPage,
        }),
      },
      {
        path: 'images',
        lazy: async () => ({ Component: (await import('@/routes/images-page')).ImagesPage }),
      },
      {
        path: 'images/:id',
        lazy: async () => ({ Component: (await import('@/routes/image-page')).ImagePage }),
      },
      // SBOM area (docs/adr/0021).
      {
        path: 'sbom',
        lazy: async () => ({
          Component: (await import('@/routes/sbom-overview-page')).SbomOverviewPage,
        }),
      },
      {
        path: 'sbom/components',
        lazy: async () => ({
          Component: (await import('@/routes/sbom-components-page')).SbomComponentsPage,
        }),
      },
      {
        path: 'sbom/images',
        lazy: async () => ({
          Component: (await import('@/routes/sbom-images-page')).SbomImagesPage,
        }),
      },
      // Exposed secrets area (docs/adr/0023).
      {
        path: 'secrets',
        lazy: async () => ({
          Component: (await import('@/routes/secrets-overview-page')).SecretsOverviewPage,
        }),
      },
      {
        path: 'secrets/findings',
        lazy: async () => ({
          Component: (await import('@/routes/secrets-findings-page')).SecretsFindingsPage,
        }),
      },
      {
        path: 'secrets/images',
        lazy: async () => ({
          Component: (await import('@/routes/secrets-images-page')).SecretsImagesPage,
        }),
      },
      // Config audit area (docs/adr/0024).
      {
        path: 'config-audit',
        lazy: async () => ({
          Component: (await import('@/routes/config-audit-overview-page')).ConfigAuditOverviewPage,
        }),
      },
      {
        path: 'config-audit/findings',
        lazy: async () => ({
          Component: (await import('@/routes/config-audit-findings-page')).ConfigAuditFindingsPage,
        }),
      },
      {
        path: 'config-audit/resources',
        lazy: async () => ({
          Component: (await import('@/routes/config-audit-resources-page'))
            .ConfigAuditResourcesPage,
        }),
      },
      // Documentation about the scanner whose reports the portal shows.
      {
        path: 'trivy-operator',
        lazy: async () => ({
          Component: (await import('@/routes/trivy-operator-page')).TrivyOperatorPage,
        }),
      },
      {
        path: 'trivy-operator/install',
        lazy: async () => ({
          Component: (await import('@/routes/trivy-operator-install-page'))
            .TrivyOperatorInstallPage,
        }),
      },
      {
        path: 'system',
        element: <SystemLayout />,
        children: [
          { index: true, element: <Navigate to="/system/clusters" replace /> },
          {
            path: 'clusters',
            lazy: async () => ({
              Component: (await import('@/routes/admin-clusters-page')).AdminClustersPage,
            }),
          },
          {
            path: 'clusters/:id',
            lazy: async () => ({
              Component: (await import('@/routes/admin-cluster-page')).AdminClusterPage,
            }),
          },
          {
            path: 'users',
            lazy: async () => ({
              Component: (await import('@/routes/admin-users-page')).AdminUsersPage,
            }),
          },
          {
            path: 'groups',
            lazy: async () => ({
              Component: (await import('@/routes/admin-groups-page')).AdminGroupsPage,
            }),
          },
          {
            path: 'groups/:id',
            lazy: async () => ({
              Component: (await import('@/routes/admin-group-page')).AdminGroupPage,
            }),
          },
          {
            path: 'audit',
            lazy: async () => ({
              Component: (await import('@/routes/admin-audit-page')).AdminAuditPage,
            }),
          },
          {
            path: 'settings',
            children: [
              { index: true, element: <Navigate to="/system/settings/branding" replace /> },
              {
                path: 'branding',
                lazy: async () => ({
                  Component: (await import('@/routes/admin-branding-page')).AdminBrandingPage,
                }),
              },
              {
                path: 'severities',
                lazy: async () => ({
                  Component: (await import('@/routes/settings-severities-page'))
                    .SettingsSeveritiesPage,
                }),
              },
              {
                path: 'email',
                lazy: async () => ({
                  Component: (await import('@/routes/settings-email-page')).SettingsEmailPage,
                }),
              },
              {
                path: 'api-tokens',
                lazy: async () => ({
                  Component: (await import('@/routes/settings-api-tokens-page'))
                    .SettingsApiTokensPage,
                }),
              },
              {
                path: 'suppressions',
                lazy: async () => ({
                  Component: (await import('@/routes/settings-suppressions-page'))
                    .SettingsSuppressionsPage,
                }),
              },
              {
                path: 'sso',
                lazy: async () => ({
                  Component: (await import('@/routes/settings-sso-page')).SettingsSsoPage,
                }),
              },
            ],
          },
        ],
      },
      // Addresses of 0.1.x, kept so bookmarks keep working.
      { path: 'admin', element: <Navigate to="/system" replace /> },
      { path: 'admin/branding', element: <Navigate to="/system/settings/branding" replace /> },
      { path: 'admin/*', element: <LegacyAdminRedirect /> },
      { path: '*', element: <NotFoundPage /> },
    ],
  },
];
