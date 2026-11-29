import type { RouteObject } from 'react-router';
import { AppLayout } from '@/components/app-layout';
import { LoginPage } from '@/routes/login-page';
import { ErrorPage } from '@/routes/error-page';
import { NotFoundPage } from '@/routes/not-found-page';
import { OverviewPage } from '@/routes/overview-page';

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
        path: 'admin/users',
        lazy: async () => ({
          Component: (await import('@/routes/admin-users-page')).AdminUsersPage,
        }),
      },
      {
        path: 'admin/branding',
        lazy: async () => ({
          Component: (await import('@/routes/admin-branding-page')).AdminBrandingPage,
        }),
      },
      {
        path: 'admin/groups',
        lazy: async () => ({
          Component: (await import('@/routes/admin-groups-page')).AdminGroupsPage,
        }),
      },
      {
        path: 'admin/groups/:id',
        lazy: async () => ({
          Component: (await import('@/routes/admin-group-page')).AdminGroupPage,
        }),
      },
      {
        path: 'admin/clusters',
        lazy: async () => ({
          Component: (await import('@/routes/admin-clusters-page')).AdminClustersPage,
        }),
      },
      {
        path: 'admin/clusters/:id',
        lazy: async () => ({
          Component: (await import('@/routes/admin-cluster-page')).AdminClusterPage,
        }),
      },
      {
        path: 'admin/audit',
        lazy: async () => ({
          Component: (await import('@/routes/admin-audit-page')).AdminAuditPage,
        }),
      },
      { path: '*', element: <NotFoundPage /> },
    ],
  },
];
