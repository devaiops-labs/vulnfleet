import { QueryClientProvider } from '@tanstack/react-query';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { createBrowserRouter, RouterProvider } from 'react-router';
import { BrandingEffects } from '@/features/branding/branding';
import { applyTheme, getInitialTheme } from '@/lib/theme';
import { createQueryClient } from '@/query-client';
import { routes } from '@/router';
import './index.css';

applyTheme(getInitialTheme());

const root = document.getElementById('root');
if (!root) throw new Error('Root element not found');

createRoot(root).render(
  <StrictMode>
    <QueryClientProvider client={createQueryClient()}>
      <BrandingEffects />
      <RouterProvider router={createBrowserRouter(routes)} />
    </QueryClientProvider>
  </StrictMode>,
);
