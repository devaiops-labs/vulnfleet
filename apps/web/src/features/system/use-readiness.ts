import { useQuery } from '@tanstack/react-query';
import { healthResponseSchema } from '@vulnfleet/shared';
import { fetchJson } from '@/lib/api';

export function useReadiness() {
  return useQuery({
    queryKey: ['health', 'ready'],
    queryFn: ({ signal }) =>
      fetchJson('/health/ready', healthResponseSchema, { acceptStatuses: [503], signal }),
    refetchInterval: 30_000,
  });
}
