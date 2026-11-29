import { useMutation, useQueryClient } from '@tanstack/react-query';
import {
  brandingSchema,
  problemDetailsSchema,
  type BrandingAssetKind,
  type BrandingDto,
  type UpdateBrandingInput,
} from '@vulnfleet/shared';
import { ApiError, CSRF_HEADERS, sendJson } from '@/lib/api';
import { BRANDING_KEY } from './branding';

/** Uploads the file's raw bytes; the server checks what they are, not the declared type. */
async function uploadAsset(kind: BrandingAssetKind, file: File): Promise<BrandingDto> {
  const response = await fetch(`/api/v1/admin/branding/assets/${kind}`, {
    method: 'PUT',
    headers: {
      Accept: 'application/json',
      ...CSRF_HEADERS,
      'Content-Type': file.type || 'application/octet-stream',
    },
    credentials: 'same-origin',
    body: file,
  });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    const problem = problemDetailsSchema.safeParse(payload);
    throw new ApiError(response.status, problem.success ? problem.data : undefined);
  }
  return brandingSchema.parse(payload);
}

function useBrandingMutation<T>(fn: (input: T) => Promise<BrandingDto>) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: (branding) => {
      client.setQueryData(BRANDING_KEY, branding);
      void client.invalidateQueries({ queryKey: ['admin', 'audit'] });
    },
  });
}

export function useSaveBranding() {
  return useBrandingMutation((input: UpdateBrandingInput) =>
    sendJson('PUT', '/api/v1/admin/branding', input, brandingSchema),
  );
}

export function useUploadBrandingAsset() {
  return useBrandingMutation(({ kind, file }: { kind: BrandingAssetKind; file: File }) =>
    uploadAsset(kind, file),
  );
}

export function useRemoveBrandingAsset() {
  return useBrandingMutation((kind: BrandingAssetKind) =>
    sendJson('DELETE', `/api/v1/admin/branding/assets/${kind}`, undefined, brandingSchema),
  );
}

export function useResetBranding() {
  return useBrandingMutation(() =>
    sendJson('POST', '/api/v1/admin/branding/reset', undefined, brandingSchema),
  );
}
