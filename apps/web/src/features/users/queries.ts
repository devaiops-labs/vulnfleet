import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  userListSchema,
  userSchema,
  type CreateUserInput,
  type ResetPasswordInput,
  type UpdateUserInput,
} from '@vulnfleet/shared';
import { fetchJson, sendJson, toQueryString } from '@/lib/api';

export interface UserListParams {
  search?: string;
  page: number;
  sort: string;
}

export function useUsers(params: UserListParams) {
  return useQuery({
    queryKey: ['admin', 'users', params],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/admin/users${toQueryString({ ...params, search: params.search || undefined, pageSize: 50 })}`,
        userListSchema,
        { signal },
      ),
    placeholderData: keepPreviousData,
  });
}

function useUserMutation<TVariables, TResult>(fn: (variables: TVariables) => Promise<TResult>) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: () => client.invalidateQueries({ queryKey: ['admin', 'users'] }),
  });
}

export const useCreateUser = () =>
  useUserMutation((input: CreateUserInput) =>
    sendJson('POST', '/api/v1/admin/users', input, userSchema),
  );

export const useUpdateUser = () =>
  useUserMutation(({ id, input }: { id: string; input: UpdateUserInput }) =>
    sendJson('PATCH', `/api/v1/admin/users/${encodeURIComponent(id)}`, input, userSchema),
  );

export const useResetPassword = () =>
  useUserMutation(({ id, input }: { id: string; input: ResetPasswordInput }) =>
    sendJson('POST', `/api/v1/admin/users/${encodeURIComponent(id)}/password`, input, userSchema),
  );
