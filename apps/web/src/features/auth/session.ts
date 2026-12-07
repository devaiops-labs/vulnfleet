/** Query key of the signed-in user: the user, or null when nobody is signed in. */
export const meQueryKey = ['auth', 'me'] as const;

/** Set when a signed-in user's session ended on the server; read by the sign-in page. */
export const sessionExpiredQueryKey = ['auth', 'session-expired'] as const;
