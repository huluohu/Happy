// Every browser auth-mode read/login/logout shares one origin-wide Web Lock.
// This also coordinates first-time tabs before a login-intent cookie exists.
export interface AuthenticationLocks {
  request<T>(name: string, action: () => Promise<T>): Promise<T>;
}
export function authenticationRequest<T>(
  locks: AuthenticationLocks | undefined,
  action: () => Promise<T>,
  current: () => boolean = () => true,
): Promise<T> {
  if (!locks) return Promise.reject(new Error("login_unavailable"));
  return locks.request("happy-auth-transition-v1", () => {
    if (!current()) throw new Error("authentication_superseded");
    return action();
  });
}
