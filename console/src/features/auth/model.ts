import { ApiError } from "../../app/api";

/** A message to show, with what it needs. */
export interface Message {
  key: string;
  min?: number;
}

export type Field = "username" | "displayName" | "password" | "confirm";

/** The server's rule for a username, kept in step with it. */
export const usernamePattern = /^[a-z0-9][a-z0-9_-]{2,47}$/;

const codePoints = (text: string) => [...text].length;

export interface SetupForm {
  username: string;
  displayName: string;
  password: string;
  confirm: string;
}

export interface SetupBody {
  username: string;
  displayName?: string;
  password: string;
  confirm: string;
}

/**
 * What is wrong with the form before anything is sent, by field. The minimum
 * is what the instance publishes; when it could not be read it is null and the
 * message leaves the number out.
 */
export function setupProblems(
  form: SetupForm,
  minimum: number | null,
): Partial<Record<Field, Message>> {
  const problems: Partial<Record<Field, Message>> = {};
  if (!usernamePattern.test(form.username))
    problems.username = { key: "auth.setup.error.username" };
  if (codePoints(form.displayName) > 80)
    problems.displayName = { key: "auth.setup.error.displayName" };
  if (
    minimum === null
      ? codePoints(form.password) < 1
      : codePoints(form.password) < minimum
  ) {
    problems.password =
      minimum === null
        ? { key: "auth.setup.error.passwordShort" }
        : { key: "auth.setup.error.password_invalid", min: minimum };
  } else if (
    form.password.toLowerCase().includes(form.username.toLowerCase())
  ) {
    problems.password = { key: "auth.setup.error.password_blocked" };
  }
  if (form.confirm !== form.password)
    problems.confirm = { key: "auth.setup.error.confirm" };
  return problems;
}

export function setupBody(form: SetupForm): SetupBody {
  const displayName = form.displayName.trim();
  return {
    username: form.username,
    ...(displayName ? { displayName } : {}),
    password: form.password,
    confirm: form.confirm,
  };
}

/** Turns what the server answered into a message, on its field when it has one. */
export function setupProblem(
  error: unknown,
  minimum: number | null,
): Message & { field?: Field; gone?: boolean } {
  if (error instanceof ApiError) {
    switch (error.code) {
      case "password_invalid":
        return minimum === null
          ? { key: "auth.setup.error.passwordShort", field: "password" }
          : {
              key: "auth.setup.error.password_invalid",
              field: "password",
              min: minimum,
            };
      case "password_blocked":
        return { key: "auth.setup.error.password_blocked", field: "password" };
      case "identity_invalid":
        return { key: "auth.setup.error.identity_invalid", field: "username" };
      case "invalid_input":
        return { key: "auth.setup.error.invalid_input" };
    }
    // Setup has been finished meanwhile: this page is gone.
    if (error.status === 404)
      return { key: "auth.setup.error.gone", gone: true };
  }
  return sharedProblem(error);
}

export interface LoginForm {
  username: string;
  password: string;
  remember: boolean;
}

export function loginProblems(
  form: LoginForm,
): Partial<Record<"username" | "password", Message>> {
  const problems: Partial<Record<"username" | "password", Message>> = {};
  if (!form.username) problems.username = { key: "auth.login.required" };
  if (!form.password) problems.password = { key: "auth.login.required" };
  return problems;
}

export interface LoginBody {
  username: string;
  password: string;
  remember?: true;
}

export function loginBody(form: LoginForm): LoginBody {
  return {
    username: form.username,
    password: form.password,
    ...(form.remember ? { remember: true as const } : {}),
  };
}

/** A failed sign-in says one thing: the server does not tell which part was wrong, and neither does the page. */
export function loginProblem(error: unknown): Message {
  if (error instanceof ApiError && error.status === 401)
    return { key: "auth.login.error.unauthorized" };
  return sharedProblem(error);
}

// What setup and sign-in have in common: the instance could not be reached,
// is busy, or asks to wait.
const shared: Record<string, string> = {
  network_error: "common.error.network",
  login_unavailable: "common.error.login_unavailable",
  rate_limited: "common.error.rate_limited",
};

function sharedProblem(error: unknown): Message {
  if (error instanceof ApiError && error.code in shared)
    return { key: shared[error.code] };
  return { key: "common.error.generic" };
}
