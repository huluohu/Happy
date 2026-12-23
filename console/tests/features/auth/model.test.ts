import { describe, expect, it } from "vitest";
import { ApiError } from "../../../src/app/api";
import {
  loginBody,
  loginProblem,
  loginProblems,
  setupBody,
  setupProblem,
  setupProblems,
} from "../../../src/features/auth/model";

const good = {
  username: "admin",
  displayName: "",
  password: "violet lantern river stone",
  confirm: "violet lantern river stone",
};

describe("the setup form", () => {
  it("is fine as it is when every rule holds", () => {
    expect(setupProblems(good, 12)).toEqual({});
    expect(setupProblems({ ...good, displayName: "  " }, 12)).toEqual({});
    expect(
      setupProblems(
        {
          ...good,
          username: "a-b_9",
          password: "x".repeat(128),
          confirm: "x".repeat(128),
        },
        128,
      ),
    ).toEqual({});
  });

  it("names what is wrong, field by field, before anything is sent", () => {
    expect(setupProblems({ ...good, username: "Alice" }, 12)).toEqual({
      username: { key: "auth.setup.error.username" },
    });
    expect(setupProblems({ ...good, username: "ab" }, 12)).toHaveProperty(
      "username",
    );
    for (const username of ["_admin", "-admin", "admin!", "a".repeat(49)]) {
      expect(setupProblems({ ...good, username }, 12)).toHaveProperty(
        "username",
        { key: "auth.setup.error.username" },
      );
    }
    expect(
      setupProblems({ ...good, displayName: "名".repeat(81) }, 12),
    ).toEqual({ displayName: { key: "auth.setup.error.displayName" } });
    expect(
      setupProblems({ ...good, password: "short", confirm: "short" }, 12),
    ).toEqual({
      password: { key: "auth.setup.error.password_invalid", min: 12 },
    });
    expect(
      setupProblems(
        {
          ...good,
          password: "ADMIN is my name 2026",
          confirm: "ADMIN is my name 2026",
        },
        12,
      ),
    ).toEqual({
      password: { key: "auth.setup.error.password_blocked" },
    });
    expect(setupProblems({ ...good, confirm: "something else" }, 12)).toEqual({
      confirm: { key: "auth.setup.error.confirm" },
    });
    // Chinese characters count one each, like the server counts them.
    expect(
      setupProblems(
        { ...good, password: "密".repeat(12), confirm: "密".repeat(12) },
        12,
      ),
    ).toEqual({});
    expect(
      setupProblems(
        { ...good, password: "密".repeat(11), confirm: "密".repeat(11) },
        12,
      ),
    ).toHaveProperty("password");
  });

  it("does not name a number it could not read", () => {
    expect(setupProblems({ ...good, password: "", confirm: "" }, null)).toEqual(
      { password: { key: "auth.setup.error.passwordShort" } },
    );
    expect(
      setupProblems({ ...good, password: "x", confirm: "x" }, null),
    ).toEqual({});
  });

  it("leaves a blank display name out of what is sent", () => {
    expect(setupBody({ ...good, displayName: "  " })).toEqual({
      username: "admin",
      password: good.password,
      confirm: good.confirm,
    });
    expect(setupBody({ ...good, displayName: " 管理员 " })).toMatchObject({
      displayName: "管理员",
    });
  });
});

describe("what the server says about a setup", () => {
  it("lands on its field when it has one", () => {
    expect(setupProblem(new ApiError(400, "password_invalid"), 16)).toEqual({
      key: "auth.setup.error.password_invalid",
      field: "password",
      min: 16,
    });
    expect(setupProblem(new ApiError(400, "password_blocked"), 12)).toEqual({
      key: "auth.setup.error.password_blocked",
      field: "password",
    });
    expect(setupProblem(new ApiError(400, "identity_invalid"), 12)).toEqual({
      key: "auth.setup.error.identity_invalid",
      field: "username",
    });
    expect(setupProblem(new ApiError(400, "invalid_input"), 12)).toEqual({
      key: "auth.setup.error.invalid_input",
    });
    expect(setupProblem(new ApiError(429, "rate_limited"), 12)).toEqual({
      key: "common.error.rate_limited",
    });
  });

  it("knows when the page is gone, and when nothing is known", () => {
    expect(setupProblem(new ApiError(404, "not_found"), 12)).toEqual({
      key: "auth.setup.error.gone",
      gone: true,
    });
    expect(setupProblem(new ApiError(0, "network_error"), 12)).toEqual({
      key: "common.error.network",
    });
    expect(setupProblem(new ApiError(503, "login_unavailable"), 12)).toEqual({
      key: "common.error.login_unavailable",
    });
    expect(setupProblem(new ApiError(500, "http_500"), 12)).toEqual({
      key: "common.error.generic",
    });
    expect(setupProblem(new TypeError("boom"), 12)).toEqual({
      key: "common.error.generic",
    });
  });
});

describe("the sign-in form", () => {
  it("only asks for both fields", () => {
    expect(
      loginProblems({ username: "admin", password: "secret", remember: false }),
    ).toEqual({});
    expect(
      loginProblems({ username: "", password: "", remember: true }),
    ).toEqual({
      username: { key: "auth.login.required" },
      password: { key: "auth.login.required" },
    });
  });

  it("asks to be kept signed in only when asked", () => {
    expect(
      loginBody({ username: "admin", password: "secret", remember: false }),
    ).toEqual({ username: "admin", password: "secret" });
    expect(
      loginBody({ username: "admin", password: "secret", remember: true }),
    ).toEqual({ username: "admin", password: "secret", remember: true });
  });

  it("says one thing for any refused sign-in", () => {
    expect(loginProblem(new ApiError(401, "unauthorized"))).toEqual({
      key: "auth.login.error.unauthorized",
    });
    expect(loginProblem(new ApiError(429, "rate_limited"))).toEqual({
      key: "common.error.rate_limited",
    });
    expect(loginProblem(new ApiError(0, "network_error"))).toEqual({
      key: "common.error.network",
    });
    expect(loginProblem(new ApiError(500, "http_500"))).toEqual({
      key: "common.error.generic",
    });
  });
});
