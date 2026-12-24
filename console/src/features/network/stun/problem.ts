import { ApiError } from "../../../app/api";
import { serviceProblem } from "../../services/model";

/** What a refused STUN configuration or probe says, in the interface's own words. */
export function stunProblem(error: unknown): string {
  if (error instanceof ApiError) {
    const codes: Record<string, string> = {
      stun_invalid: "services.error.stun_invalid",
      stun_limit: "services.error.stun_limit",
      stun_disabled: "services.error.stun_disabled",
      stun_busy: "common.error.busy",
      stun_timeout: "services.error.stun_timeout",
      stun_protocol: "services.error.stun_protocol",
      stun_auth_unsupported: "services.error.stun_auth_unsupported",
      stun_redirect_unsupported: "services.error.stun_redirect_unsupported",
      stun_invalid_response: "services.error.stun_invalid_response",
      stun_server_error: "services.error.stun_server_error",
      stun_config_changed: "services.error.stun_config_changed",
      network_management_port_reserved:
        "network.stun.problem.management_target",
      stun_cancelled: "services.error.plan_expired",
    };
    if (codes[error.code]) return codes[error.code];
  }
  return serviceProblem(error);
}
