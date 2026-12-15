export interface FRPDashboardStatus {
  title: string;
  target: string;
  state: string;
  label: string;
  savedListener?: string;
  // A local navigation hint only. Never carries source configuration or a
  // password, and cannot establish that a proposed port is otherwise free.
  savedSharedRelay?: (owner: string, session: string) => boolean;
  clientRoute?: string;
  detail?: string;
  readiness?: "unverified" | "listener-bound" | "probe-match" | "probe-failed";
}

// Navigation only. No preview token, worker revision or operation callback.
export interface FRPRetirementLink {
  target: "stcp-review" | "frp-named-preview-a" | "frp-named-preview-b";
  title: string;
  port: number;
  service: string;
  sibling: string;
  current: (owner: string, session: string) => boolean;
}
