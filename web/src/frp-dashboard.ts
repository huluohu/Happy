export interface FRPDashboardStatus {
  title: string;
  target: string;
  state: string;
  label: string;
  savedListener?: string;
  detail?: string;
  readiness?: "unverified" | "listener-bound" | "probe-match" | "probe-failed";
}
