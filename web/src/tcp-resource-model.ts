import type { Spec } from "./api";
export const ordinaryTCP = (spec: Pick<Spec, "kind">) =>
  spec.kind === undefined || spec.kind === "tcp";
export function tcpResourceEffective(
  spec: Pick<Spec, "tcpMaxConnections" | "tcpIdleSeconds">,
) {
  return {
    maxConnections:
      spec.tcpMaxConnections === undefined || spec.tcpMaxConnections === 0
        ? 64
        : spec.tcpMaxConnections,
    idleSeconds:
      spec.tcpIdleSeconds === undefined || spec.tcpIdleSeconds === 0
        ? 60
        : spec.tcpIdleSeconds,
  };
}
export function tcpResourceField(
  spec: Spec,
): "tcp-max-connections" | "tcp-idle-seconds" | null {
  if (!ordinaryTCP(spec)) return null;
  if (
    !Number.isInteger(spec.tcpMaxConnections) ||
    (spec.tcpMaxConnections ?? 0) < 1 ||
    (spec.tcpMaxConnections ?? 0) > 64
  )
    return "tcp-max-connections";
  if (
    !Number.isInteger(spec.tcpIdleSeconds) ||
    (spec.tcpIdleSeconds ?? 0) < 1 ||
    (spec.tcpIdleSeconds ?? 0) > 300
  )
    return "tcp-idle-seconds";
  return null;
}
export function tcpResourceRequiresStop(before: Spec | undefined, after: Spec) {
  if (!before?.enabled || !ordinaryTCP(before) || !ordinaryTCP(after))
    return false;
  const a = tcpResourceEffective(before),
    b = tcpResourceEffective(after);
  return (
    a.maxConnections !== b.maxConnections || a.idleSeconds !== b.idleSeconds
  );
}
