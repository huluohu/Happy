import {
  isDecodedServiceConfigReport,
  type ServiceConfigJSONValue,
  type ServiceConfigObject,
  type ServiceConfigReport,
} from "./service-config-wire.ts";

export interface ServiceConfigComparisonRow {
  readonly name: string;
  readonly status: "equal" | "changed" | "current-only" | "local-only";
  readonly fields: readonly string[];
}
export interface ServiceConfigComparison {
  readonly rows: readonly ServiceConfigComparisonRow[];
}

function equal(a: ServiceConfigJSONValue, b: ServiceConfigJSONValue): boolean {
  if (a === b) return true;
  if (
    a === null ||
    b === null ||
    typeof a !== "object" ||
    typeof b !== "object"
  )
    return false;
  if (Array.isArray(a) || Array.isArray(b))
    return (
      Array.isArray(a) &&
      Array.isArray(b) &&
      a.length === b.length &&
      a.every((value, i) => equal(value, b[i]!))
    );
  const left = a as ServiceConfigObject,
    right = b as ServiceConfigObject;
  const keys = Object.keys(left);
  return (
    keys.length === Object.keys(right).length &&
    keys.every(
      (key) => Object.hasOwn(right, key) && equal(left[key]!, right[key]!),
    )
  );
}

export function compareServiceConfigReports(
  current: ServiceConfigReport,
  local: ServiceConfigReport,
): ServiceConfigComparison {
  if (
    !isDecodedServiceConfigReport(current) ||
    !isDecodedServiceConfigReport(local)
  )
    throw new Error(
      "Comparison requires decoded service configuration reports",
    );
  const currentServices = new Map(
      current.services.map((service) => [service.name, service]),
    ),
    localServices = new Map(
      local.services.map((service) => [service.name, service]),
    );
  const rows = [...new Set([...current.names, ...local.names])]
    .sort()
    .map((name): ServiceConfigComparisonRow => {
      const a = currentServices.get(name),
        b = localServices.get(name);
      if (!a || !b)
        return Object.freeze({
          name,
          status: a ? "current-only" : "local-only",
          fields: Object.freeze([]),
        });
      const fields = [...new Set([...Object.keys(a), ...Object.keys(b)])]
        .sort()
        .filter(
          (key) =>
            !Object.hasOwn(a, key) ||
            !Object.hasOwn(b, key) ||
            !equal(a[key]!, b[key]!),
        );
      return Object.freeze({
        name,
        status: fields.length ? "changed" : "equal",
        fields: Object.freeze(fields),
      });
    });
  return Object.freeze({ rows: Object.freeze(rows) });
}
