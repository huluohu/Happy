import type { State, Spec } from "./api";
export interface IPDBHistoryEntry {
  version: number;
  spec: Spec;
}
export function ipdbHistory(
  state: Pick<State, "version" | "services" | "snapshots">,
  name: string,
): IPDBHistoryEntry[] {
  if (!state.services.some((s) => s.name === name && s.kind === "ipdb"))
    return [];
  const versions = new Map<number, IPDBHistoryEntry[]>();
  for (const snapshot of state.snapshots) {
    if (
      !Number.isSafeInteger(snapshot.version) ||
      snapshot.version < 0 ||
      snapshot.version >= state.version
    )
      continue;
    for (const spec of snapshot.services) {
      if (spec.name !== name || spec.kind !== "ipdb" || !spec.database)
        continue;
      const rows = versions.get(snapshot.version) ?? [];
      rows.push({ version: snapshot.version, spec });
      versions.set(snapshot.version, rows);
    }
  }
  return [...versions.values()]
    .filter((rows) => rows.length === 1)
    .map((rows) => rows[0])
    .sort((a, b) => b.version - a.version);
}
