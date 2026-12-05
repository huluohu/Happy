export interface RunningBuild {
  goVersion: string;
  goos: string;
  goarch: string;
  revision: string;
  source: "unknown" | "clean" | "modified";
}

export function decodeRunningBuild(value: unknown): RunningBuild {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw Error("build_unavailable");
  const fields = ["goVersion", "goos", "goarch", "revision", "source"] as const;
  const descriptors = Object.getOwnPropertyDescriptors(value);
  if (
    Reflect.ownKeys(descriptors).length !== fields.length ||
    fields.some(
      (key) =>
        !Object.hasOwn(descriptors, key) ||
        !("value" in descriptors[key]) ||
        typeof descriptors[key].value !== "string",
    )
  )
    throw Error("build_unavailable");
  const { goVersion, goos, goarch, revision, source } = value as RunningBuild;
  if (
    (goVersion !== "unknown" && !/^go[0-9][0-9a-z.-]{1,61}$/.test(goVersion)) ||
    !/^[a-z][a-z0-9]{0,15}$/.test(goos) ||
    !/^[a-z0-9][a-z0-9]{0,15}$/.test(goarch) ||
    (revision !== "unknown" &&
      !/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(revision)) ||
    !["clean", "modified", "unknown"].includes(source) ||
    (revision === "unknown" && source !== "unknown")
  )
    throw Error("build_unavailable");
  return { goVersion, goos, goarch, revision, source };
}
