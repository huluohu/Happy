import { ApiError, rawPost, request } from "../../app/api";

/**
 * What the instance says about itself and its own installation: the build
 * that is running, and — on a native installation that has moved its files —
 * the relocation review it offers. Both are owner readings.
 */

const isText = (value: unknown): value is string => typeof value === "string";
const record = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null
    ? (value as Record<string, unknown>)
    : {};

export interface BuildView {
  goVersion: string;
  goos: string;
  goarch: string;
  revision: string;
  source: string;
}

/** The build that is running; the owner asks, the program answers. */
export function fetchBuild(): Promise<BuildView> {
  return request<unknown>("/api/management/build").then((value) => {
    const v = record(value);
    return {
      goVersion: isText(v.goVersion) ? v.goVersion : "",
      goos: isText(v.goos) ? v.goos : "",
      goarch: isText(v.goarch) ? v.goarch : "",
      revision: isText(v.revision) ? v.revision : "",
      source: isText(v.source) ? v.source : "",
    };
  });
}

/** Whether this installation offers the relocation review at all. */
export function fetchCanCheckDSM(): Promise<boolean> {
  return request<unknown>("/api/state").then(
    (value) => record(value).canCheckDSM === true,
  );
}

export interface DSMReview {
  id: string;
  expires: string;
  files: number;
  bytes: number;
  /** Hex digests; the owner checks them against the machine's own records. */
  receipt: string;
  target: string;
  directory: string;
}

/** Asks the installation to show the move it made, for the owner to check. */
export function previewDSMReview(): Promise<DSMReview> {
  return rawPost("/api/files/folders/dsm-readback/preview", "", {
    "Content-Type": "application/json",
  }).then(async (response) => {
    const value = record(await response.json());
    const id = isText(value.id) ? value.id : "";
    if (!/^[0-9a-f]{48}$/.test(id)) throw new ApiError(400, "files_invalid");
    return {
      id,
      expires: isText(value.expires) ? value.expires : "",
      files: typeof value.files === "number" ? value.files : 0,
      bytes: typeof value.bytes === "number" ? value.bytes : 0,
      receipt: isText(value.receipt) ? value.receipt : "",
      target: isText(value.target) ? value.target : "",
      directory: isText(value.directory) ? value.directory : "",
    };
  });
}

/** Confirms the shown review against the machine's own records. */
export function confirmDSMReview(id: string): Promise<boolean> {
  return rawPost("/api/files/folders/dsm-readback/confirm", "", {
    "Content-Type": "application/json",
    "X-Happy-DSM-Review": id,
  }).then(async (response) => {
    const value = record(await response.json());
    return value.checked === true;
  });
}

/** Lets go of a review that was shown and not confirmed. */
export async function cancelDSMReview(id: string): Promise<void> {
  await rawPost("/api/files/folders/dsm-readback/cancel", "", {
    "Content-Type": "application/json",
    "X-Happy-DSM-Review": id,
  });
}
