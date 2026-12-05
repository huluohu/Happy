export interface JobPageExportPage {
  rows: readonly unknown[];
  page: number;
  pages: number;
  start: number;
  end: number;
  total: number;
}

export interface JobPageCSV {
  content: string;
  contentType: "text/csv; charset=utf-8";
  filename: string;
  entryCount: number;
  capturedAt: string;
  page: number;
  pages: number;
  start: number;
  end: number;
  total: number;
}

const limit = 65536;
const header =
  "row_type,captured_at,page,pages,range_start,range_end,matching_count,entry_count,job_prefix,status,code,version,time";

function invalid(): never {
  throw new Error("job_export_invalid");
}

function tooLarge(): never {
  throw new Error("job_export_limit");
}

function boundedText(value: unknown, nonempty = false): string {
  if (typeof value !== "string" || (nonempty && !value.length)) invalid();
  if (value.length > limit) tooLarge();
  return value;
}

// Match the RFC3339Nano profile emitted by Job.at (Go time.Time JSON).
// Validate the calendar explicitly: Date.parse would normalize April 31, etc.
function validTime(value: string): boolean {
  const match =
    /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/.exec(
      value,
    );
  if (!match || match[0].length !== value.length) return false;
  const [, y, m, d, h, minute, s, offset] = match;
  const year = Number(y),
    month = Number(m),
    day = Number(d);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return (
    month >= 1 &&
    month <= 12 &&
    day >= 1 &&
    day <= days[month - 1] &&
    Number(h) <= 23 &&
    Number(minute) <= 59 &&
    Number(s) <= 59 &&
    (offset === "Z" ||
      (Number(offset.slice(1, 3)) <= 23 && Number(offset.slice(4)) <= 59))
  );
}

function textCell(value: string): string {
  const clean = value.replace(/[\p{Cc}\p{Cf}]/gu, " ");
  // Unicode White_Space, rather than JS trim/\s, includes e.g. U+0085.
  return /^\p{White_Space}*[=+\-@]/u.test(clean) ? "'" + clean : clean;
}

function record(cells: readonly (string | number)[]): string {
  return (
    cells
      .map((value) => {
        const text = String(value);
        return /[",\r\n]/u.test(text)
          ? '"' + text.replaceAll('"', '""') + '"'
          : text;
      })
      .join(",") + "\r\n"
  );
}

function readPage(
  value: JobPageExportPage,
): JobPageExportPage & { entryCount: number } {
  // Normalize only input checks/accessors, never renderer limit errors.
  try {
    if (!value || typeof value !== "object" || Array.isArray(value)) invalid();
    const { rows, page, pages, start, end, total } = value;
    if (!Array.isArray(rows)) invalid();
    const entryCount = rows.length;
    if (
      typeof entryCount !== "number" ||
      !Number.isSafeInteger(entryCount) ||
      entryCount < 0 ||
      entryCount > 20
    )
      invalid();
    return { rows, page, pages, start, end, total, entryCount };
  } catch {
    return invalid();
  }
}

function readJob(rows: readonly unknown[], index: number) {
  try {
    const value = rows[index];
    if (!value || typeof value !== "object" || Array.isArray(value)) invalid();
    const { id, status, code, version, at } = value as Record<string, unknown>;
    return { id, status, code, version, at };
  } catch {
    return invalid();
  }
}

/** Pure, bounded capture of the already loaded visible job page, not a server snapshot. */
export function renderJobPageCSV(
  value: JobPageExportPage,
  capturedAt: number = Date.now(),
): JobPageCSV {
  const { rows, page, pages, start, end, total, entryCount } = readPage(value);
  if (
    ![page, pages, start, end, total].every(Number.isSafeInteger) ||
    total < 0 ||
    pages !== Math.max(1, Math.ceil(total / 20)) ||
    page < 1 ||
    page > pages ||
    start !== (total ? (page - 1) * 20 + 1 : 0) ||
    end !== Math.min(page * 20, total) ||
    entryCount !== (total ? end - start + 1 : 0)
  )
    invalid();

  if (typeof capturedAt !== "number" || !Number.isFinite(capturedAt)) invalid();
  const clock = new Date(capturedAt);
  const year = clock.getUTCFullYear();
  if (!Number.isFinite(year) || year < 0 || year > 9999) invalid();
  const stamp = clock.toISOString();
  let content =
    header +
    "\r\n" +
    record([
      "page",
      stamp,
      page,
      pages,
      start,
      end,
      total,
      entryCount,
      "",
      "",
      "",
      "",
      "",
    ]);
  for (let index = 0; index < entryCount; index++) {
    const selected = readJob(rows, index);
    const id = boundedText(selected.id, true);
    const status = boundedText(selected.status, true);
    const code = selected.code === undefined ? "" : boundedText(selected.code);
    const at = boundedText(selected.at);
    if (
      !Number.isSafeInteger(selected.version) ||
      (selected.version as number) < 0 ||
      !validTime(at)
    )
      invalid();
    content += record([
      "job",
      "",
      "",
      "",
      "",
      "",
      "",
      "",
      textCell(id.slice(0, 12)),
      textCell(status),
      textCell(code),
      selected.version as number,
      textCell(at),
    ]);
  }
  if (new TextEncoder().encode(content).byteLength > limit) tooLarge();
  return {
    content,
    contentType: "text/csv; charset=utf-8",
    filename: `happy-jobs-${stamp.slice(0, 19).replaceAll("-", "").replaceAll(":", "")}.csv`,
    entryCount,
    capturedAt: stamp,
    page,
    pages,
    start,
    end,
    total,
  };
}
