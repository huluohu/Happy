import { APIError } from "./api.ts";
export type CertificateFormat = "pem" | "der";
export async function certificateFileInput(
  file: Pick<File, "size" | "arrayBuffer">,
  format: CertificateFormat,
): Promise<{ pem: string } | { der: string }> {
  if (format !== "pem" && format !== "der")
    throw new APIError("certificate_invalid");
  const limit = format === "der" ? 16384 : 65536;
  if (!Number.isInteger(file.size) || file.size < 1 || file.size > limit)
    throw new APIError("certificate_limit");
  const data = new Uint8Array(await file.arrayBuffer());
  if (data.length !== file.size || data.length > limit)
    throw new APIError("certificate_limit");
  if (format === "der") {
    let binary = "";
    for (const byte of data) binary += String.fromCharCode(byte);
    return { der: btoa(binary) };
  }
  try {
    // Preserve a BOM rather than silently changing bytes accepted by strict PEM.
    return {
      pem: new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
        data,
      ),
    };
  } catch {
    throw new APIError("certificate_invalid");
  }
}
