export function validPrivateIPv4(value: unknown): value is string {
  if (
    typeof value !== "string" ||
    !/^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$/.test(value)
  )
    return false;
  const parts = value.split(".").map(Number);
  return (
    parts.every((n) => n <= 255) &&
    (parts[0] === 10 ||
      (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
      (parts[0] === 192 && parts[1] === 168))
  );
}
