import type { MessageKey } from "./locales.ts";
export const groups = [
  { id: "general", label: "navGeneral", icon: "overview" },
  { id: "network", label: "navNetwork", icon: "network" },
  { id: "security", label: "navSecurity", icon: "web" },
  { id: "storage", label: "navStorage", icon: "files" },
  { id: "devices", label: "navDevices", icon: "devices" },
  { id: "automation", label: "navAutomation", icon: "automation" },
  { id: "system", label: "navSystem", icon: "system" },
] as const;
export type GroupId = (typeof groups)[number]["id"];
export const destinations: {
  id: string;
  module: string | null;
  group: GroupId;
  icon: string;
  label: MessageKey;
  status: "partial" | "unimplemented";
}[] = [
  {
    id: "overview",
    module: null,
    group: "general",
    icon: "overview",
    label: "overview",
    status: "unimplemented",
  },
  {
    id: "ddns",
    module: "M01",
    group: "network",
    icon: "network",
    label: "navDdns",
    status: "partial",
  },
  {
    id: "web",
    module: "M02",
    group: "security",
    icon: "web",
    label: "navWeb",
    status: "partial",
  },
  {
    id: "forwarding",
    module: "M03",
    group: "network",
    icon: "network",
    label: "navForwarding",
    status: "partial",
  },
  {
    id: "stun",
    module: "M04",
    group: "network",
    icon: "network",
    label: "navStun",
    status: "partial",
  },
  {
    id: "certificates",
    module: "M05",
    group: "security",
    icon: "certificate",
    label: "certificates",
    status: "partial",
  },
  {
    id: "schedule",
    module: "M06",
    group: "automation",
    icon: "clock",
    label: "navSchedule",
    status: "partial",
  },
  {
    id: "auth",
    module: "M07",
    group: "security",
    icon: "key",
    label: "navAuth",
    status: "partial",
  },
  {
    id: "history",
    module: "M08",
    group: "system",
    icon: "log",
    label: "history",
    status: "partial",
  },
  {
    id: "ipdb",
    module: "M09",
    group: "system",
    icon: "database",
    label: "ipdb",
    status: "partial",
  },
  {
    id: "icons",
    module: "M10",
    group: "system",
    icon: "image",
    label: "navIcons",
    status: "partial",
  },
  {
    id: "interface",
    module: "M11",
    group: "system",
    icon: "overview",
    label: "navInterface",
    status: "partial",
  },
  {
    id: "storage",
    module: "M12",
    group: "storage",
    icon: "database",
    label: "navStorageManagement",
    status: "partial",
  },
  {
    id: "ftp",
    module: "M13",
    group: "storage",
    icon: "folder",
    label: "navFtp",
    status: "partial",
  },
  {
    id: "webdav",
    module: "M14",
    group: "storage",
    icon: "folder",
    label: "navWebdav",
    status: "partial",
  },
  {
    id: "wol",
    module: "M15",
    group: "devices",
    icon: "power",
    label: "navWol",
    status: "partial",
  },
  {
    id: "terminal",
    module: "M16",
    group: "devices",
    icon: "terminal",
    label: "navTerminal",
    status: "partial",
  },
  {
    id: "passkey",
    module: "M17",
    group: "security",
    icon: "key",
    label: "navPasskey",
    status: "partial",
  },
  {
    id: "identity",
    module: "M18",
    group: "security",
    icon: "key",
    label: "navIdentity",
    status: "partial",
  },
  {
    id: "waf",
    module: "M19",
    group: "security",
    icon: "certificate",
    label: "navWaf",
    status: "partial",
  },
  {
    id: "grpc",
    module: "M20",
    group: "security",
    icon: "web",
    label: "navGrpc",
    status: "partial",
  },
  {
    id: "dlna",
    module: "M21",
    group: "devices",
    icon: "devices",
    label: "navDlna",
    status: "partial",
  },
  {
    id: "cloudflare",
    module: "M22",
    group: "network",
    icon: "cloud",
    label: "navCloudflare",
    status: "partial",
  },
  {
    id: "frp",
    module: "M23",
    group: "network",
    icon: "link",
    label: "navFrp",
    status: "partial",
  },
  {
    id: "smb",
    module: "M24",
    group: "storage",
    icon: "folder",
    label: "navSmb",
    status: "partial",
  },
  {
    id: "files",
    module: "M25",
    group: "storage",
    icon: "folder",
    label: "navFiles",
    status: "partial",
  },
  {
    id: "rclone",
    module: "M26",
    group: "storage",
    icon: "cloud",
    label: "navRclone",
    status: "partial",
  },
  {
    id: "docker",
    module: "M27",
    group: "devices",
    icon: "box",
    label: "navDocker",
    status: "partial",
  },
  {
    id: "ai",
    module: null,
    group: "automation",
    icon: "automation",
    label: "navAi",
    status: "unimplemented",
  },
  {
    id: "mcp",
    module: null,
    group: "automation",
    icon: "link",
    label: "navMcp",
    status: "partial",
  },
  {
    id: "settings",
    module: null,
    group: "system",
    icon: "settings",
    label: "settings",
    status: "unimplemented",
  },
];
export interface NavigationPreferences {
  version: 1;
  collapsed: boolean;
  expanded: GroupId[];
}
export function readNavigation(raw: string | null): NavigationPreferences {
  let value: unknown;
  try {
    value = JSON.parse(raw ?? "null");
  } catch {
    value = null;
  }
  const defaults: NavigationPreferences = {
    version: 1,
    collapsed: false,
    expanded: ["system"],
  };
  if (
    !value ||
    typeof value !== "object" ||
    !("version" in value) ||
    value.version !== 1
  )
    return defaults;
  const v = value as Record<string, unknown>;
  return {
    version: 1,
    collapsed: v.collapsed === true,
    expanded: Array.isArray(v.expanded)
      ? [
          ...new Set(
            v.expanded.filter((id): id is GroupId =>
              groups.some((g) => g.id === id),
            ),
          ),
        ]
      : defaults.expanded,
  };
}
export function revealGroup(expanded: GroupId[], route: string): GroupId[] {
  const group = destinations.find((d) => d.id === route)?.group;
  return group && !expanded.includes(group)
    ? [...expanded, group]
    : [...expanded];
}
export function focusIndex(index: number, count: number, key: string): number {
  if (!count) return 0;
  if (key === "Home") return 0;
  if (key === "End") return count - 1;
  return (index + (key === "ArrowUp" ? -1 : 1) + count) % count;
}

// Return an index only when normal sequential navigation would leave the drawer.
export function drawerTabBoundary(
  stops: readonly boolean[],
  active: number,
  reverse: boolean,
): number | null {
  const first = stops.indexOf(true),
    last = stops.lastIndexOf(true);
  if (first < 0 || active < 0) return null;
  if (reverse && active <= first) return last;
  if (!reverse && active >= last) return first;
  return null;
}

export function revealScrollTop(
  current: number,
  top: number,
  bottom: number,
  itemTop: number,
  itemBottom: number,
): number {
  if (itemTop < top) return Math.max(0, current + itemTop - top);
  if (itemBottom > bottom) return current + itemBottom - bottom;
  return current;
}

export function pageSlice<T>(items: T[], requested: number, size: number) {
  const pages = Math.max(1, Math.ceil(items.length / size));
  const page = Math.max(1, Math.min(pages, requested));
  return {
    rows: items.slice((page - 1) * size, page * size),
    page,
    pages,
    start: items.length ? (page - 1) * size + 1 : 0,
    end: Math.min(page * size, items.length),
    total: items.length,
  };
}

// Presentation only: route/HTTP authorization remains owned by App and server.
export function ownerManagementDestination(id: string): boolean {
  return [
    "auth",
    "dlna",
    "webdav",
    "rclone",
    "ftp",
    "terminal",
    "identity",
    "docker",
    "cloudflare",
  ].includes(id);
}
