import type { IconName } from "../components/ui/icons";

export interface NavEntry {
  /** Also the message key under `shell.nav`. */
  key: string;
  icon: IconName;
  /** A page of this console. Without it the entry opens the current console. */
  to?: { name: string };
}

export interface NavGroup {
  key: string;
  icon: IconName;
  entries: NavEntry[];
}

/**
 * The information architecture. A module appears here once it has a place to
 * go: its own page, or the current console until it moves over.
 */
export const navigation: NavGroup[] = [
  {
    key: "network",
    icon: "network",
    entries: [
      { key: "ddns", icon: "globe", to: { name: "ddns" } },
      { key: "forwarding", icon: "arrowLeftRight", to: { name: "forwarding" } },
      { key: "stun", icon: "radio", to: { name: "stun" } },
      { key: "cloudflare", icon: "cloud", to: { name: "cloudflare-tunnel" } },
      { key: "frp", icon: "route", to: { name: "frp" } },
    ],
  },
  {
    key: "sites",
    icon: "appWindow",
    entries: [
      { key: "web", icon: "globe", to: { name: "web" } },
      {
        key: "certificates",
        icon: "shieldCheck",
        to: { name: "certificates" },
      },
      { key: "waf", icon: "blocks", to: { name: "waf" } },
      { key: "grpc", icon: "arrowLeftRight", to: { name: "grpc" } },
      { key: "tls", icon: "keyRound", to: { name: "tls" } },
    ],
  },
  {
    key: "files",
    icon: "folder",
    entries: [
      { key: "files", icon: "folder", to: { name: "files" } },
      { key: "webdav", icon: "folder", to: { name: "webdav" } },
      { key: "ftp", icon: "folder", to: { name: "ftp" } },
      { key: "smb", icon: "folder", to: { name: "smb" } },
      { key: "rclone", icon: "folder", to: { name: "rclone" } },
      { key: "onedrive", icon: "cloud", to: { name: "onedrive" } },
      { key: "storage", icon: "database", to: { name: "storage" } },
    ],
  },
  {
    key: "devices",
    icon: "server",
    entries: [
      { key: "services", icon: "blocks", to: { name: "services" } },
      { key: "docker", icon: "blocks", to: { name: "docker" } },
      { key: "terminal", icon: "terminal", to: { name: "terminal" } },
      { key: "wol", icon: "power", to: { name: "wol" } },
      { key: "dlna", icon: "monitorSmartphone", to: { name: "dlna" } },
    ],
  },
  {
    key: "automation",
    icon: "zap",
    entries: [
      { key: "schedule", icon: "calendarClock", to: { name: "schedules" } },
      { key: "ai", icon: "sprout", to: { name: "ai" } },
      { key: "mcp", icon: "keyRound", to: { name: "mcp" } },
    ],
  },
  {
    key: "system",
    icon: "settings",
    entries: [
      { key: "passkey", icon: "fingerprint", to: { name: "passkey" } },
      {
        key: "thirdParty",
        icon: "scanFace",
        to: { name: "thirdParty" },
      },
      {
        key: "deviceIdentity",
        icon: "monitorSmartphone",
        to: { name: "deviceIdentity" },
      },
      { key: "history", icon: "history", to: { name: "history" } },
      { key: "ipdb", icon: "database", to: { name: "ipdb" } },
      { key: "icons", icon: "image", to: { name: "icons" } },
    ],
  },
];
