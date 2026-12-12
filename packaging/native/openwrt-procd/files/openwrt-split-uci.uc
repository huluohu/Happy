import { cursor } from "uci";

function main_section(section) {
	return type(section) == "object" && section[".name"] == "main" &&
		section[".type"] == "happy" && section[".anonymous"] == false;
}

function optional_files(section) {
	let value = section.user_files_uuid;
	if (!exists(section, "user_files_uuid"))
		return "";
	if (type(value) != "string")
		exit(1);
	return value;
}

function uuid(value) {
	return type(value) == "string" && length(value) == 36 &&
		match(value, /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/) &&
		value != "00000000-0000-0000-0000-000000000000";
}

// Match stock config_get's overlay default for missing or empty storage.
function legacy_storage(section) {
	if (!exists(section, "storage"))
		return "overlay";
	if (type(section.storage) != "string")
		exit(1);
	if (section.storage == "")
		return "overlay";
	if (section.storage != "overlay" && section.storage != "mounted")
		exit(1);
	return section.storage;
}

// config_get supplies defaults for missing or empty strings, never lists.
// The shell validates the numeric port before handing over its snapshot.
function endpoint_matches(section, expected) {
	let port = exists(section, "port") ? section.port : "";
	let transport = exists(section, "management_transport") ? section.management_transport : "";
	if (type(port) != "string" || type(transport) != "string")
		return false;
	if (port == "")
		port = "16666";
	if (transport == "")
		transport = "http";
	return (transport == "http" || transport == "https") &&
		(port + ":" + transport) == expected;
}

// Absolute load disables libuci deltas; non-directory search roots also
// forbid a normal load if the absolute-load basename is not already cached.
let disk = cursor("/dev/null", "/dev/null", "/dev/null");
if (!disk || !disk.load("/proc/self/fd/3"))
	exit(1);
let committed = disk.get_all("3", "main");
let current = cursor();
let effective = current ? current.get_all("happy", "main") : null;
if (!main_section(committed) || !main_section(effective))
	exit(1);
// Recovery still verifies storage only. First-install separately needs an
// explicit disabled value in both layers before any owner enrollment.
let activation = getenv("HAPPY_OPENWRT_REQUIRE_ENABLED");
if (activation == "disabled" || activation == "plan") {
    if (type(committed.enabled) != "string" || committed.enabled != "0" ||
        type(effective.enabled) != "string" || effective.enabled != "0")
        exit(1);
    if (activation == "disabled") {
        print("disabled\n");
        exit(0);
    }
}
if (activation == "1" &&
	(type(committed.enabled) != "string" || committed.enabled != "1" ||
	 type(effective.enabled) != "string" || effective.enabled != "1"))
	exit(1);
if (activation == "1" || activation == "plan") {
	let endpoint = getenv("HAPPY_OPENWRT_ENDPOINT");
	if (!endpoint_matches(committed, endpoint) || !endpoint_matches(effective, endpoint))
		exit(1);
}
let a = optional_files(committed), b = optional_files(effective);
if (a == "" && b == "") {
	let mode = legacy_storage(committed);
	if (mode != legacy_storage(effective))
		exit(1);
	if (mode == "mounted" &&
		(!uuid(committed.mount_uuid) || !uuid(effective.mount_uuid) ||
		 lc(committed.mount_uuid) != lc(effective.mount_uuid)))
		exit(1);
	if (mode == "mounted")
		print("legacy mounted ", lc(committed.mount_uuid), "\n");
	else
		print("legacy overlay\n");
	exit(0);
}
if (committed.storage != "mounted" || effective.storage != "mounted" ||
	!uuid(a) || !uuid(b) || lc(a) != lc(b) ||
	!uuid(committed.mount_uuid) || !uuid(effective.mount_uuid) ||
	lc(committed.mount_uuid) != lc(effective.mount_uuid) ||
	lc(committed.mount_uuid) == lc(a))
	exit(1);
print("split ", lc(committed.mount_uuid), " ", lc(a), "\n");
