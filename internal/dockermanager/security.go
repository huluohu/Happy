package dockermanager

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/jsonbound"
	"io"
	"path"
	"strconv"
	"strings"
	"unicode/utf8"
)

func digest(v any) string {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func object(raw []byte) (map[string]any, error) {
	if len(raw) > 1<<20 || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return nil, ErrProtocol
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var read func(int) (any, error)
	read = func(depth int) (any, error) {
		if depth > 16 {
			return nil, ErrProtocol
		}
		token, e := d.Token()
		if e != nil {
			return nil, ErrProtocol
		}
		switch v := token.(type) {
		case json.Delim:
			switch v {
			case '{':
				m := map[string]any{}
				for d.More() {
					k, e := d.Token()
					if e != nil {
						return nil, ErrProtocol
					}
					key, ok := k.(string)
					if !ok {
						return nil, ErrProtocol
					}
					if _, exists := m[key]; exists {
						return nil, ErrProtocol
					}
					value, e := read(depth + 1)
					if e != nil {
						return nil, e
					}
					m[key] = value
				}
				end, e := d.Token()
				if e != nil || end != json.Delim('}') {
					return nil, ErrProtocol
				}
				return m, nil
			case '[':
				a := []any{}
				for d.More() {
					value, e := read(depth + 1)
					if e != nil {
						return nil, e
					}
					a = append(a, value)
				}
				end, e := d.Token()
				if e != nil || end != json.Delim(']') {
					return nil, ErrProtocol
				}
				return a, nil
			}
			return nil, ErrProtocol
		default:
			return token, nil
		}
	}
	v, e := read(0)
	if e != nil {
		return nil, e
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, ErrProtocol
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, ErrProtocol
	}
	return m, nil
}
func exactKnown(m map[string]any, keys string) bool {
	allowed := map[string]bool{}
	for _, k := range strings.Split(keys, ",") {
		allowed[k] = true
	}
	for k := range m {
		if !allowed[k] {
			return false
		}
	}
	return true
}
func number(v any, min, max int64) bool {
	n, ok := v.(json.Number)
	if !ok {
		return false
	}
	i, e := strconv.ParseInt(string(n), 10, 64)
	return e == nil && i >= min && i <= max
}
func empty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case bool:
		return !x
	case json.Number:
		return x == "0"
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}
func stringsEqual(v any, expected ...string) bool {
	a, ok := v.([]any)
	if !ok || len(a) != len(expected) {
		return false
	}
	for i, s := range expected {
		if a[i] != s {
			return false
		}
	}
	return true
}
func requiredPaths(v any, required ...string) bool {
	a, ok := v.([]any)
	if !ok {
		return false
	}
	seen := map[string]bool{}
	for _, x := range a {
		s, ok := x.(string)
		if !ok || path.Clean(s) != s || !strings.HasPrefix(s, "/proc/") && !strings.HasPrefix(s, "/sys/") || strings.ContainsAny(s, "\r\n\x00") {
			return false
		}
		seen[s] = true
	}
	for _, s := range required {
		if !seen[s] {
			return false
		}
	}
	return true
}

const hostKeys = "CpuShares,Memory,CgroupParent,BlkioWeight,BlkioWeightDevice,BlkioDeviceReadBps,BlkioDeviceWriteBps,BlkioDeviceReadIOps,BlkioDeviceWriteIOps,CpuPeriod,CpuQuota,CpuRealtimePeriod,CpuRealtimeRuntime,CpusetCpus,CpusetMems,Devices,DeviceCgroupRules,DeviceRequests,MemoryReservation,MemorySwap,MemorySwappiness,NanoCpus,OomKillDisable,Init,PidsLimit,Ulimits,CpuCount,CpuPercent,IOMaximumIOps,IOMaximumBandwidth,Binds,ContainerIDFile,LogConfig,NetworkMode,PortBindings,RestartPolicy,AutoRemove,VolumeDriver,VolumesFrom,Mounts,ConsoleSize,Annotations,CapAdd,CapDrop,CgroupnsMode,Dns,DnsOptions,DnsSearch,ExtraHosts,GroupAdd,IpcMode,Cgroup,Links,OomScoreAdj,PidMode,Privileged,PublishAllPorts,ReadonlyRootfs,SecurityOpt,StorageOpt,Tmpfs,UTSMode,UsernsMode,ShmSize,Sysctls,Runtime,Isolation,MaskedPaths,ReadonlyPaths"
const configKeys = "Hostname,Domainname,User,AttachStdin,AttachStdout,AttachStderr,ExposedPorts,Tty,OpenStdin,StdinOnce,Env,Cmd,Healthcheck,ArgsEscaped,Image,Volumes,WorkingDir,Entrypoint,NetworkDisabled,MacAddress,OnBuild,Labels,StopSignal,StopTimeout,Shell"
const inspectKeys = "Id,Created,Path,Args,State,Image,ResolvConfPath,HostnamePath,HostsPath,LogPath,Name,RestartCount,Driver,Platform,ImageManifestDescriptor,MountLabel,ProcessLabel,AppArmorProfile,ExecIDs,HostConfig,GraphDriver,Storage,SizeRw,SizeRootFs,Mounts,Config,NetworkSettings"

// SecurityDigest is offline admission of an existing container's complete
// security-bearing Config/HostConfig. It does not discover/adopt/approve a target.
func SecurityDigest(raw []byte) (string, error) {
	m, e := object(raw)
	if e != nil {
		return "", e
	}
	return securityDigest(m)
}
func securityDigest(m map[string]any) (string, error) {
	if !exactKnown(m, inspectKeys) || m["Platform"] != "linux" || !empty(m["Mounts"]) || m["AppArmorProfile"] != "" && m["AppArmorProfile"] != "docker-default" {
		return "", ErrUnsafe
	}
	// This qualified profile does not admit SELinux contexts. In particular,
	// never treat spc_t/label-disable contexts as harmless metadata. Both fields
	// must be explicit strings and remain part of the immutable security hash.
	for _, key := range []string{"ProcessLabel", "MountLabel"} {
		label, ok := m[key].(string)
		if !ok || label != "" {
			return "", ErrUnsafe
		}
	}
	h, ok := m["HostConfig"].(map[string]any)
	if !ok || !exactKnown(h, hostKeys) {
		return "", ErrUnsafe
	}
	// Engine v1.53 on cgroup v2 reports the same default no-override
	// policy as false while created and null once running. A true or
	// malformed setting must still fail, and all other keys stay pinned.
	if disable, present := h["OomKillDisable"]; present {
		if disable != nil && disable != false {
			return "", ErrUnsafe
		}
		if disable == nil {
			copy := make(map[string]any, len(h))
			for key, value := range h {
				copy[key] = value
			}
			copy["OomKillDisable"] = false
			h = copy
		}
	}

	c, ok := m["Config"].(map[string]any)
	if !ok || !exactKnown(c, configKeys) {
		return "", ErrUnsafe
	}
	user, ok := c["User"].(string)
	if !ok {
		return "", ErrUnsafe
	}
	parts := strings.Split(user, ":")
	if len(parts) < 1 || len(parts) > 2 {
		return "", ErrUnsafe
	}
	for _, p := range parts {
		n, e := strconv.ParseUint(p, 10, 16)
		if e != nil || n == 0 || strconv.FormatUint(n, 10) != p {
			return "", ErrUnsafe
		}
	}
	for _, k := range []string{"Tty", "OpenStdin"} {
		if c[k] != false {
			return "", ErrUnsafe
		}
	}
	if !empty(c["Volumes"]) || !empty(c["ExposedPorts"]) || !empty(c["OnBuild"]) {
		return "", ErrUnsafe
	}
	// Engine 1.53 can omit this property when using its default SIGTERM.
	// An explicit value still has to be a reviewed representation; the raw
	// Config (including absence versus presence) remains bound in the digest.
	if signal, supplied := c["StopSignal"]; supplied && signal != "" && signal != "SIGTERM" && signal != "15" {
		return "", ErrUnsafe
	}
	required := map[string]any{"Privileged": false, "ReadonlyRootfs": true, "NetworkMode": "none", "PidMode": "", "IpcMode": "private", "UTSMode": "", "UsernsMode": "", "CgroupnsMode": "private", "PublishAllPorts": false, "Runtime": "runc", "AutoRemove": false}
	for k, v := range required {
		if h[k] != v {
			return "", ErrUnsafe
		}
	}
	if !stringsEqual(h["CapDrop"], "ALL") || !stringsEqual(h["SecurityOpt"], "no-new-privileges") || !number(h["Memory"], 16<<20, 512<<20) || !number(h["NanoCpus"], 10000000, 2000000000) || !number(h["PidsLimit"], 1, 256) || !number(h["MemorySwap"], 1, 512<<20) {
		return "", ErrUnsafe
	}
	mem, _ := h["Memory"].(json.Number).Int64()
	swap, _ := h["MemorySwap"].(json.Number).Int64()
	if swap > mem {
		return "", ErrUnsafe
	}
	restart, ok := h["RestartPolicy"].(map[string]any)
	if !ok || len(restart) != 2 || restart["Name"] != "no" || !number(restart["MaximumRetryCount"], 0, 0) {
		return "", ErrUnsafe
	}
	logging, ok := h["LogConfig"].(map[string]any)
	if !ok || len(logging) != 2 || logging["Type"] != "none" || !empty(logging["Config"]) {
		return "", ErrUnsafe
	}
	if !requiredPaths(h["MaskedPaths"], "/proc/kcore", "/proc/keys", "/sys/firmware") || !requiredPaths(h["ReadonlyPaths"], "/proc/sys", "/proc/sysrq-trigger") {
		return "", ErrUnsafe
	}
	special := map[string]bool{}
	for k := range required {
		special[k] = true
	}
	for _, k := range []string{"CapDrop", "SecurityOpt", "Memory", "MemorySwap", "NanoCpus", "PidsLimit", "RestartPolicy", "LogConfig", "MaskedPaths", "ReadonlyPaths"} {
		special[k] = true
	}
	for k, v := range h {
		if special[k] {
			continue
		}
		if k == "ShmSize" {
			if !number(v, 0, 64<<20) {
				return "", ErrUnsafe
			}
			continue
		}
		if k == "Isolation" && v == "default" {
			continue
		}
		if k == "ConsoleSize" {
			a, ok := v.([]any)
			if ok && len(a) == 2 && number(a[0], 0, 0) && number(a[1], 0, 0) {
				continue
			}
		}
		if !empty(v) {
			return "", ErrUnsafe
		}
	}
	n, ok := m["NetworkSettings"].(map[string]any)
	if !ok {
		return "", ErrUnsafe
	}
	networks, ok := n["Networks"].(map[string]any)
	_, endpointObject := networks["none"].(map[string]any)
	if !ok || len(networks) != 1 || !endpointObject {
		return "", ErrUnsafe
	}
	return digest(map[string]any{"Config": c, "HostConfig": h, "Image": m["Image"], "Mounts": m["Mounts"], "Platform": m["Platform"], "AppArmorProfile": m["AppArmorProfile"], "ProcessLabel": m["ProcessLabel"], "MountLabel": m["MountLabel"], "Path": m["Path"], "Args": m["Args"]}), nil
}

func ParseConfig(raw []byte) (Config, error) {
	var c Config
	m, e := object(raw)
	if e != nil || !exactKnown(m, "Name,OwnerID,Address,ServerName,ServerSHA256,EngineID,Targets") || len(m) != 7 {
		return c, ErrPolicy
	}
	targets, ok := m["Targets"].([]any)
	if !ok {
		return c, ErrPolicy
	}
	for _, v := range targets {
		x, ok := v.(map[string]any)
		if !ok || !exactKnown(x, "Name,ContainerID,ImageID,RequiredLabels,SecuritySHA256") || len(x) != 5 {
			return c, ErrPolicy
		}
	}
	if json.Unmarshal(raw, &c) != nil {
		return c, ErrPolicy
	}
	return c, nil
}
