package dockermanager

import (
	"context"
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"time"
)

// ResourceSample is one bounded observation for the same operator-owned
// running container. It is not a live stream or a collection of raw fields.
type ResourceSample struct {
	Target               string    `json:"target"`
	ContainerID          string    `json:"containerId"`
	StateSHA256          string    `json:"stateSHA256"`
	HealthStatus         string    `json:"healthStatus,omitempty"`
	SampledAt            time.Time `json:"sampledAt"`
	MemoryUsageBytes     *uint64   `json:"memoryUsageBytes,omitempty"`
	MemoryLimitBytes     *uint64   `json:"memoryLimitBytes,omitempty"`
	PIDs                 *uint64   `json:"pids,omitempty"`
	CPUPercentHundredths *uint64   `json:"cpuPercentHundredths,omitempty"`
	NetworkRxBytes       *uint64   `json:"networkRxBytes,omitempty"`
	NetworkTxBytes       *uint64   `json:"networkTxBytes,omitempty"`
	BlockReadBytes       *uint64   `json:"blockReadBytes,omitempty"`
	BlockWriteBytes      *uint64   `json:"blockWriteBytes,omitempty"`
}

func (m *Manager) ResourceSample(ctx context.Context, target string) (ResourceSample, error) {
	ctx, done, e := m.begin(ctx)
	if e != nil {
		return ResourceSample{}, e
	}
	defer done()
	before, e := m.observe(ctx, target)
	if e != nil {
		return ResourceSample{}, e
	}
	if !before.Running {
		return ResourceSample{}, ErrChanged
	}
	raw, status, e := m.request(ctx, "GET", "/v"+APIVersion+"/containers/"+before.ContainerID+"/stats?stream=false&one-shot=false")
	defer clear(raw)
	if e != nil || status != 200 {
		return ResourceSample{}, ErrUnavailable
	}
	out, e := decodeResourceSample(raw, before, time.Now())
	if e != nil {
		return ResourceSample{}, e
	}
	after, health, e := m.observeWithHealth(ctx, target)
	if e != nil || !after.Running || after.StateSHA256 != before.StateSHA256 || after.Binding != before.Binding || ctx.Err() != nil {
		return ResourceSample{}, ErrChanged
	}
	out.HealthStatus = health
	return out, nil
}

func decodeResourceSample(raw []byte, bound Snapshot, now time.Time) (ResourceSample, error) {
	o, e := object(raw)
	if e != nil || o["id"] != bound.ContainerID {
		return ResourceSample{}, ErrProtocol
	}
	timestamp, ok := o["read"].(string)
	at, e := time.Parse(time.RFC3339Nano, timestamp)
	if !ok || e != nil || at.Before(now.Add(-2*time.Minute)) || at.After(now.Add(2*time.Minute)) {
		return ResourceSample{}, ErrProtocol
	}
	counter := func(section, field string) (*uint64, error) {
		raw, exists := o[section]
		if !exists || raw == nil {
			return nil, nil
		}
		values, ok := raw.(map[string]any)
		if !ok {
			return nil, ErrProtocol
		}
		v, exists := values[field]
		if !exists {
			return nil, nil
		}
		if !number(v, 0, (1<<53)-1) {
			return nil, ErrProtocol
		}
		n, _ := v.(json.Number).Int64()
		count := uint64(n)
		return &count, nil
	}
	usage, e := counter("memory_stats", "usage")
	if e != nil {
		return ResourceSample{}, e
	}
	limit, e := counter("memory_stats", "limit")
	if e != nil {
		return ResourceSample{}, e
	}
	pids, e := counter("pids_stats", "current")
	if e != nil {
		return ResourceSample{}, e
	}
	rx, tx := projectNetworkBytes(o["networks"])
	blockRead, blockWrite := projectBlockBytes(o["blkio_stats"])
	return ResourceSample{
		Target: bound.Target, ContainerID: bound.ContainerID, StateSHA256: bound.StateSHA256, SampledAt: at.UTC(),
		MemoryUsageBytes: usage, MemoryLimitBytes: limit, PIDs: pids, CPUPercentHundredths: projectCPU(o, at),
		NetworkRxBytes: rx, NetworkTxBytes: tx, BlockReadBytes: blockRead, BlockWriteBytes: blockWrite,
	}, nil
}

// Publish both totals or neither. Summing a partial set would silently undercount
// the container and exposing the original map would disclose interface metadata.
func projectNetworkBytes(raw any) (*uint64, *uint64) {
	const maxInterfaces = 64
	const maxSafe = (1 << 53) - 1
	interfaces, ok := raw.(map[string]any)
	if !ok || len(interfaces) == 0 || len(interfaces) > maxInterfaces {
		return nil, nil
	}
	var rx, tx uint64
	for _, v := range interfaces {
		counters, ok := v.(map[string]any)
		if !ok || !number(counters["rx_bytes"], 0, maxSafe) || !number(counters["tx_bytes"], 0, maxSafe) {
			return nil, nil
		}
		r, _ := counters["rx_bytes"].(json.Number).Int64()
		t, _ := counters["tx_bytes"].(json.Number).Int64()
		if uint64(r) > maxSafe-rx || uint64(t) > maxSafe-tx {
			return nil, nil
		}
		rx += uint64(r)
		tx += uint64(t)
	}
	return &rx, &tx
}

// projectBlockBytes totals actual Engine read/write counters, not cgroup v1
// overlapping Sync, Async and Total rows. Do not expose host device numbers
// or treat a missing half, duplicate row or incomplete device as an idle value.
func projectBlockBytes(raw any) (*uint64, *uint64) {
	const maxDeviceCount = 64
	const maxSafe = (1 << 53) - 1
	stats, _ := raw.(map[string]any)
	rows, ok := stats["io_service_bytes_recursive"].([]any)
	if !ok || len(rows) == 0 || len(rows) > 5*maxDeviceCount {
		return nil, nil
	}
	devices := make(map[[2]int64]uint8)
	var read, write uint64
	for _, rawRow := range rows {
		row, ok := rawRow.(map[string]any)
		if !ok {
			return nil, nil
		}
		op, _ := row["op"].(string)
		var bit uint8
		var total *uint64
		switch strings.ToLower(op) {
		case "read":
			bit, total = 1, &read
		case "write":
			bit, total = 2, &write
		case "sync", "async", "total":
			continue
		default:
			return nil, nil
		}
		var device [2]int64
		for i, key := range [...]string{"major", "minor"} {
			if n, present := row[key]; present {
				if !number(n, 0, (1<<32)-1) {
					return nil, nil
				}
				device[i], _ = n.(json.Number).Int64()
			}
		}
		if devices[device]&bit != 0 || !number(row["value"], 0, maxSafe) {
			return nil, nil
		}
		devices[device] |= bit
		n, _ := row["value"].(json.Number).Int64()
		if len(devices) > maxDeviceCount || uint64(n) > maxSafe-*total {
			return nil, nil
		}
		*total += uint64(n)
	}
	if len(devices) == 0 {
		return nil, nil
	}
	for _, flags := range devices {
		if flags != 3 {
			return nil, nil
		}
	}
	return &read, &write
}

// projectCPU uses adjacent Linux Engine counters without exposing host fields.
// 10000 means one full logical CPU. An absent baseline or reset is not zero.
func projectCPU(stats map[string]any, at time.Time) *uint64 {
	rawPrevious, ok := stats["preread"].(string)
	prev, err := time.Parse(time.RFC3339Nano, rawPrevious)
	if !ok || err != nil || !prev.Before(at) || at.Sub(prev) > 10*time.Second {
		return nil
	}
	metric := func(raw any) (container, host, cpus uint64, valid bool) {
		m, ok := raw.(map[string]any)
		if !ok {
			return 0, 0, 0, false
		}
		usage, ok := m["cpu_usage"].(map[string]any)
		if !ok {
			return 0, 0, 0, false
		}
		unsigned := func(v any) (uint64, bool) {
			n, ok := v.(json.Number)
			if !ok {
				return 0, false
			}
			u, e := strconv.ParseUint(string(n), 10, 64)
			return u, e == nil
		}
		c, validContainer := unsigned(usage["total_usage"])
		h, validHost := unsigned(m["system_cpu_usage"])
		n, validCPU := unsigned(m["online_cpus"])
		if m["online_cpus"] == nil {
			if legacy, ok := usage["percpu_usage"].([]any); ok {
				n, validCPU = uint64(len(legacy)), true
			}
		}
		return c, h, n, validContainer && validHost && validCPU && n > 0 && n <= 4096
	}
	c0, h0, n0, ok0 := metric(stats["precpu_stats"])
	c1, h1, n1, ok1 := metric(stats["cpu_stats"])
	if !ok0 || !ok1 || n0 != n1 || c1 < c0 || h1 <= h0 || c1-c0 > h1-h0 {
		return nil
	}
	hundredths := uint64(math.Round(float64(c1-c0) / float64(h1-h0) * float64(n1*10000)))
	return &hundredths
}
