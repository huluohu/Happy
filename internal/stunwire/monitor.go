package stunwire

import (
	"context"
	"net"
	"net/netip"
	"time"
)

const udpSampleTimeout = 2 * time.Second

type UDPMonitorSample struct {
	Sample      int    `json:"sample"`
	ElapsedMS   int64  `json:"elapsedMs"`
	Status      string `json:"status"`
	Mapped      string `json:"mapped,omitempty"`
	Comparison  string `json:"comparison,omitempty"`
	Fingerprint *bool  `json:"fingerprint,omitempty"`
}

type UDPMonitorResult struct {
	Local          string             `json:"local,omitempty"`
	Samples        []UDPMonitorSample `json:"samples"`
	Observed       int                `json:"observed"`
	TimedOut       int                `json:"timedOut"`
	Unavailable    int                `json:"unavailable,omitempty"`
	MappingChanges int                `json:"mappingChanges"`
}

// MonitorUDP samples one explicitly selected, scoped endpoint while holding
// one connected UDP socket. Each sample is its own unauthenticated Binding
// transaction with one datagram and a two-second response deadline. The
// returned observations describe only what the selected peer reported.
func MonitorUDP(ctx context.Context, scope, server string, count int, interval time.Duration) (UDPMonitorResult, error) {
	return MonitorUDPFrom(ctx, scope, server, "", count, interval)
}

func MonitorUDPFrom(ctx context.Context, scope, server, source string, count int, interval time.Duration) (UDPMonitorResult, error) {
	endpoint, err := diagnosticEndpoint(scope, server)
	if err != nil || ctx == nil || count < 2 || count > 6 ||
		interval < 2*time.Second || interval > 30*time.Second || interval%time.Second != 0 {
		return UDPMonitorResult{}, problem("stun_invalid")
	}
	if ctx.Err() != nil {
		return UDPMonitorResult{}, contextError(ctx)
	}
	src, err := diagnosticSource(scope, endpoint, source)
	if err != nil {
		return UDPMonitorResult{}, err
	}
	c, err := dialUDP(endpoint, diagnosticUDPLocal(src))
	if err != nil {
		return UDPMonitorResult{}, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	out := UDPMonitorResult{Samples: make([]UDPMonitorSample, 0, count)}
	if src.IsValid() {
		out.Local = canonicalLocal(c.LocalAddr().(*net.UDPAddr).AddrPort()).String()
	}
	var last netip.AddrPort
	for i := 1; i <= count; i++ {
		if ctx.Err() != nil {
			return UDPMonitorResult{}, contextError(ctx)
		}
		start := time.Now()
		sampleCtx, cancel := context.WithTimeout(ctx, udpSampleTimeout)
		observation, err := exchangeUDP(sampleCtx, c, 1, nil)
		cancel()
		if ctx.Err() != nil {
			return UDPMonitorResult{}, contextError(ctx)
		}
		sample := UDPMonitorSample{Sample: i, ElapsedMS: time.Since(start).Milliseconds()}
		if err != nil {
			switch {
			case err == errUDPReadRefused:
				out.Unavailable++
				sample.Status = "unavailable"
			case err.Error() == "stun_timeout":
				out.TimedOut++
				sample.Status = "timeout"
			default:
				return UDPMonitorResult{}, err
			}
		} else {
			out.Observed++
			sample.Status = "observed"
			sample.Mapped = observation.Mapped.String()
			sample.Fingerprint = &observation.Fingerprint
			switch {
			case !last.IsValid():
				sample.Comparison = "initial"
			case last == observation.Mapped:
				sample.Comparison = "same"
			default:
				sample.Comparison = "changed"
				out.MappingChanges++
			}
			last = observation.Mapped
		}
		out.Samples = append(out.Samples, sample)
		if i != count {
			delay := time.NewTimer(time.Until(start.Add(interval)))
			select {
			case <-ctx.Done():
				delay.Stop()
				return UDPMonitorResult{}, contextError(ctx)
			case <-delay.C:
			}
		}
	}
	return out, nil
}
