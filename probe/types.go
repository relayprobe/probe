package probe

import "time"

// Status represents the overall health verdict of a synthetic check.
type Status string

const (
	StatusHealthy Status = "healthy"
	StatusWarn    Status = "warn"
	StatusDown    Status = "down"
	// StatusUnknown: nothing could be tested from this probe (e.g. every
	// address of the target was unroutable from here). Not a failure.
	StatusUnknown Status = "unknown"
)

// WorstStatus returns the most severe status (down > warn > healthy).
// Unknown entries (nothing tested) are ignored, so they never mask a tested
// result; the result is unknown only when every status given is unknown.
func WorstStatus(statuses ...Status) Status {
	worst := StatusHealthy
	tested := len(statuses) == 0
	for _, s := range statuses {
		switch s {
		case StatusUnknown:
			continue
		case StatusDown:
			return StatusDown
		case StatusWarn:
			worst = StatusWarn
		}
		tested = true
	}
	if !tested {
		return StatusUnknown
	}
	return worst
}

// Coverage states how much of the service a verdict actually exercised.
type Coverage string

const (
	// CoverageReachability: the endpoint answered, nothing deeper was tested.
	CoverageReachability Coverage = "reachability"
	// CoverageAllocation: a TURN allocation (or auth) succeeded; relay path untested.
	CoverageAllocation Coverage = "allocation"
	// CoverageRelay: a relayed round-trip was verified.
	CoverageRelay Coverage = "relay"
	// CoverageFull: everything the check can test was tested.
	CoverageFull Coverage = "full"
)

// AddressResult is the per-address outcome when a target resolves to several IPs.
type AddressResult struct {
	IP      string `json:"ip"`
	Status  Status `json:"status"`
	Message string `json:"message"`
}

// StepResult captures one discrete step in a diagnostic check.
type StepResult struct {
	Name    string `json:"name"`
	Status  Status `json:"status"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message"`
	RTTMs   int64  `json:"rtt_ms,omitempty"`
}

// CheckResult is the unified response returned by both the CLI and HTTP API.
type CheckResult struct {
	ID         string          `json:"id,omitempty"`
	Kind       string          `json:"kind"` // "turn" | "stun" | "sip"
	Target     string          `json:"target"`
	Transport  string          `json:"transport"`
	Status     Status          `json:"status"`
	Summary    string          `json:"summary"`
	ResolvedIP string          `json:"resolved_ip,omitempty"`
	RelayIP    string          `json:"relay_ip,omitempty"`
	MappedIP   string          `json:"mapped_ip,omitempty"`
	TLSDays    *int            `json:"tls_days_remaining,omitempty"`
	Coverage   Coverage        `json:"coverage,omitempty"` // empty only when Status is unknown (nothing tested)
	TotalRTTMs int64           `json:"total_rtt_ms"`       // protocol RTT (Binding / OPTIONS)
	RelayRTTMs *int64          `json:"relay_rtt_ms,omitempty"`
	DurationMs int64           `json:"duration_ms"` // wall time of the whole check
	Region     string          `json:"region,omitempty"`
	ProbeIP    string          `json:"probe_ip,omitempty"`
	CheckedAt  time.Time       `json:"checked_at"`
	CLICommand string          `json:"cli_command,omitempty"`
	Addresses  []AddressResult `json:"addresses,omitempty"`
	Steps      []StepResult    `json:"steps"`
}
