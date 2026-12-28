package probe

import "time"

// Status represents the overall health verdict of a synthetic check.
type Status string

const (
	StatusHealthy Status = "healthy"
	StatusWarn    Status = "warn"
	StatusDown    Status = "down"
)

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
	ID         string       `json:"id,omitempty"`
	Kind       string       `json:"kind"` // "turn" | "stun" | "sip"
	Target     string       `json:"target"`
	Transport  string       `json:"transport"`
	Status     Status       `json:"status"`
	Summary    string       `json:"summary"`
	ResolvedIP string       `json:"resolved_ip,omitempty"`
	RelayIP    string       `json:"relay_ip,omitempty"`
	MappedIP   string       `json:"mapped_ip,omitempty"`
	TLSDays    *int         `json:"tls_days_remaining,omitempty"`
	TotalRTTMs int64        `json:"total_rtt_ms"`
	Region     string       `json:"region,omitempty"`
	ProbeIP    string       `json:"probe_ip,omitempty"`
	CheckedAt  time.Time    `json:"checked_at"`
	CLICommand string       `json:"cli_command,omitempty"`
	Steps      []StepResult `json:"steps"`
}
