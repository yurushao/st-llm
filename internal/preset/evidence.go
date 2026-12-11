package preset

import (
	_ "embed"
	"encoding/json"
)

// Evidence levels of a preset's default base URL.
const (
	// EvidenceProbed: tools/provider-probe sent one request with an invalid key to this exact URL and the
	// provider rejected the key (probe_results.json, class auth_rejected): the endpoint exists and speaks the
	// expected protocol. It says nothing about any particular model or about a real credential.
	EvidenceProbed = "probed"
	// EvidenceDocs: the URL is stated on the official page in Docs, and the probe did not confirm it (it was
	// not sent, did not reach the host, or was answered with something other than a rejected key).
	EvidenceDocs = "docs"
	// EvidenceUnverified: neither a probe nor an official page supports the URL.
	EvidenceUnverified = "unverified"
	// EvidenceNone ("") is a preset without a default URL: api_base is the operator's.
	EvidenceNone = ""
)

// ProbeResult is the row of probe_results.json that belongs to a preset.
type ProbeResult struct {
	Name            string `json:"name"`
	APIBase         string `json:"api_base"`
	Format          string `json:"format"`
	Method          string `json:"method"`
	URL             string `json:"url"`
	Class           string `json:"class"` // auth_rejected | not_found | unreachable | other
	Status          int    `json:"status,omitempty"`
	Reason          string `json:"reason"`
	Detail          string `json:"detail,omitempty"`
	Previous        string `json:"previous_class,omitempty"`
	ConnectAttempts int    `json:"connect_attempts"`
	ElapsedMS       int64  `json:"elapsed_ms"`
	ProbedAt        string `json:"probed_at_utc"`
}

// ProbeFile is probe_results.json, written by tools/provider-probe.
type ProbeFile struct {
	Tool           string        `json:"tool"`
	ToolVersion    string        `json:"tool_version"`
	GeneratedUTC   string        `json:"generated_at_utc"`
	GeneratedLocal string        `json:"generated_at_local"`
	Method         string        `json:"method"`
	Vantage        string        `json:"vantage"`
	Results        []ProbeResult `json:"results"`
	Skipped        []struct {
		Name   string `json:"name"`
		Reason string `json:"reason"`
	} `json:"skipped"`
}

//go:embed probe_results.json
var probeResultsJSON []byte

var probeFile = func() ProbeFile {
	var f ProbeFile
	if err := json.Unmarshal(probeResultsJSON, &f); err != nil {
		panic("preset: probe_results.json: " + err.Error())
	}
	return f
}()

// Probes returns the embedded probe results.
func Probes() ProbeFile { return probeFile }

// applyEvidence derives the evidence level of every preset: "probed" only from a probe row for the preset's
// current URL, so that changing a URL without probing it again cannot keep the label.
func applyEvidence() {
	rows := map[string]ProbeResult{}
	for _, r := range probeFile.Results {
		rows[r.Name] = r
	}
	for name, p := range presets {
		declared := p.Evidence
		p.DocsRendered = declared == rendered
		if r, ok := rows[name]; ok && r.APIBase == p.APIBase {
			p.Probe = r
		}
		switch {
		case p.APIBase == "":
			p.Evidence = EvidenceNone
		case p.Probe.Class == "auth_rejected":
			p.Evidence = EvidenceProbed
		case p.Docs != "" && declared != EvidenceUnverified:
			p.Evidence = EvidenceDocs
		default:
			p.Evidence = EvidenceUnverified
		}
		presets[name] = p
	}
}

// EvidenceCounts counts the presets per evidence level ("" = no default URL).
func EvidenceCounts() map[string]int {
	out := map[string]int{}
	for _, p := range presets {
		out[p.Evidence]++
	}
	return out
}
