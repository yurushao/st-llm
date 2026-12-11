package preset

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"stllm/internal/core"
)

func TestPresetsAreWellFormed(t *testing.T) {
	all := All()
	if len(all) < 80 {
		t.Fatalf("only %d presets", len(all))
	}
	bases := map[string]string{}
	for _, p := range all {
		if p.Name == "" || p.Label == "" || p.Format == "" || p.Region == "" {
			t.Errorf("%q: incomplete preset %+v", p.Name, p)
		}
		switch p.Region {
		case core.RegionCN, core.RegionGlobal, core.RegionPrivate:
		default:
			t.Errorf("%s: region %q", p.Name, p.Region)
		}
		if got, ok := Lookup(p.Name); !ok || got.Name != p.Name {
			t.Errorf("%s: lookup", p.Name)
		}
		if p.APIBase == "" {
			if p.Evidence != "" {
				t.Errorf("%s: evidence %q without a default URL", p.Name, p.Evidence)
			}
			continue
		}
		u, err := url.Parse(p.APIBase)
		if err != nil || u.Host == "" || strings.HasSuffix(p.APIBase, "/") || u.RawQuery != "" || u.User != nil {
			t.Errorf("%s: bad api base %q", p.Name, p.APIBase)
		}
		if p.Region == core.RegionPrivate {
			if u.Scheme != "http" || u.Hostname() != "127.0.0.1" {
				t.Errorf("%s: private preset must default to loopback, got %q", p.Name, p.APIBase)
			}
		} else if u.Scheme != "https" {
			t.Errorf("%s: public preset must use https, got %q", p.Name, p.APIBase)
		}
		// Every default URL carries an evidence level; "probed" needs the probe row, "docs" the page it was read on.
		switch p.Evidence {
		case EvidenceProbed:
			if p.Probe.Class != "auth_rejected" || p.Probe.APIBase != p.APIBase {
				t.Errorf("%s: evidence probed without a matching auth_rejected probe row: %+v", p.Name, p.Probe)
			}
		case EvidenceDocs:
			if !strings.HasPrefix(p.Docs, "https://") {
				t.Errorf("%s: evidence docs without a docs page", p.Name)
			}
		case EvidenceUnverified:
		default:
			t.Errorf("%s: default URL %q has evidence %q", p.Name, p.APIBase, p.Evidence)
		}
		if other, dup := bases[p.APIBase]; dup {
			t.Errorf("%s and %s share %q", p.Name, other, p.APIBase)
		}
		bases[p.APIBase] = p.Name
	}
	for alias, target := range aliases {
		if _, ok := presets[target]; !ok {
			t.Errorf("alias %s -> unknown %s", alias, target)
		}
		if _, clash := presets[alias]; clash {
			t.Errorf("alias %s shadows a preset", alias)
		}
	}
}

func TestLookupAliases(t *testing.T) {
	for alias, want := range map[string]string{"Together_AI": "together", " jina ": "jina_ai", "cohere_chat": "cohere", "302.ai": "ai302", "qwen": "dashscope",
		// LiteLLM provider names (litellm_providers.json) resolve without edits
		"together_ai": "together", "fireworks_ai": "fireworks", "perplexity": "perplexity", "nvidia_nim": "nvidia_nim",
		"volcengine": "volcengine", "dashscope": "dashscope", "featherless_ai": "featherless", "veniceai": "venice",
		"text-completion-openai": "openai", "ollama_chat": "ollama", "openai_like": "custom", "bigmodel": "zhipu"} {
		if p, ok := Lookup(alias); !ok || p.Name != want {
			t.Errorf("%q -> %q, want %q", alias, p.Name, want)
		}
	}
	if _, ok := Lookup("no-such-provider"); ok {
		t.Fatal("unknown provider resolved")
	}
}

// probe_results.json describes the presets as they are now: a row for another URL than the preset's is stale.
func TestProbeResultsMatchPresets(t *testing.T) {
	pf := Probes()
	if _, err := time.Parse(time.RFC3339, pf.GeneratedUTC); err != nil || pf.GeneratedLocal == "" || pf.ToolVersion == "" {
		t.Fatalf("probe_results.json header: %q %q %q", pf.GeneratedUTC, pf.GeneratedLocal, pf.ToolVersion)
	}
	seen := map[string]bool{}
	for _, r := range pf.Results {
		p, ok := presets[r.Name]
		if !ok {
			t.Errorf("probe row for unknown preset %s: run go run ./tools/provider-probe", r.Name)
			continue
		}
		if r.APIBase != p.APIBase || !strings.HasPrefix(r.URL, p.APIBase+"/") {
			t.Errorf("%s: probed %q but the preset is %q: run go run ./tools/provider-probe -only %s", r.Name, r.APIBase, p.APIBase, r.Name)
		}
		switch r.Class {
		case "auth_rejected", "not_found", "unreachable", "other":
		default:
			t.Errorf("%s: class %q", r.Name, r.Class)
		}
		if seen[r.Name] {
			t.Errorf("%s: two probe rows", r.Name)
		}
		seen[r.Name] = true
	}
	for _, s := range pf.Skipped {
		if _, ok := presets[s.Name]; !ok {
			t.Errorf("skipped row for unknown preset %s", s.Name)
		}
		if seen[s.Name] {
			t.Errorf("%s: probed and skipped", s.Name)
		}
		seen[s.Name] = true
	}
	for _, p := range All() {
		if !seen[p.Name] {
			t.Errorf("%s: neither probed nor skipped: run go run ./tools/provider-probe -only %s", p.Name, p.Name)
		}
		if p.Evidence == EvidenceProbed && p.Region == core.RegionPrivate {
			t.Errorf("%s: a private preset cannot be probed", p.Name)
		}
	}
	n := 0
	for _, c := range EvidenceCounts() {
		n += c
	}
	if n != len(All()) {
		t.Fatalf("evidence counts cover %d of %d presets", n, len(All()))
	}
}
