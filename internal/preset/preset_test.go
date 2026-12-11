package preset

import (
	"net/url"
	"strings"
	"testing"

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
		// Every default URL carries evidence; "docs" / "docs-rendered" need the page they were read on.
		switch p.Evidence {
		case "docs", "docs-rendered", "service":
			if !strings.HasPrefix(p.Docs, "https://") {
				t.Errorf("%s: evidence %q without a docs page", p.Name, p.Evidence)
			}
		case "unverified":
		default:
			t.Errorf("%s: default URL %q has no evidence label", p.Name, p.APIBase)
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
	for alias, want := range map[string]string{"Together_AI": "together", " jina ": "jina_ai", "cohere_chat": "cohere", "302.ai": "ai302", "qwen": "dashscope"} {
		if p, ok := Lookup(alias); !ok || p.Name != want {
			t.Errorf("%q -> %q, want %q", alias, p.Name, want)
		}
	}
	if _, ok := Lookup("no-such-provider"); ok {
		t.Fatal("unknown provider resolved")
	}
}
