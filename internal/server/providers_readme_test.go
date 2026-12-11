package server

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"stllm/internal/preset"
)

const (
	matrixBegin = "<!-- provider-matrix:begin (generated: STLLM_UPDATE_README=1 go test ./internal/server -run TestReadmeProviderMatrix) -->"
	matrixEnd   = "<!-- provider-matrix:end -->"
)

// providerMatrixMarkdown renders the provider table of README.md from the presets and the adapter registry.
func providerMatrixMarkdown() string {
	evidence := map[string]string{
		preset.EvidenceProbed:     "`probed` 探测通过",
		preset.EvidenceDocs:       "`docs` 仅官方文档",
		preset.EvidenceUnverified: "`unverified` **未核实**",
		preset.EvidenceNone:       "—（无默认地址）",
	}
	region := map[string]string{"cn": "境内", "global": "境外", "private": "私有"}
	var b strings.Builder
	b.WriteString("| 预置名 | 厂商 | 区域 | 线路格式 | 默认 api_base | 网关可转发的接口 | 重排方言 | 默认地址的依据 | 适配的验证 |\n|---|---|---|---|---|---|---|---|---|\n")
	for _, p := range preset.All() {
		e := providerEntry(p)
		base := p.APIBase
		if e["api_base_derived"] == true {
			base = "由区域 / 项目推导"
		} else if base == "" {
			base = "需填写 api_base"
		} else {
			base = "`" + base + "`"
		}
		wire := e["wire"].(string)
		if p.Adapter != "" {
			wire = "**" + wire + "**（原生适配）"
		}
		tested := "通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用）"
		switch {
		case p.Adapter != "":
			tested = "官方文档 + 模拟上游（未调用真实服务）"
		case p.Format == "gemini" || p.Format == "bedrock" || p.Format == "azure":
			tested = "模拟上游（未调用真实服务）"
		case p.Format == "anthropic":
			tested = "通用 Anthropic 格式代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用）"
		case p.Rerank != "":
			tested = "对话同通用 OpenAI 兼容路径；重排方言：官方文档 + 模拟上游"
		}
		rr := e["rerank_dialect"].(string)
		if rr == "" {
			rr = "—"
		}
		doc := evidence[p.Evidence]
		if p.Docs != "" {
			doc = fmt.Sprintf("[%s](%s)", doc, p.Docs)
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | %s | %s | %s | %s |\n", p.Name, p.Label, region[p.Region], wire, base,
			strings.Join(e["endpoints"].([]string), " "), rr, doc, tested)
	}
	return b.String()
}

// The provider matrix in README.md is generated: this test fails when it is out of date.
func TestReadmeProviderMatrix(t *testing.T) {
	const path = "../../README.md"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("README.md not readable: %v", err)
	}
	doc := string(raw)
	i, j := strings.Index(doc, matrixBegin), strings.Index(doc, matrixEnd)
	if i < 0 || j < i {
		t.Fatal("README.md has no provider-matrix markers")
	}
	want := matrixBegin + "\n" + providerMatrixMarkdown()
	if doc[i:j] == want {
		return
	}
	if os.Getenv("STLLM_UPDATE_README") != "1" {
		t.Fatal("the provider matrix in README.md is out of date: run STLLM_UPDATE_README=1 go test ./internal/server -run TestReadmeProviderMatrix")
	}
	if err := os.WriteFile(path, []byte(doc[:i]+want+doc[j:]), 0o644); err != nil {
		t.Fatal(err)
	}
}
