package preset

import (
	"fmt"
	"sort"
	"strings"
)

// SummaryMarkdown renders the evidence and LiteLLM-coverage summary of README.md ("厂商矩阵" section) from the
// presets, probe_results.json and litellm_providers.json. TestReadmeProviderSummary keeps the README equal to it.
func SummaryMarkdown() string {
	var b strings.Builder
	all := All()
	counts := EvidenceCounts()
	pf := Probes()
	classes := map[string]int{}
	for _, r := range pf.Results {
		classes[r.Class]++
	}
	reprobed := 0
	for _, r := range pf.Results {
		if r.Previous != "" {
			reprobed++
		}
	}
	fmt.Fprintf(&b, "**默认地址的证据（共 %d 个预置）**\n\n", len(all))
	b.WriteString("| 证据等级 | 预置数 | 含义 |\n|---|---|---|\n")
	fmt.Fprintf(&b, "| `probed` | %d | 探测工具向该地址发出一个带无效密钥的请求，厂商以鉴权错误拒绝：端点存在且协议相符（不代表任何模型或真实密钥可用） |\n", counts[EvidenceProbed])
	fmt.Fprintf(&b, "| `docs` | %d | 地址读自所链接的官方文档页，探测未能确认（未探测、不可达，或返回的不是鉴权错误） |\n", counts[EvidenceDocs])
	fmt.Fprintf(&b, "| `unverified` | %d | 既无探测结果也无官方文档页支持 |\n", counts[EvidenceUnverified])
	fmt.Fprintf(&b, "| （无默认地址） | %d | 地址因账号 / 部署而异，需填写 `api_base` |\n\n", counts[EvidenceNone])

	fmt.Fprintf(&b, "探测结果文件 `internal/preset/probe_results.json`：%s %s 生成于 %s（UTC）/ %s（本地）；共 %d 行："+
		"`auth_rejected` %d、`not_found` %d、`unreachable` %d、`other` %d；另有 %d 个预置未探测（无默认地址、回环 / 私有地址，或原生适配没有免凭据的探测请求）。"+
		"工具对每个预置只发一个 HTTP 请求（不重试、不跟随重定向；请求之前的 TCP + TLS 握手最多尝试 3 次，握手失败时没有请求发出），"+
		"结果只代表各行 `probed_at_utc` 那一刻、从运行工具的那台机器看到的情况；有 %d 行带 `previous_class`，即同一地址更早一次探测得到的是另一个分类；"+
		"`probed` 等级在启动时由该文件推导，地址改动后未重新探测的预置会自动退回 `docs`。重新生成：`go run ./tools/provider-probe`。\n\n",
		pf.Tool, pf.ToolVersion, pf.GeneratedUTC, pf.GeneratedLocal, len(pf.Results),
		classes["auth_rejected"], classes["not_found"], classes["unreachable"], classes["other"], len(pf.Skipped), reprobed)

	var rows []ProbeResult
	for _, r := range pf.Results {
		if r.Class != "auth_rejected" {
			rows = append(rows, r)
		}
	}
	if len(rows) > 0 {
		b.WriteString("探测未得到鉴权错误的预置：\n\n| 预置名 | 探测分类 | HTTP 状态 | 判定依据 / 响应开头 | 证据等级 |\n|---|---|---|---|---|\n")
		for _, r := range rows {
			status := "—"
			if r.Status != 0 {
				status = fmt.Sprint(r.Status)
			}
			p, _ := Lookup(r.Name)
			fmt.Fprintf(&b, "| `%s` | `%s` | %s | %s：`%s` | `%s` |\n", r.Name, r.Class, status, r.Reason, mdCode(r.Detail), p.Evidence)
		}
		b.WriteString("\n")
	}

	var renderedDocs, noDocs []string
	for _, p := range all {
		switch {
		case p.DocsRendered:
			renderedDocs = append(renderedDocs, "`"+p.Name+"`")
		case p.APIBase != "" && p.Docs == "":
			noDocs = append(noDocs, "`"+p.Name+"`")
		}
	}
	if len(renderedDocs) > 0 {
		fmt.Fprintf(&b, "文档页由 JavaScript 渲染、地址经抓取工具读到而未能用普通 HTTP 请求在页面中复现的预置（%d 个）：%s。\n\n", len(renderedDocs), strings.Join(renderedDocs, "、"))
	}
	if len(noDocs) > 0 {
		fmt.Fprintf(&b, "有默认地址但没有文档出处的预置（%d 个）：%s。\n\n", len(noDocs), strings.Join(noDocs, "、"))
	}

	lf := LiteLLM()
	byStatus := map[string][]LiteLLMProvider{}
	var differs []string
	for _, lp := range lf.Providers {
		byStatus[lp.Status] = append(byStatus[lp.Status], lp)
		if lp.Status != LiteLLMUnsupported && LiteLLMBaseDiffers(lp) {
			differs = append(differs, fmt.Sprintf("`%s`→`%s`", lp.Name, lp.Preset))
		}
	}
	commit := lf.Source.Commit
	if len(commit) > 12 {
		commit = commit[:12]
	}
	fmt.Fprintf(&b, "**LiteLLM 厂商名的覆盖（`internal/preset/litellm_providers.json`，LiteLLM commit `%s`，%s；共 %d 个名称）**\n\n",
		commit, lf.Source.CommitDate, len(lf.Providers))
	b.WriteString("| 处理方式 | 名称数 | 说明 |\n|---|---|---|\n")
	fmt.Fprintf(&b, "| `preset` | %d | 解析为 OpenAI 兼容预置（同名或别名），`model: <LiteLLM 名>/<模型>` 无需改写 |\n", len(byStatus[LiteLLMPreset]))
	fmt.Fprintf(&b, "| `native_adapter` | %d | 解析为原生线路格式 / 原生适配的预置（Anthropic、Azure、Gemini / Vertex、Bedrock、Cohere、Replicate、watsonx、SageMaker） |\n", len(byStatus[LiteLLMNative]))
	fmt.Fprintf(&b, "| `passthrough` | %d | 没有专属预置：名称解析为 `custom`，必须自行填写 `api_base`（LiteLLM 记录的地址见该文件，stllm 未核实或核实未通过） |\n", len(byStatus[LiteLLMPassthrough]))
	var features []string
	for _, lp := range byStatus[LiteLLMFeature] {
		features = append(features, "`"+lp.Name+"`")
	}
	fmt.Fprintf(&b, "| `gateway_feature` | %d | 不是厂商，而是 stllm 以同名功能实现的 LiteLLM 伪厂商（%s），不经过预置 |\n", len(features), strings.Join(features, "、"))
	fmt.Fprintf(&b, "| `unsupported` | %d | 不支持，原因见下 |\n\n", len(byStatus[LiteLLMUnsupported]))
	var noDefault []string
	for _, lp := range lf.Providers {
		if p, ok := presets[lp.Preset]; ok && (lp.Status == LiteLLMPreset || lp.Status == LiteLLMNative) && p.APIBase == "" {
			noDefault = append(noDefault, "`"+lp.Name+"`")
		}
	}
	if len(noDefault) > 0 {
		fmt.Fprintf(&b, "解析到的预置没有默认地址（地址由区域 / 项目推导，或须填写 `api_base`）的名称有 %d 个：%s。\n\n", len(noDefault), strings.Join(noDefault, "、"))
	}
	if len(differs) > 0 {
		fmt.Fprintf(&b, "名称可以解析、但 stllm 预置的默认主机与 LiteLLM 的默认主机不同的有 %d 个（密钥可能属于另一区域，迁移时请核对或显式填写 `api_base`，各自的说明见该文件的 `note`）：%s。\n\n",
			len(differs), strings.Join(differs, "、"))
	}
	if n := len(byStatus[LiteLLMPassthrough]); n > 0 {
		var names []string
		for _, lp := range byStatus[LiteLLMPassthrough] {
			names = append(names, "`"+lp.Name+"`")
		}
		fmt.Fprintf(&b, "仅透传的 %d 个名称：%s。\n\n", n, strings.Join(names, "、"))
	}
	reasons := map[string][]string{}
	for _, lp := range byStatus[LiteLLMUnsupported] {
		reasons[lp.Reason] = append(reasons[lp.Reason], "`"+lp.Name+"`")
	}
	keys := make([]string, 0, len(reasons))
	for k := range reasons {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(reasons[keys[i]]) != len(reasons[keys[j]]) {
			return len(reasons[keys[i]]) > len(reasons[keys[j]])
		}
		return keys[i] < keys[j]
	})
	if len(keys) > 0 {
		b.WriteString("| 不支持的原因 | 名称数 | LiteLLM 名称 |\n|---|---|---|\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "| %s | %d | %s |\n", k, len(reasons[k]), strings.Join(reasons[k], " "))
		}
	}
	return b.String()
}

// mdCode makes a response snippet safe inside a Markdown table cell's code span.
func mdCode(s string) string {
	s = strings.NewReplacer("|", "¦", "`", "'", "\n", " ").Replace(s)
	if s == "" {
		return "（空）"
	}
	return s
}
