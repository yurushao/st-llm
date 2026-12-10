package config

import (
	"fmt"
	"testing"
)

func TestModelInfoAccessGroups(t *testing.T) {
	cfg, err := Parse([]byte(`
general: { master_key: sk-master-0123456789abcdef }
model_list:
  - model_name: a
    params: { model: deepseek/deepseek-chat, api_key: k }
    model_info: { access_groups: [east, shared] }
  - model_name: b
    litellm_params: { model: deepseek/deepseek-chat, api_key: k }
    model_info: { access_groups: [shared] }
  - model_name: c
    params: { model: deepseek/deepseek-chat, api_key: k }
`))
	if err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprint(cfg.Deployments[0].AccessGroups, cfg.Deployments[1].AccessGroups, cfg.Deployments[2].AccessGroups)
	if got != "[east shared] [shared] []" {
		t.Fatalf("access groups: %s", got)
	}
}
