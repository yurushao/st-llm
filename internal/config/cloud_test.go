package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"stllm/internal/core"
)

const cloudTestSA = `{"type":"service_account","project_id":"sa-project","client_email":"a@b.iam.gserviceaccount.com","private_key":"k"}`

func TestBuildCloudDeployments(t *testing.T) {
	cases := []struct {
		name   string
		p      ModelParams
		mode   string
		check  func(t *testing.T, d *core.Deployment)
		errHas string
	}{
		{name: "gemini native preset", p: ModelParams{Model: "gemini_native/gemini-2.5-flash", APIKey: "k"}, check: func(t *testing.T, d *core.Deployment) {
			if d.Format != core.FormatGemini || d.APIBase != "https://generativelanguage.googleapis.com/v1beta" || d.Cloud != nil || d.Provider != "gemini_native" {
				t.Fatalf("%+v", d)
			}
		}},
		{name: "the gemini preset stays OpenAI-compatible", p: ModelParams{Model: "gemini/gemini-2.5-flash", APIKey: "k"}, check: func(t *testing.T, d *core.Deployment) {
			if d.Format != core.FormatOpenAI || !strings.HasSuffix(d.APIBase, "/v1beta/openai") {
				t.Fatalf("%+v", d)
			}
		}},
		{name: "vertex gemini, regional", p: ModelParams{Model: "vertex_ai/gemini-2.5-pro", CloudModelParams: CloudModelParams{VertexProject: "proj-1", VertexLocation: "europe-west4", VertexCredentials: cloudTestSA}},
			check: func(t *testing.T, d *core.Deployment) {
				if d.Format != core.FormatGemini || d.APIBase != "https://europe-west4-aiplatform.googleapis.com" || d.Cloud.VertexProject != "proj-1" || d.Cloud.Ambient {
					t.Fatalf("%+v %+v", d, d.Cloud)
				}
			}},
		{name: "vertex claude, global, project from the key", p: ModelParams{Model: "vertex/claude-sonnet-4-5@20250929", CloudModelParams: CloudModelParams{VertexLocation: "global", VertexCredentials: cloudTestSA}},
			check: func(t *testing.T, d *core.Deployment) {
				if d.Format != core.FormatAnthropic || d.APIBase != "https://aiplatform.googleapis.com" || d.Cloud.VertexProject != "sa-project" || d.Provider != "vertex_ai" || d.UpstreamModel != "claude-sonnet-4-5@20250929" {
					t.Fatalf("%+v %+v", d, d.Cloud)
				}
			}},
		{name: "vertex default location", p: ModelParams{Model: "vertex_ai/gemini-2.5-flash", CloudModelParams: CloudModelParams{VertexProject: "p-1"}}, check: func(t *testing.T, d *core.Deployment) {
			if d.Cloud.VertexLocation != "us-central1" || d.APIBase != "https://us-central1-aiplatform.googleapis.com" {
				t.Fatalf("%+v", d.Cloud)
			}
		}},
		{name: "vertex without project", p: ModelParams{Model: "vertex_ai/gemini-2.5-flash"}, errHas: "vertex_project"},
		{name: "vertex bad location", p: ModelParams{Model: "vertex_ai/gemini-2.5-flash", CloudModelParams: CloudModelParams{VertexProject: "p-1", VertexLocation: "evil.example/x"}}, errHas: "vertex_location"},
		{name: "vertex credentials that are not JSON", p: ModelParams{Model: "vertex_ai/gemini-2.5-flash", CloudModelParams: CloudModelParams{VertexProject: "p-1", VertexCredentials: "/etc/passwd"}}, errHas: "vertex_credentials"},
		{name: "bedrock converse", p: ModelParams{Model: "bedrock/anthropic.claude-3-5-sonnet-20240620-v1:0", CloudModelParams: CloudModelParams{AWSRegion: "us-east-1", AWSAccessKeyID: "AKID", AWSSecretKey: "s"}},
			check: func(t *testing.T, d *core.Deployment) {
				if d.Format != core.FormatBedrock || d.APIBase != "https://bedrock-runtime.us-east-1.amazonaws.com" || d.Cloud.Invoke || d.UpstreamModel != "anthropic.claude-3-5-sonnet-20240620-v1:0" {
					t.Fatalf("%+v %+v", d, d.Cloud)
				}
			}},
		{name: "bedrock explicit converse prefix, china region", p: ModelParams{Model: "bedrock/converse/amazon.nova-pro-v1:0", APIKey: "bedrock-key", CloudModelParams: CloudModelParams{AWSRegion: "cn-north-1"}},
			check: func(t *testing.T, d *core.Deployment) {
				if d.UpstreamModel != "amazon.nova-pro-v1:0" || d.APIBase != "https://bedrock-runtime.cn-north-1.amazonaws.com.cn" || d.Format != core.FormatBedrock {
					t.Fatalf("%+v", d)
				}
			}},
		{name: "bedrock invoke claude", p: ModelParams{Model: "bedrock/invoke/us.anthropic.claude-3-7-sonnet-20250219-v1:0", CloudModelParams: CloudModelParams{AWSRegion: "us-west-2"}},
			check: func(t *testing.T, d *core.Deployment) {
				if d.Format != core.FormatAnthropic || !d.Cloud.Invoke || d.UpstreamModel != "us.anthropic.claude-3-7-sonnet-20250219-v1:0" {
					t.Fatalf("%+v %+v", d, d.Cloud)
				}
			}},
		{name: "bedrock ARN: region from the ARN", p: ModelParams{Model: "bedrock/arn:aws:bedrock:eu-west-1:123456789012:inference-profile/eu.anthropic.claude-sonnet-4-20250514-v1:0"},
			check: func(t *testing.T, d *core.Deployment) {
				if d.Cloud.AWSRegion != "eu-west-1" || !strings.HasPrefix(d.UpstreamModel, "arn:aws:bedrock:eu-west-1:") || !strings.Contains(d.APIBase, "eu-west-1") {
					t.Fatalf("%+v %+v", d, d.Cloud)
				}
			}},
		{name: "bedrock embeddings use InvokeModel", mode: core.ModeEmbedding, p: ModelParams{Model: "bedrock/amazon.titan-embed-text-v2:0", CloudModelParams: CloudModelParams{AWSRegion: "us-east-1"}},
			check: func(t *testing.T, d *core.Deployment) {
				if d.Format != core.FormatBedrock || !d.Cloud.Invoke || d.Mode != core.ModeEmbedding {
					t.Fatalf("%+v %+v", d, d.Cloud)
				}
			}},
		{name: "bedrock invoke for a non-Claude chat model", p: ModelParams{Model: "bedrock/invoke/amazon.nova-pro-v1:0", CloudModelParams: CloudModelParams{AWSRegion: "us-east-1"}}, errHas: "Converse"},
		{name: "bedrock half a key pair", p: ModelParams{Model: "bedrock/amazon.nova-pro-v1:0", CloudModelParams: CloudModelParams{AWSRegion: "us-east-1", AWSAccessKeyID: "AKID"}}, errHas: "同时设置"},
		{name: "bedrock api key and key pair", p: ModelParams{Model: "bedrock/amazon.nova-pro-v1:0", APIKey: "k", CloudModelParams: CloudModelParams{AWSRegion: "us-east-1", AWSAccessKeyID: "A", AWSSecretKey: "s"}}, errHas: "不能同时"},
		{name: "bedrock bad region", p: ModelParams{Model: "bedrock/amazon.nova-pro-v1:0", CloudModelParams: CloudModelParams{AWSRegion: "evil.example/x"}}, errHas: "aws_region_name"},
		{name: "bedrock session token without keys", p: ModelParams{Model: "bedrock/amazon.nova-pro-v1:0", CloudModelParams: CloudModelParams{AWSRegion: "us-east-1", AWSSessionToken: "t"}}, errHas: "aws_session_token"},
	}
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, err := BuildDeployment("m", tc.p, ModelInfo{Mode: tc.mode}, nil, 7.2)
			if tc.errHas != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errHas) {
					t.Fatalf("err = %v, want one mentioning %q", err, tc.errHas)
				}
				if strings.Contains(err.Error(), "private_key") {
					t.Fatalf("error echoes the credential: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tc.check(t, d)
		})
	}
	// Deployments that differ only by credential or region get distinct ids.
	a, _ := BuildDeployment("m", ModelParams{Model: "bedrock/amazon.nova-pro-v1:0", CloudModelParams: CloudModelParams{AWSRegion: "us-east-1", AWSAccessKeyID: "A", AWSSecretKey: "s1"}}, ModelInfo{}, nil, 7.2)
	b, _ := BuildDeployment("m", ModelParams{Model: "bedrock/amazon.nova-pro-v1:0", CloudModelParams: CloudModelParams{AWSRegion: "us-east-1", AWSAccessKeyID: "A", AWSSecretKey: "s2"}}, ModelInfo{}, nil, 7.2)
	c, _ := BuildDeployment("m", ModelParams{Model: "bedrock/amazon.nova-pro-v1:0", CloudModelParams: CloudModelParams{AWSRegion: "us-west-2", AWSAccessKeyID: "A", AWSSecretKey: "s1"}}, ModelInfo{}, nil, 7.2)
	if a.ID == b.ID || a.ID == c.ID {
		t.Fatalf("ids collide: %s %s %s", a.ID, b.ID, c.ID)
	}
}

// In the configuration file vertex_credentials may be the JSON itself, a YAML mapping or the path of a key file,
// and only configuration-file deployments may use the gateway's own cloud identity.
func TestCloudConfigFile(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "sa.json")
	if err := os.WriteFile(keyFile, []byte(cloudTestSA), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLOUD_TEST_SECRET", "from-env")
	cfg, err := Parse([]byte(`
general: { master_key: sk-master-test-key-0123456789 }
model_list:
  - model_name: a
    params: { model: vertex_ai/gemini-2.5-flash, vertex_credentials: ` + keyFile + ` }
  - model_name: b
    params: { model: vertex_ai/gemini-2.5-flash, vertex_credentials: '` + cloudTestSA + `' }
  - model_name: c
    params:
      model: vertex_ai/gemini-2.5-flash
      vertex_credentials: { type: service_account, project_id: yaml-project, client_email: a@b, private_key: k }
  - model_name: d
    litellm_params: { model: bedrock/amazon.nova-pro-v1:0, aws_region_name: us-east-1, aws_access_key_id: AKID, aws_secret_access_key: os.environ/CLOUD_TEST_SECRET }
  - model_name: e
    params: { model: vertex_ai/gemini-2.5-flash, vertex_project: ambient-project }
`))
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]*core.Deployment{}
	for _, d := range cfg.Deployments {
		byName[d.ModelName] = d
	}
	if byName["a"].Cloud.VertexCredentials != cloudTestSA || byName["a"].Cloud.VertexProject != "sa-project" {
		t.Fatalf("key file not loaded: %+v", byName["a"].Cloud)
	}
	if byName["b"].Cloud.VertexProject != "sa-project" || byName["c"].Cloud.VertexProject != "yaml-project" || !strings.Contains(byName["c"].Cloud.VertexCredentials, `"client_email":"a@b"`) {
		t.Fatalf("inline credentials: %+v / %+v", byName["b"].Cloud, byName["c"].Cloud)
	}
	if byName["d"].Cloud.AWSSecretKey != "from-env" {
		t.Fatalf("environment reference not resolved: %+v", byName["d"].Cloud)
	}
	for name, d := range byName {
		if !d.Cloud.Ambient {
			t.Fatalf("%s: configuration-file deployments may use ambient credentials", name)
		}
	}
	if _, err := Parse([]byte(`
general: { master_key: sk-master-test-key-0123456789 }
model_list:
  - model_name: a
    params: { model: vertex_ai/gemini-2.5-flash, vertex_project: p-1, vertex_credentials: ` + filepath.Join(dir, "missing.json") + ` }
`)); err == nil || !strings.Contains(err.Error(), "vertex_credentials") {
		t.Fatalf("missing key file: %v", err)
	}
}
