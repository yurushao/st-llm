package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"stllm/internal/core"
)

// CloudModelParams are the model parameters of the native cloud adapters, with LiteLLM's names:
//
//	vertex_ai/<gemini model>       Gemini on Vertex AI      (generateContent, OAuth2 access token)
//	vertex_ai/<claude model>       Claude on Vertex AI      (rawPredict, Anthropic Messages body)
//	bedrock/<model id | ARN>       Bedrock Converse         (SigV4 or Bedrock API key)
//	bedrock/converse/<model id>    same, explicit
//	bedrock/invoke/<model id>      Bedrock InvokeModel      (Anthropic models: Anthropic Messages body)
//
// A Bedrock deployment with model_info.mode "embedding" always uses InvokeModel (Titan / Cohere embeddings).
type CloudModelParams struct {
	VertexProject  string `yaml:"vertex_project" json:"vertex_project"`
	VertexLocation string `yaml:"vertex_location" json:"vertex_location"`
	// VertexCredentials is the service-account key: the JSON document itself (as a string or, in JSON/YAML, as
	// an object) or — in the configuration file only — the path of the key file.
	VertexCredentials CredentialJSON `yaml:"vertex_credentials" json:"vertex_credentials"`
	AWSRegion         string         `yaml:"aws_region_name" json:"aws_region_name"`
	AWSAccessKeyID    string         `yaml:"aws_access_key_id" json:"aws_access_key_id"`
	AWSSecretKey      string         `yaml:"aws_secret_access_key" json:"aws_secret_access_key"`
	AWSSessionToken   string         `yaml:"aws_session_token" json:"aws_session_token"`
}

// CredentialJSON is a credential document given either as a string or inline as a JSON / YAML object.
type CredentialJSON string

func (c *CredentialJSON) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	switch {
	case len(b) == 0 || string(b) == "null":
		*c = ""
	case b[0] == '"':
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*c = CredentialJSON(s)
	case b[0] == '{':
		*c = CredentialJSON(b)
	default:
		return fmt.Errorf("凭据必须是 JSON 字符串或对象")
	}
	return nil
}

func (c *CredentialJSON) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*c = CredentialJSON(n.Value)
		return nil
	}
	var v map[string]any
	if err := n.Decode(&v); err != nil {
		return fmt.Errorf("line %d: 凭据必须是字符串或对象", n.Line)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	*c = CredentialJSON(b)
	return nil
}

// SecretCloudParams names the cloud parameters that are credentials: encrypted at rest when a model is stored
// through the admin API and never returned by any endpoint.
var SecretCloudParams = []string{"vertex_credentials", "aws_access_key_id", "aws_secret_access_key", "aws_session_token"}

var (
	awsRegionRe      = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d{1,2}$`)
	vertexLocationRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)
	vertexProjectRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9.:_-]{1,62}$`)
)

// applyCloud fills the cloud settings of a vertex_ai / bedrock deployment: wire format per model family,
// default endpoint, credentials. It runs before the generic api_base / format validation of BuildDeployment.
func applyCloud(d *core.Deployment, p ModelParams, mode string) error {
	switch d.Provider {
	case "vertex_ai":
		return applyVertex(d, p)
	case "bedrock":
		return applyBedrock(d, p, mode)
	case "sagemaker":
		return applySageMaker(d, p)
	}
	return nil
}

// applySageMaker fills the AWS settings of a sagemaker/<endpoint name> deployment (SigV4 InvokeEndpoint; see
// provider/adapter_more.go). The wire format stays "openai": the adapter writes the endpoint's payload.
func applySageMaker(d *core.Deployment, p ModelParams) error {
	c := &core.CloudParams{
		AWSRegion:       strings.ToLower(strings.TrimSpace(p.AWSRegion)),
		AWSAccessKeyID:  strings.TrimSpace(p.AWSAccessKeyID),
		AWSSecretKey:    strings.TrimSpace(p.AWSSecretKey),
		AWSSessionToken: strings.TrimSpace(p.AWSSessionToken),
	}
	if c.AWSRegion == "" {
		c.AWSRegion = strings.ToLower(firstNonEmpty(os.Getenv("AWS_REGION"), os.Getenv("AWS_DEFAULT_REGION")))
	}
	if !awsRegionRe.MatchString(c.AWSRegion) {
		return fmt.Errorf("sagemaker 需要设置有效的 aws_region_name (如 us-east-1)")
	}
	if (c.AWSAccessKeyID == "") != (c.AWSSecretKey == "") {
		return fmt.Errorf("aws_access_key_id 与 aws_secret_access_key 必须同时设置")
	}
	if c.AWSSessionToken != "" && c.AWSAccessKeyID == "" {
		return fmt.Errorf("aws_session_token 需要与 aws_access_key_id / aws_secret_access_key 一起设置")
	}
	if d.APIKey != "" {
		return fmt.Errorf("sagemaker 使用 SigV4 凭证 (aws_access_key_id / aws_secret_access_key), 不支持 api_key")
	}
	if d.UpstreamModel == "" || strings.ContainsAny(d.UpstreamModel, "/?# ") {
		return fmt.Errorf("sagemaker 的 model 应为端点名称 (sagemaker/<EndpointName>)")
	}
	if d.Format != core.FormatOpenAI {
		return fmt.Errorf("sagemaker 仅支持 format openai")
	}
	if d.APIBase == "" {
		suffix := "amazonaws.com"
		if strings.HasPrefix(c.AWSRegion, "cn-") {
			suffix = "amazonaws.com.cn"
		}
		d.APIBase = "https://runtime.sagemaker." + c.AWSRegion + "." + suffix
	}
	d.Cloud = c
	return nil
}

func applyVertex(d *core.Deployment, p ModelParams) error {
	c := &core.CloudParams{
		VertexProject:     strings.TrimSpace(p.VertexProject),
		VertexLocation:    strings.ToLower(strings.TrimSpace(p.VertexLocation)),
		VertexCredentials: strings.TrimSpace(string(p.VertexCredentials)),
	}
	if c.VertexLocation == "" {
		c.VertexLocation = "us-central1" // LiteLLM's default
	}
	if !vertexLocationRe.MatchString(c.VertexLocation) {
		return fmt.Errorf("vertex_location 无效: %q", c.VertexLocation)
	}
	if c.VertexCredentials != "" {
		var sa struct {
			ProjectID string `json:"project_id"`
		}
		if !strings.HasPrefix(c.VertexCredentials, "{") || json.Unmarshal([]byte(c.VertexCredentials), &sa) != nil {
			return fmt.Errorf("vertex_credentials 必须是服务账号密钥 JSON (配置文件中也可以填写密钥文件路径)")
		}
		if c.VertexProject == "" {
			c.VertexProject = sa.ProjectID
		}
	}
	if !vertexProjectRe.MatchString(c.VertexProject) {
		return fmt.Errorf("vertex_ai 需要设置 vertex_project (或使用带 project_id 的服务账号密钥)")
	}
	// Partner models keep their own wire format: Claude is served through rawPredict with an Anthropic body.
	if p.Format == "" && isClaudeModel(d.UpstreamModel) {
		d.Format = core.FormatAnthropic
	}
	if d.Format != core.FormatGemini && d.Format != core.FormatAnthropic {
		return fmt.Errorf("vertex_ai 仅支持 format gemini (Gemini 模型) 或 anthropic (Claude 模型)")
	}
	if d.APIBase == "" {
		if c.VertexLocation == "global" {
			d.APIBase = "https://aiplatform.googleapis.com"
		} else {
			d.APIBase = "https://" + c.VertexLocation + "-aiplatform.googleapis.com"
		}
	}
	d.Cloud = c
	return nil
}

func isClaudeModel(model string) bool {
	m := strings.ToLower(model)
	return strings.HasPrefix(m, "claude") || strings.Contains(m, "anthropic.claude") || strings.HasPrefix(m, "anthropic/")
}

func applyBedrock(d *core.Deployment, p ModelParams, mode string) error {
	c := &core.CloudParams{
		AWSRegion:       strings.ToLower(strings.TrimSpace(p.AWSRegion)),
		AWSAccessKeyID:  strings.TrimSpace(p.AWSAccessKeyID),
		AWSSecretKey:    strings.TrimSpace(p.AWSSecretKey),
		AWSSessionToken: strings.TrimSpace(p.AWSSessionToken),
	}
	model := d.UpstreamModel
	if rest, ok := strings.CutPrefix(model, "converse/"); ok {
		model = rest
	} else if rest, ok := strings.CutPrefix(model, "invoke/"); ok {
		model, c.Invoke = rest, true
	}
	if model == "" {
		return fmt.Errorf("bedrock 模型 id 不能为空")
	}
	d.UpstreamModel = model
	if c.AWSRegion == "" && strings.HasPrefix(model, "arn:") { // arn:aws:bedrock:<region>:<account>:...
		if parts := strings.SplitN(model, ":", 5); len(parts) == 5 {
			c.AWSRegion = parts[3]
		}
	}
	if c.AWSRegion == "" {
		c.AWSRegion = strings.ToLower(firstNonEmpty(os.Getenv("AWS_REGION"), os.Getenv("AWS_DEFAULT_REGION")))
	}
	if !awsRegionRe.MatchString(c.AWSRegion) {
		return fmt.Errorf("bedrock 需要设置有效的 aws_region_name (如 us-east-1)")
	}
	if (c.AWSAccessKeyID == "") != (c.AWSSecretKey == "") {
		return fmt.Errorf("aws_access_key_id 与 aws_secret_access_key 必须同时设置")
	}
	if c.AWSSessionToken != "" && c.AWSAccessKeyID == "" {
		return fmt.Errorf("aws_session_token 需要与 aws_access_key_id / aws_secret_access_key 一起设置")
	}
	if d.APIKey != "" && c.AWSAccessKeyID != "" {
		return fmt.Errorf("api_key (Bedrock API Key) 与 aws_access_key_id 不能同时设置")
	}
	switch {
	case mode == core.ModeEmbedding:
		c.Invoke = true
		if p.Format == "" {
			d.Format = core.FormatBedrock
		}
	case c.Invoke:
		if !isClaudeModel(bedrockBaseModel(model)) {
			return fmt.Errorf("bedrock/invoke/ 仅支持 Anthropic Claude 对话模型与向量模型, 其他模型请使用 Converse (bedrock/<模型>)")
		}
		if p.Format == "" {
			d.Format = core.FormatAnthropic
		}
	}
	if d.Format != core.FormatBedrock && d.Format != core.FormatAnthropic {
		return fmt.Errorf("bedrock 仅支持 format bedrock (Converse) 或 anthropic (InvokeModel)")
	}
	if d.Format == core.FormatAnthropic {
		c.Invoke = true
	}
	if d.APIBase == "" {
		suffix := "amazonaws.com"
		if strings.HasPrefix(c.AWSRegion, "cn-") {
			suffix = "amazonaws.com.cn"
		}
		d.APIBase = "https://bedrock-runtime." + c.AWSRegion + "." + suffix
	}
	d.Cloud = c
	return nil
}

// bedrockBaseModel strips an ARN wrapper and a cross-region inference-profile prefix from a Bedrock model id:
// "arn:aws:bedrock:us-east-1:1:inference-profile/us.anthropic.claude-x" -> "anthropic.claude-x".
func bedrockBaseModel(model string) string {
	if strings.HasPrefix(model, "arn:") {
		if i := strings.LastIndexByte(model, '/'); i >= 0 {
			model = model[i+1:]
		}
	}
	for _, p := range []string{"us.", "eu.", "apac.", "global.", "us-gov.", "jp.", "au.", "ca."} {
		if rest, ok := strings.CutPrefix(model, p); ok {
			return rest
		}
	}
	return model
}

// cloudIDParts feeds the cloud settings into the deployment id, so two deployments that differ only by
// project / region / credential get distinct ids. Secrets enter as a digest.
func cloudIDParts(d *core.Deployment) []string {
	c := d.Cloud
	if c == nil {
		return nil
	}
	sum := sha256.Sum256([]byte(c.VertexCredentials + "\x00" + c.AWSSecretKey + "\x00" + c.AWSSessionToken))
	invoke := ""
	if c.Invoke {
		invoke = "invoke"
	}
	return []string{"cloud", c.VertexProject, c.VertexLocation, c.AWSRegion, c.AWSAccessKeyID, invoke, d.Format, hex.EncodeToString(sum[:8])}
}

// loadCredentialFile lets the configuration file name a service-account key file instead of embedding the JSON.
func loadCredentialFile(p *ModelParams) error {
	v := strings.TrimSpace(string(p.VertexCredentials))
	if v == "" || strings.HasPrefix(v, "{") {
		return nil
	}
	raw, err := os.ReadFile(v)
	if err != nil {
		return fmt.Errorf("读取 vertex_credentials 文件失败: %w", err)
	}
	p.VertexCredentials = CredentialJSON(bytes.TrimSpace(raw))
	return nil
}
