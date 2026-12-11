package config

// Third-party guardrail providers (see internal/guardrail/provider_*.go). Each provider has its own
// self-contained settings block on Guardrail, like Webhook. Common to all of them:
//
//   - timeout: per-call budget (default 3s);
//   - fail_open: allow the request when the provider errors or times out (default false: fail closed);
//   - the provider only ever receives the text as left by the guardrails configured BEFORE it, so a
//     `pii` guardrail with action mask placed first means the provider sees masked content only.

// GuardrailAliyun configures 阿里云内容安全 文本审核增强版 PLUS (TextModerationPlus, API version 2022-03-02).
type GuardrailAliyun struct {
	AccessKeyID     string `yaml:"access_key_id"`
	AccessKeySecret string `yaml:"access_key_secret"`
	SecurityToken   string `yaml:"security_token"` // optional STS token
	// Region picks the public endpoint https://green-cip.<region>.aliyuncs.com (default cn-shanghai).
	// Endpoint overrides it (e.g. the VPC endpoint https://green-cip-vpc.cn-shanghai.aliyuncs.com).
	Region   string `yaml:"region"`
	Endpoint string `yaml:"endpoint"`
	// InputService / OutputService are the moderation services used per stage
	// (defaults: llm_query_moderation / llm_response_moderation).
	InputService  string `yaml:"input_service"`
	OutputService string `yaml:"output_service"`
	// BlockLevel is the lowest Data.RiskLevel that counts as a violation: high (default) | medium | low.
	BlockLevel string `yaml:"block_level"`
	// SignatureVersion: "v1" (default; HMAC-SHA1 "Signature Version 1.0", the one the product's HTTPS
	// guide documents) or "v3" (ACS3-HMAC-SHA256).
	SignatureVersion string `yaml:"signature_version"`
	// MaxChars is the per-call content limit in characters (default 2000 for input, 5000 for output, the
	// documented limits of the two default services). Longer texts are split into several calls.
	MaxChars int      `yaml:"max_chars"`
	Timeout  Duration `yaml:"timeout"`
	FailOpen bool     `yaml:"fail_open"`
}

// GuardrailTencent configures 腾讯云 文本内容安全 TMS (TextModeration, API version 2020-12-29).
type GuardrailTencent struct {
	SecretID  string `yaml:"secret_id"`
	SecretKey string `yaml:"secret_key"`
	Token     string `yaml:"token"`    // optional temporary-credential token
	Region    string `yaml:"region"`   // default ap-guangzhou
	Endpoint  string `yaml:"endpoint"` // default https://tms.tencentcloudapi.com
	BizType   string `yaml:"biz_type"` // moderation strategy id from the console (optional)
	// BlockOnReview also treats Suggestion "Review" as a violation (default: only "Block").
	BlockOnReview bool     `yaml:"block_on_review"`
	Timeout       Duration `yaml:"timeout"`
	FailOpen      bool     `yaml:"fail_open"`
}

// GuardrailPresidio configures Microsoft Presidio (analyzer + anonymizer REST services).
type GuardrailPresidio struct {
	AnalyzerURL string `yaml:"analyzer_url"` // e.g. http://presidio-analyzer:3000
	// AnonymizerURL is required when the guardrail's action is mask.
	AnonymizerURL string `yaml:"anonymizer_url"`
	// Language of the text (default en). The stock Presidio image only ships an English model; zh needs
	// an analyzer image built with a Chinese NLP model and recognizers.
	Language string `yaml:"language"`
	// Entities restricts detection (Presidio names: EMAIL_ADDRESS, PHONE_NUMBER, CREDIT_CARD ...);
	// empty = everything the analyzer supports.
	Entities []string `yaml:"entities"`
	// ScoreThreshold drops detections below this confidence (0..1, default 0.5).
	ScoreThreshold *float64          `yaml:"score_threshold"`
	Headers        map[string]string `yaml:"headers"`
	Timeout        Duration          `yaml:"timeout"`
	FailOpen       bool              `yaml:"fail_open"`
}

// GuardrailOpenAIModeration configures an OpenAI Moderations-compatible endpoint (POST {api_base}/moderations).
type GuardrailOpenAIModeration struct {
	APIBase string `yaml:"api_base"` // default https://api.openai.com/v1
	APIKey  string `yaml:"api_key"`
	Model   string `yaml:"model"` // sent when set (e.g. omni-moderation-latest)
	// Categories maps category name -> score threshold (0..1). When set, a text violates the guardrail
	// when any listed category's score reaches its threshold and `flagged` is ignored; when empty, the
	// endpoint's own `flagged` verdict decides.
	Categories map[string]float64 `yaml:"categories"`
	Headers    map[string]string  `yaml:"headers"`
	Timeout    Duration           `yaml:"timeout"`
	FailOpen   bool               `yaml:"fail_open"`
}

// GuardrailBedrock configures Amazon Bedrock Guardrails through the standalone ApplyGuardrail API. The field
// names are LiteLLM's (guardrailIdentifier / guardrailVersion are also accepted in litellm_params).
type GuardrailBedrock struct {
	GuardrailIdentifier string `yaml:"guardrail_identifier"` // guardrail id or ARN
	GuardrailVersion    string `yaml:"guardrail_version"`    // DRAFT or a version number
	// Region defaults to AWS_REGION / AWS_REGION_NAME / AWS_DEFAULT_REGION.
	Region string `yaml:"aws_region_name"`
	// Credentials; without them the gateway's environment is used (AWS_ACCESS_KEY_ID /
	// AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN).
	AccessKeyID     string `yaml:"aws_access_key_id"`
	SecretAccessKey string `yaml:"aws_secret_access_key"`
	SessionToken    string `yaml:"aws_session_token"`
	// Endpoint overrides https://bedrock-runtime.<region>.amazonaws.com (a VPC endpoint). It requires the
	// credentials above: the environment's are only sent to AWS or to AWS_BEDROCK_RUNTIME_ENDPOINT.
	Endpoint string   `yaml:"aws_bedrock_runtime_endpoint"`
	Timeout  Duration `yaml:"timeout"`
	FailOpen bool     `yaml:"fail_open"`
}

// RemoteGuardrailTypes lists the guardrail types served by third-party providers.
var RemoteGuardrailTypes = []string{"aliyun_text_moderation", "tencent_text_moderation", "presidio", "openai_moderation", "bedrock"}
