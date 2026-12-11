package config

import (
	"fmt"
	"strings"

	"stllm/internal/core"
)

// ObjectInfo are the model_info fields of the object-style endpoints (videos, OCR, fine-tuning): LiteLLM's
// USD price names, used when stllm's own fields (video_cost_per_second, video_cost_per_video) are empty.
type ObjectInfo struct {
	OutputCostPerVideoPerSecond float64 `yaml:"output_cost_per_video_per_second" json:"output_cost_per_video_per_second"`
	OutputCostPerVideo          float64 `yaml:"output_cost_per_video" json:"output_cost_per_video"`
}

func init() {
	// Modes that restrict a deployment to their own endpoint family (rule 3 of EndpointInfo).
	modeEndpoints[core.ModeVideo] = []string{"/v1/videos"}
	modeEndpoints[core.ModeOCR] = []string{"/v1/ocr"}
	modeEndpoints[core.ModeSearch] = []string{"/v1/search"}
	// The endpoints added to existing families: an audio deployment also translates, an image deployment also
	// serves variations.
	for _, m := range []string{core.ModeAudio, "audio_transcription"} {
		modeEndpoints[m] = append(modeEndpoints[m], "/v1/audio/translations")
	}
	for _, m := range []string{core.ModeImage, "image_generation"} {
		modeEndpoints[m] = append(modeEndpoints[m], "/v1/images/variations")
	}
}

// applyObjectInfo validates the video / OCR / training prices and folds LiteLLM's USD names into them.
func applyObjectInfo(d *core.Deployment, info ModelInfo) error {
	pr := &d.Pricing
	if pr.VideoPerSecond < 0 || pr.VideoPerVideo < 0 || pr.OCRPerPage < 0 || pr.TrainingPerMTok < 0 ||
		info.OutputCostPerVideoPerSecond < 0 || info.OutputCostPerVideo < 0 {
		return fmt.Errorf("视频 / OCR / 微调的单价不能为负数")
	}
	if len(pr.VideoPerSecondBySize) > 64 {
		return fmt.Errorf("video_cost_per_second_by_size 最多 64 项")
	}
	if len(pr.VideoPerSecondBySize) > 0 {
		norm := make(map[string]float64, len(pr.VideoPerSecondBySize))
		for k, v := range pr.VideoPerSecondBySize {
			key := strings.ToLower(strings.TrimSpace(k))
			if key == "" || v < 0 {
				return fmt.Errorf("video_cost_per_second_by_size: 无效的条目 %q", k)
			}
			norm[key] = v
		}
		pr.VideoPerSecondBySize = norm
	}
	if info.OutputCostPerVideoPerSecond > 0 || info.OutputCostPerVideo > 0 {
		// LiteLLM's names are USD prices: never mixed into a CNY price list.
		cur := strings.ToUpper(pr.Currency)
		unpriced := pr.InputPerMTok == 0 && pr.OutputPerMTok == 0 && pr.VideoPerSecond == 0 && pr.VideoPerVideo == 0 && pr.PerRequest == 0
		if cur != "USD" && !(cur == "" && unpriced) {
			return fmt.Errorf("output_cost_per_video_per_second / output_cost_per_video 以美元计, 不能与人民币价目混用; 请改用 video_cost_per_second / video_cost_per_video")
		}
		if pr.VideoPerSecond == 0 {
			pr.VideoPerSecond = info.OutputCostPerVideoPerSecond
		}
		if pr.VideoPerVideo == 0 {
			pr.VideoPerVideo = info.OutputCostPerVideo
		}
		pr.Currency = "USD"
	}
	return nil
}
