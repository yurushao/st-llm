package server

import (
	"fmt"
	"net/http"

	"stllm/internal/core"
)

// The "which model?" errors of every endpoint (JSON and multipart bodies, query parameters, vendor paths) are
// built here so they read the same everywhere. The Chinese text is for people; the parenthesized English part
// is what LiteLLM answers in the same situation, because SDK users and tests match on it.

// errMissingModel: the request names no model at all. 400, param "model".
func errMissingModel() *core.Error {
	e := core.ErrBadRequest("缺少必填参数 model (model is required; Invalid model name passed in model=None)")
	e.Param = "model"
	return e
}

// errUnknownModel: the named model resolves to no model group. 400 (not 404) like LiteLLM: SDKs surface it as a
// BadRequestError naming the model parameter.
func errUnknownModel(model string) *core.Error {
	m := truncate(model, 128)
	e := core.NewError(http.StatusBadRequest, core.CodeModelNotFound,
		fmt.Sprintf("模型 %s 不存在或未配置 (Invalid model name passed in model=%s)", m, m))
	e.Param = "model"
	return e
}
