package server

import (
	"fmt"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/redis/go-redis/v9"

	"stllm/internal/cache"
	"stllm/internal/config"
	"stllm/internal/core"
)

// extensions holds the state of the Responses API bridge and of the Files / Batches endpoints.
type extensions struct {
	redis redis.UniversalClient // set by New when the gateway already holds a redis connection

	// responses keeps bridged conversations and the response-id → deployment pinning of native ones.
	// Redis-backed whenever the gateway has redis (so previous_response_id works across replicas), else in-process.
	responses cache.Cache
	// objects is the durable ownership index of uploaded files and batches (tenant isolation), kept in the
	// gateway database so every replica shares it.
	objects objectStore
	dataDir string
	// jobs tracks the unfinished asynchronous objects (videos, fine-tuning jobs, runs) the gateway polls
	// itself; see objjobs.go.
	jobs objectJobs
}

const (
	respStoreEntries = 20000
	respStoreBytes   = 256 << 20
)

// dataDirOf returns the directory for gateway-owned durable files.
func dataDirOf(cfg *config.Config) string {
	if d := strings.TrimSpace(cfg.General.DataDir); d != "" {
		return d
	}
	if p, ok := strings.CutPrefix(cfg.General.DatabaseURL, "sqlite://"); ok && p != ":memory:" && p != "" {
		return filepath.Dir(p)
	}
	return "data"
}

func (a *App) initExtensions(cfg *config.Config) error {
	x := &a.ext
	if x.redis != nil {
		x.responses = cache.NewRedis(x.redis, "stllm:resp:", a.log)
	} else {
		x.responses = cache.NewMemory(respStoreEntries, respStoreBytes)
	}
	x.dataDir = dataDirOf(cfg)
	objs, err := newObjectStore(a.store, a.log)
	if err != nil {
		return fmt.Errorf("打开文件/批任务归属索引失败: %w", err)
	}
	x.objects = objs
	a.startObjectJobs(cfg)
	return nil
}

func (a *App) closeExtensions() {
	a.vs.closeAll()
	if a.ext.responses != nil {
		_ = a.ext.responses.Close()
	}
	if a.ext.objects != nil {
		_ = a.ext.objects.Close()
	}
}

// registerExtensions adds the Responses, Files and Batches routes (with and without the /v1 prefix).
func (a *App) registerExtensions(mux *routeMux) {
	route := func(method, path string, h http.HandlerFunc) {
		mux.HandleFunc(method+" /v1"+path, h)
		mux.HandleFunc(method+" "+path, h)
	}
	route("POST", "/responses", a.handleResponses)
	route("GET", "/responses/{id}", a.handleResponseResource("get"))
	route("DELETE", "/responses/{id}", a.handleResponseResource("delete"))
	route("POST", "/responses/{id}/cancel", a.handleResponseResource("cancel"))
	route("GET", "/responses/{id}/input_items", a.handleResponseResource("input_items"))

	route("POST", "/files", a.handleFileUpload)
	route("GET", "/files", a.handleObjectList(kindFile))
	route("GET", "/files/{id}", a.handleFileGet)
	route("DELETE", "/files/{id}", a.handleFileDelete)
	route("GET", "/files/{id}/content", a.handleFileContent)
	route("POST", "/batches", a.handleBatchCreate)
	route("GET", "/batches", a.handleObjectList(kindBatch))
	route("GET", "/batches/{id}", a.handleBatchGet)
	route("POST", "/batches/{id}/cancel", a.handleBatchCancel)
}

// findDeployment looks a deployment up by id across all model groups.
func (a *App) findDeployment(id string) *core.Deployment {
	if id == "" {
		return nil
	}
	for _, g := range a.router.Groups() {
		for _, d := range a.router.GroupDeployments(g) {
			if d.ID == id {
				return d
			}
		}
	}
	return nil
}

// resourceID validates an upstream object id taken from the URL path before it is used in an upstream path.
func resourceID(s string) (string, bool) {
	if len(s) == 0 || len(s) > 200 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == ':') {
			return "", false
		}
	}
	if strings.Contains(s, "..") {
		return "", false
	}
	return s, true
}
