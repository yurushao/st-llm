// Command stllm runs the LLM gateway.
package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	_ "net/http/pprof" // registered on http.DefaultServeMux, which is only served when STLLM_PPROF is set
	"os"
	"os/signal"
	"syscall"
	"time"

	"stllm/internal/config"
	"stllm/internal/secure"
	"stllm/internal/server"
)

func main() {
	cfgPath := flag.String("config", envOr("STLLM_CONFIG", "config.yaml"), "配置文件路径")
	check := flag.Bool("check", false, "仅校验配置文件后退出")
	genKey := flag.Bool("gen-key", false, "生成一个随机密钥 (可用作 master_key / secret_key) 后退出")
	version := flag.Bool("version", false, "打印版本后退出")
	flag.Parse()

	switch {
	case *version:
		fmt.Println("stllm", server.Version)
		return
	case *genKey:
		fmt.Println(secure.GenerateKey())
		return
	case *check:
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "配置无效:", err)
			os.Exit(1)
		}
		if n := len(cfg.AutoRouters); n > 0 {
			fmt.Printf("配置有效: %d 个模型部署, %d 个自动路由\n", len(cfg.Deployments), n)
		} else {
			fmt.Printf("配置有效: %d 个模型部署\n", len(cfg.Deployments))
		}
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	app, err := server.New(ctx, *cfgPath)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "启动失败:", err)
		os.Exit(1)
	}

	// Optional profiling endpoint for performance diagnosis, e.g. STLLM_PPROF=127.0.0.1:6060 (never expose publicly).
	if addr := os.Getenv("STLLM_PPROF"); addr != "" {
		go func() { _ = http.ListenAndServe(addr, nil) }()
	}

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	errc := make(chan error, 1)
	go func() { errc <- app.Serve() }()

	for {
		select {
		case err := <-errc:
			if err != nil {
				fmt.Fprintln(os.Stderr, "服务异常退出:", err)
				_ = app.Shutdown(context.Background())
				os.Exit(1)
			}
			return
		case s := <-sig:
			if s == syscall.SIGHUP {
				rctx, rcancel := context.WithTimeout(context.Background(), 15*time.Second)
				if err := app.Reload(rctx); err != nil {
					fmt.Fprintln(os.Stderr, "重载配置失败 (继续使用旧配置):", err)
				}
				rcancel()
				continue
			}
			sctx, scancel := context.WithTimeout(context.Background(), app.ShutdownTimeout())
			err := app.Shutdown(sctx)
			scancel()
			if err != nil {
				fmt.Fprintln(os.Stderr, "优雅停机未完全完成:", err)
				os.Exit(1)
			}
			return
		}
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
