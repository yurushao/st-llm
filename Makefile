VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X stllm/internal/server.Version=$(VERSION)
export CGO_ENABLED=0

.PHONY: build test vet run release clean
build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/stllm ./cmd/stllm
	go build -trimpath -o bin/mockllm ./cmd/mockllm
test:
	go test ./... -count=1
vet:
	gofmt -l . && go vet ./...
run: build
	./bin/stllm --config config.yaml
# 交叉编译: x86_64 / ARM64 (鲲鹏、飞腾) / 龙芯 LoongArch
release:
	for t in linux/amd64 linux/arm64 linux/loong64 darwin/arm64 windows/amd64; do \
	  os=$${t%/*}; arch=$${t#*/}; ext=; [ $$os = windows ] && ext=.exe; \
	  GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o dist/stllm-$$os-$$arch$$ext ./cmd/stllm || exit 1; \
	done
clean:
	rm -rf bin dist
