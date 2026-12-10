# syntax=docker/dockerfile:1
# 构建: docker build -t stllm:latest .
# 国内网络可加: --build-arg GOPROXY=https://goproxy.cn,direct
FROM golang:1.27-alpine AS build
ARG GOPROXY=https://proxy.golang.org,direct
ARG VERSION=dev
ENV GOPROXY=${GOPROXY} CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -trimpath -ldflags "-s -w -X stllm/internal/server.Version=${VERSION}" -o /out/stllm ./cmd/stllm

FROM alpine:3.22
RUN apk add --no-cache ca-certificates tzdata && adduser -D -u 10001 stllm && mkdir -p /app/data && chown -R stllm /app
WORKDIR /app
COPY --from=build /out/stllm /usr/local/bin/stllm
USER stllm
EXPOSE 4000
VOLUME /app/data
HEALTHCHECK --interval=15s --timeout=3s --retries=3 CMD wget -qO- http://127.0.0.1:4000/health/liveliness || exit 1
ENTRYPOINT ["stllm"]
CMD ["--config", "/app/config.yaml"]
