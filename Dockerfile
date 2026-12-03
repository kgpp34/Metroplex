FROM golang:1.24.4-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends clang llvm ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS=linux
ARG TARGETARCH
RUN bash scripts/build-bpf.sh /out/bpf && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -o /out/metroplex ./cmd/metroplex

FROM debian:bookworm-slim
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/metroplex /usr/local/bin/metroplex
COPY --from=build /out/bpf /usr/local/bin/bpf
USER 0
EXPOSE 9436
ENTRYPOINT ["/usr/local/bin/metroplex"]
CMD ["agent", "--listen=0.0.0.0:9436"]
