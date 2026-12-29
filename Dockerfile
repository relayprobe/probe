FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
ENV CGO_ENABLED=0
ARG VERSION=""
RUN go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/relayprobe ./cmd/relayprobe

FROM alpine:3.24
RUN apk add --no-cache ca-certificates
COPY --from=builder /out/relayprobe /usr/local/bin/relayprobe
ENTRYPOINT ["relayprobe"]
