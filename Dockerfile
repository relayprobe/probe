FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
ENV CGO_ENABLED=0
RUN go build -trimpath -ldflags="-s -w" -o /out/tempophone-probe ./cmd/tempophone-probe

FROM alpine:3.24
RUN apk add --no-cache ca-certificates
COPY --from=builder /out/tempophone-probe /usr/local/bin/tempophone-probe
ENTRYPOINT ["tempophone-probe"]
