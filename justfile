# Run Go unit tests with race detector
[group('test')]
test:
    go test -race ./...

# Run golangci-lint
[group('test')]
lint:
    golangci-lint run ./...

# Build static CLI binary
[group('build')]
build:
    CGO_ENABLED=0 go build -trimpath -o bin/tempophone-probe ./cmd/tempophone-probe
