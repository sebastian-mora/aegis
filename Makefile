# Variables
LAMBDA_DIR := ./cmd/lambda
CLI_ENTRY=./cmd/cli
CLI_OUTPUT=build/aegis
GOOS=linux
GOARCH=amd64
CLI_PLATFORMS := darwin-arm64 darwin-amd64 linux-arm64 linux-amd64

.PHONY: all build clean build-cli build-cli-release build-lambda deploy format

all: build

## Build CLI binary
build-cli:
	@echo "Building CLI..."
	go build -o $(CLI_OUTPUT) $(CLI_ENTRY)

## Build a CLI archive for each release platform (dist/aegis-<os>-<arch>.tar.gz)
build-cli-release: $(addprefix release-cli-,$(CLI_PLATFORMS))

release-cli-%:
	@mkdir -p build/$* dist
	@echo "Building CLI for $*..."
	GOOS=$(word 1,$(subst -, ,$*)) GOARCH=$(word 2,$(subst -, ,$*)) CGO_ENABLED=0 go build -trimpath -o build/$*/aegis $(CLI_ENTRY)
	tar -C build/$* -czf dist/aegis-$*.tar.gz aegis

## Build the Lambda binary (one binary backs both functions, see cmd/lambda/main.go)
build-lambda:
	@mkdir -p build dist
	@echo "Building Lambda..."
	GOOS=$(GOOS) GOARCH=$(GOARCH) CGO_ENABLED=0 go build -o build/bootstrap $(LAMBDA_DIR)
	zip -j dist/lambda.zip build/bootstrap

## Build everything (CLI + Lambda)
build: build-cli build-lambda

## Install CLI binary to ~/.local/bin
install-cli: build-cli
	@echo "Installing CLI to ~/.local/bin/aegis"
	cp $(CLI_OUTPUT) ~/.local/bin/aegis


## Run gofmt and go vet
format:
	@echo "Formatting and vetting Go Code..."
	go fmt ./...
	go vet ./...
	@ echo "Formatting Terraform..."
	cd terraform && terraform fmt
