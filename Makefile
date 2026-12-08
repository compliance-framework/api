# The help target prints out all targets with their descriptions organized
# beneath their categories. The categories are represented by '##@' and the
# target descriptions by '##'. The awk commands is responsible for reading the
# entire set of makefiles included in this invocation, looking for lines of the
# file as xyz: ## something, and then pretty-format the target and help. Then,
# if there's a line with ##@ something, that gets pretty-printed as a category.
# More info on the usage of ANSI catalog characters for terminal formatting:
# https://en.wikipedia.org/wiki/ANSI_escape_code#SGR_parameters
# More info on the awk command:
# http://linuxcommand.org/lc3_adv_awk.php

## HELP
help: ## Display this concise help, ie only the porcelain target.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-25s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

help-all: ## Display all help items, ie including plumbing targets.
	@awk 'BEGIN {FS = ":.*#"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?#/ { printf "  \033[36m%-25s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

# Image URL to use all building/pushing image targets
IMG ?= controller:latest
# ENVTEST_K8S_VERSION refers to the version of kubebuilder assets to be downloaded by envtest binary.
ENVTEST_K8S_VERSION = 1.26.1
# Default Test Path for a single integration test. Defaults to root
TEST_PATH ?= ./...
# Number of times to run integration tests (set >1 to hunt flakes)
INTEGRATION_RUNS ?= 1
# Optional value for go test -parallel, e.g. `make test parallel=2`
parallel ?=
GO_TEST_PARALLEL_FLAG := $(if $(parallel),-parallel=$(parallel),)

BLUE         := $(shell printf "\033[34m")
YELLOW       := $(shell printf "\033[33m")
RED          := $(shell printf "\033[31m")
GREEN        := $(shell printf "\033[32m")
CNone        := $(shell printf "\033[0m")

INFO    = echo ${TIME} ${BLUE}[ .. ]${CNone}
WARN    = echo ${TIME} ${YELLOW}[WARN]${CNone}
ERR     = echo ${TIME} ${RED}[FAIL]${CNone}
OK      = echo ${TIME} ${GREEN}[ OK ]${CNone}
FAIL    = (echo ${TIME} ${RED}[FAIL]${CNone} && false)


# Get the currently used golang install path (in GOPATH/bin, unless GOBIN is set)
ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

# Setting SHELL to bash allows bash commands to be executed by recipes.
# Options are set to exit when a recipe line exits non-zero or a piped command fails.
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

.PHONY: help

.PHONY: all
all: build

##@ Test
.PHONY: test
test: ## Run tests
	@if ! go test $(GO_TEST_PARALLEL_FLAG) ./... -coverprofile cover.out -v; then \
		$(WARN) "Tests failed"; \
		exit 1; \
	fi ; \
	$(OK) Tests passed

.PHONY:   test-integration
test-integration:  ## Run integration tests (set INTEGRATION_RUNS>1 for flakiness detection)
	@failed_tests=""; \
	any_failure=0; \
	temp_output=$$(mktemp); \
	trap 'rm -f "$$temp_output"' EXIT; \
	for run in $$(seq 1 $(INTEGRATION_RUNS)); do \
		$(INFO) "Integration run $$run/$(INTEGRATION_RUNS)"; \
		coverprofile_flag=""; \
		if [ "$$run" -eq "$(INTEGRATION_RUNS)" ]; then \
			coverprofile_flag="-coverprofile cover.out"; \
		fi; \
		if ! go test $(GO_TEST_PARALLEL_FLAG) $(TEST_PATH) -count=1 $$coverprofile_flag -v --tags integration 2>&1 | tee "$$temp_output"; then \
			$(WARN) "Tests failed on run $$run"; \
			any_failure=1; \
			run_failed_tests=$$(grep "^--- FAIL:" "$$temp_output" | sed 's/^--- FAIL: //'); \
			if [ -n "$$run_failed_tests" ]; then \
				if [ -n "$$failed_tests" ]; then \
					failed_tests="$$failed_tests$$run_failed_tests\n"; \
				else \
					failed_tests="$$run_failed_tests\n"; \
				fi; \
			fi; \
		fi ; \
	done ; \
	if [ -n "$$failed_tests" ] || [ "$$any_failure" -ne 0 ]; then \
		echo ""; \
		echo "${RED}=== FAILED TESTS SUMMARY ===${CNone}"; \
		echo -ne "$$failed_tests" | sort | uniq; \
		echo "${RED}============================${CNone}"; \
		echo ""; \
		$(WARN) "Integration tests completed with failures"; \
		exit 1; \
	else \
		$(OK) Tests passed; \
	fi


.PHONY: check-32bit
check-32bit: ## Vet the public packages (pkg/, sdk/) for 32-bit targets: the agent and plugins import them and release for 386 and arm
	@GOOS=linux GOARCH=386 go vet ./pkg/... ./sdk/...
	@$(OK) public packages build on 32-bit

.PHONY: test-integration-single
test-integration-single: ## Run a single integration test. Requires TEST_PATH and TEST_NAME to be set.
ifndef TEST_NAME
	@$(ERR) "TEST_NAME is not set. Please set it to the name of the test function."
	@exit 1
endif
	@$(INFO) "Running integration test: $(TEST_NAME) in path: $(TEST_PATH)"

	@if ! go test $(GO_TEST_PARALLEL_FLAG) $(TEST_PATH) -coverprofile cover.out -v --tags integration --run $(TEST_NAME); then \
		$(WARN) "Tests failed"; \
		exit 1; \
	fi ; \
	$(OK) Tests passed

.PHONY: bench-evidence-ingest
bench-evidence-ingest: ## Time POST /evidence against POST /evidence/batches on a resource-limited Postgres (CCF_BENCH_* knobs, see docs/evidence-batches.md)
	CCF_BENCH_EVIDENCE_INGEST=1 go test -tags integration -count=1 -timeout 60m -run TestEvidenceIngestBenchmark -v ./internal/bench/

.PHONY: lint.check
lint.check: ## Check install of golanci-lint
	@if ! golangci-lint --version 2>&1 >> /dev/null; then \
		echo -e "\033[0;33mgolangci-lint is not installed: run \`\033[0;32mmake lint.install\033[0m\033[0;33m\` or install it from https://golangci-lint.run\033[0m"; \
		exit 1; \
	fi

.PHONY: lint.install
lint.install: ## Install golangci-lint to the go bin dir
		@$(INFO) "Installing golangci-lint"; \
		curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/main/install.sh | sh -s -- -b $(GOBIN) v2.15.0

.PHONY: lint
lint: lint.check ## Run golangci-lint
	@if ! golangci-lint run; then \
		$(WARN) "golangci-lint found issues with your code. Please check and fix them before committing."; \
		exit 1; \
	fi ; \
	$(OK) No linting issues found

##@ Run
.PHONY: reviewable
reviewable: swag lint test-integration # Ensure a PR is ready for review.
	@go mod tidy

.PHONY: check-diff
check-diff: swag # Ensure branch is clean.
	@test -z "$$(git status --porcelain)" || (echo "$$(git status --porcelain)" && $(FAIL))
	@$(OK) branch is clean

.PHONY: build
build: ## Build the service in Docker Compose
	@docker compose -f docker-compose.yml build api

.PHONY: dev
up: ## Run the service in Docker Compose
	@docker compose -f docker-compose.yml up -d

.PHONY: dev.stop
down: ## Stop the service running in Docker Compose
	@docker compose -f docker-compose.yml down

swag: ## swag setup and lint
	@go tool swag init --parseDependency --parseInternal
	@go tool swag fmt

.PHONY: generate-keys
generate-keys:
	@$(INFO) "Generating keys for the service"
	@go run main.go bootstrap --private-key private_key.pem --public-key public_key.pem --force
	@$(OK) keys generated

tag:   ## Build and tag a production-based image of the service
	@docker build -t ghcr.io/compliance-framework/api:latest_local .
