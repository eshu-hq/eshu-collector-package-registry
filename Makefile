# Local parity for the CI lanes: `make ci` runs the lint, test, and race
# commands the workflow runs, including the coverage floor. SARIF upload
# stays in CI.
GOLANGCI_LINT := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.13.0
# Keep equal to coverage-floor in .github/workflows/ci.yml.
COVERAGE_FLOOR ?= 93.1

.PHONY: ci vet lint fmt tidy cap build test race

ci: vet lint fmt tidy cap build test race

vet:
	go vet ./...

lint:
	$(GOLANGCI_LINT) run ./...

fmt:
	test -z "$$($(GOLANGCI_LINT) fmt --diff ./... 2>/dev/null)"

tidy:
	go mod tidy -diff

cap:
	git ls-files '*.go' | xargs wc -l | grep -v ' total$$' | awk '$$1 > 500 {bad=1; print} END {exit bad}'

build:
	go build ./...

test:
	go test ./... -count=1

race:
	go test ./... -race -count=1 -covermode=atomic -coverprofile=coverage.out
	go tool cover -func=coverage.out | tail -n 5
	total=$$(go tool cover -func=coverage.out | awk '/^total:/ {gsub(/%/, "", $$3); print $$3}'); \
	echo "total=$${total}% floor=$(COVERAGE_FLOOR)%"; \
	awk -v t="$$total" -v f="$(COVERAGE_FLOOR)" 'BEGIN { if (t + 0 < f + 0) { print "FAIL: coverage below floor"; exit 1 } }'
