.PHONY: test vet fmt cover

test:
	go test ./...

vet:
	go vet ./...
	@test -z "$$(gofmt -l .)" || { echo "not gofmt'd:"; gofmt -l .; exit 1; }

fmt:
	gofmt -w .

cover:
	go test -coverprofile=coverage.out ./... && go tool cover -func=coverage.out | tail -1
