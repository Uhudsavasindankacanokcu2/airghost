# Contributing

`airghost` stays strictly zero-dependency (Go standard library only).

```sh
gofmt -w .
go vet ./...
go test -race ./...
go build -o airghost ./cmd/airghost && ./airghost test
```
