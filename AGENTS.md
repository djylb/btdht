# AGENTS.md

- Before you finish, `gofmt -l .` must print nothing, and `go vet ./...`,
  `go test -race ./...`, `GOARCH=386 go test ./...` and `golangci-lint run`
  must pass.
- Standard library only, also for tests.
- Tests never contact the real network. The swarm in `dht_test.go` stands for
  the DHT, and time is that of a synctest bubble.
- The client answers no queries. It never sends to private addresses, and
  every search has a bound on its packets: nodes are not trusted.
- The limits in `polite.go` hold for every path that sends. Do not add one that
  goes around `Client.ask`.
- Commit subjects are short, English and imperative.
- Never commit host names, IP addresses or credentials.
