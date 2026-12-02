# Testing redfish

This document describes how tests in redfish are written and run. Tests use
only the standard library `testing` and `net/http/httptest` packages; the
DMTF validators check the example service from outside.

## Running the checks

CI runs the following. Run them before opening a pull request:

```sh
gofmt -l .
go fix -diff ./...           # must print nothing
go vet ./...
GOARCH=386 go vet ./...
GOARCH=arm GOARM=5 go vet ./...
GOOS=darwin GOARCH=arm64 go vet ./...
go generate ./gen            # must leave git diff empty
go test -race -shuffle=on ./...
GOARCH=386 go test -shuffle=on ./...
```

All but the darwin vet and the generated code come from the Go workflow of
[kyanitecomputer/.github](https://github.com/kyanitecomputer/.github), which
also runs golangci-lint with the shared `golangci.yml` and commentcheck.

The module needs Go 1.27. Inside a Go workspace whose other modules need
another Go version, set `GOWORK=off`.

CI also runs the DMTF validators against `examples/bmc`:

```sh
scripts/setup-validators.sh  # once, and after changing scripts/validators.txt
scripts/validate.sh
```

The Service and Interop Validators must pass. The Protocol Validator's failing
assertions must be exactly those in `scripts/protocol-baseline.txt`: a change
that makes one pass removes its line, and a new failure is fixed, not added.

## Where a test belongs

Test a behaviour at the lowest layer that shows it.

| Layer | What is tested | Examples |
|---|---|---|
| Encoding | JSON and XML writing of one value | `odata` |
| Schema | CSDL parsing, type resolution, naming | `internal/csdl`, `internal/gen/resolve_test.go` |
| Generator | Rendered source for small hand-written schemas | `internal/gen/generate_test.go` |
| Generated code | Body parsers and handlers of the vendored schema | `gen/parse_test.go`, `gen/register_test.go` |
| Protocol | Status, headers and error body of one request | `server`, `auth`, `task`, `update` with `httptest` |
| Service | Several packages behind one mux | `examples/bmc`, then the validators |

Add a test to the existing test file of its package and topic, next to the
tests it relates to. Do not create a file per test or per bug. A change to
the generator is tested in `internal/gen` and, where it changes what `gen`
serves, in `gen` too.

## Shape of a test

Prefer one table-driven test per behaviour over many similar test functions.
Each row states the request and what the specification prescribes for it:
the status code, the headers that matter and the message ID of an error.

```go
for _, tt := range []struct {
	method, uri, body string
	status            int
	messageID         string // "" for a success
}{ ... } {
	...
}
```

Before adding a test function, check whether the case is a new row of an
existing table.

## Regression tests

- A bug fix comes with a regression test that fails without the fix and
  passes with it. Check both.
- Keep fixes small: one bug, the smallest change that fixes it and one test.
- Assert what DSP0266, the schema or the API documentation prescribes, not
  incidental details of the current implementation. Cite the clause in the
  test's comment when it is not obvious.
- Fix a bug found by a test, a validator or a new CI environment right away.
  Do not keep failing tests around for later.

## Changing existing tests

When rewriting existing tests, for example into a table, show that the new
tests catch what the old ones caught before deleting them: introduce the bug
each old test guards against and check that a new test fails too. When a fix
changes what an existing test expects, say why in the commit message.

## Time and concurrency

A test's result does not depend on the wall clock.

- Code that expires things takes its clock as configuration, as `auth` does
  for sessions and lockouts; tests pass a fake clock and advance it.
- A test that waits for a background task polls the condition it needs, with
  a deadline that only guards against a hang and does not decide the result.
- A test must give the same result under `-shuffle=on`, `-race` and any
  `-count`, and with several test processes at once: write files under
  `t.TempDir()`, never into the source tree, and listen on `httptest`
  servers, not fixed ports.

## Recurring bug classes

- **Shared state across requests.** Handlers run concurrently. A provider
  that returns its own stored value lets the handler and another request
  race on it; return copies, and run new request paths under `-race`.
- **Stale authorization.** A change authorized with an account that changed
  in the meantime. Check the principal under the same lock as the change.
- **Error paths of bodies.** Oversized, truncated, trailing and wrongly
  typed bodies, and readers that stop early. Each gets a status and a
  message, not a hang or a 500.
- **Generated names.** Two schema types with one Go name, or a name that
  changes with a schema release. Regenerate and read the diff of
  identifiers when the schema moves.
