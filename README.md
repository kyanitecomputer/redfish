# Redfish

A Go library for building a [Redfish](https://www.dmtf.org/standards/redfish) service, the
HTTP API that servers offer for remote management. The resource types are generated from
DMTF's own schema. It has no dependencies and is small enough for a BMC:
[Cairn](https://github.com/kyanitecomputer/cairn) uses it.

> **Experimental.** Expect breaking changes.

## Try it

The example is a complete service with made-up data. It passes the DMTF Service Validator,
and the Interop Validator for OCP's Baseline Hardware Management profile.

```sh
go run ./examples/bmc
curl -u admin:admin http://localhost:8080/redfish/v1/Systems   # plain HTTP: keep it local
```

## Use it

You write a backend that returns your data, and register the resources you have. What you
don't register is not in the binary.

```go
mux := http.NewServeMux()
gen.RegisterMetadata(mux)
gen.RegisterODataService(mux)
gen.RegisterServiceRoot(mux, backend)
gen.RegisterComputerSystem(mux, backend)
gen.RegisterResetComputerSystem(mux, backend) // the Reset action
```

```sh
go get src.kyanite.computer/redfish
```

Accounts, sessions, tasks and firmware updates are ready-made on top of that, and each can
be replaced by your own. `$expand`, `$select` and the other query parameters are missing,
and so are message registries. [docs/status.md](docs/status.md) has the full list.

## Packages

- `internal/csdl`: CSDL/EDMX model, parser, and schema bundle resolution.
- `internal/gen`: resource resolution, `$metadata` construction, and Go source rendering.
- `cmd/redfishgen`: generator command.
- `odata`: hand-written JSON builder and OData payload helpers used by generated code.
- `server`: response, ETag, and error helpers used by generated handlers, and `BodyIdleTimeout`, an inactivity
  limit for request bodies such as update uploads.
- `gen`: generated models, marshalers, and `Register*` functions for the baseline BMC resource set.
- `auth`: accounts, sessions, authentication and authorization middleware, and the account and session services.
  TLS is left to the `http.Server`.
- `task`: runs long-running operations as Redfish tasks and serves the TaskService and task monitors.
- `update`: serves the UpdateService and firmware/software inventory on top of an update backend, or of
  several joined with `update.Join`.
- `update/rauc`: update backend for Linux systems updated with RAUC, using the `rauc` command line tool.
- `update/rsu`: update backend for Intel (Altera) RSU, using `rsu_client` from LIBRSU and an installer
  command that reports like `rauc install`.
- `examples/bmc`: minimal in-memory Redfish service built on `gen`.
- `schema/csdl`: vendored CSDL from DMTF DSP8010 (version in `schema/VERSION`).

## Develop

Go 1.27 or later is needed, for `encoding/json/jsontext`.

```sh
go test ./...
go generate ./gen                  # after changing gen/targets.txt
scripts/update-schema.sh 2026.2    # move to another DMTF release
scripts/setup-validators.sh        # once
scripts/validate.sh                # run the DMTF validators against the example
```

`REDFISH_URL=https://bmc scripts/validate.sh` tests a service that is already running; the
top of the script lists its options. Failures of the Protocol Validator must match
`scripts/protocol-baseline.txt`, the list of rules not met yet. If you fix one, remove its
line. The design is described in [docs/design.html](docs/design.html).

## Contributing

The [contributing guide](https://github.com/kyanitecomputer/.github/blob/main/CONTRIBUTING.md) applies to all Kyanite repositories.
Working with an LLM? [AGENTS.md](AGENTS.md) is written for it, and
[Using LLMs](https://github.com/kyanitecomputer/.github/blob/main/CONTRIBUTING.md#using-llms) has the
rules. Please report vulnerabilities [in private](https://github.com/kyanitecomputer/.github/blob/main/SECURITY.md).

## License

[Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
