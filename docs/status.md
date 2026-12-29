# What the library does today

The details behind the [README](../README.md). Planned work is in [ROADMAP.md](../ROADMAP.md).

## Works

- Parses the DMTF DSP8010 CSDL (OData EDMX) schema bundle and resolves versioned entity, complex, enum, and
  type-definition references.
- Generates Go source for an explicit list of resources only, plus the complex and enum types they transitively need.
- Emits models with explicit marshalers and body parsers that use neither `reflect` nor `encoding/json`. (`net/http`
  itself links `reflect`, and the `update/rauc` backend decodes the output of `rauc status` with `encoding/json`.)
- Emits one opt-in `Register*` function per resource, so anything a binary does not register is removed by the linker.
- Uses `net/http.ServeMux` method+pattern routing; no third-party router.
- Covers the OData surface a Redfish service needs:
  - trimmed `$metadata` (EDMX) for the generated types and the OData service document
  - `@odata.id`, `@odata.type` and `@odata.context`, and `ETag` headers
  - collections (`Members`, `Members@odata.count`), including AutoExpand collections
  - standard Redfish error bodies
  - excerpts: the copy of a sensor's values that a `Fan` or the `EnvironmentMetrics` hold
  - the values an action accepts (`@Redfish.AllowableValues`), given by the service
- Supports sparse `PATCH` on writable properties with `ETag`/`If-Match` checks, and bound actions such as
  `ComputerSystem.Reset` that complete synchronously or asynchronously as tasks.
- Lets providers return a `server.Error` to choose the HTTP status and base message of an error response.
- Authenticates requests with sessions (`X-Auth-Token`), HTTP Basic, or verified TLS client certificates, checks
  the privileges of the Administrator, Operator and ReadOnly roles, and serves the `AccountService` with accounts
  and roles and the `SessionService` with sessions. Passwords are stored as PBKDF2-HMAC-SHA256 hashes, or as those of the `Hasher` the service sets; failed logins
  lock the user name for a while, and at most two passwords, for logins or password changes, are hashed at a time.
  Changes sent by a browser from another origin are refused. A device that shares its accounts or sessions with other
  surfaces plugs in its own `AccountStore` and `SessionStore`.
- Serves the `UpdateService` with firmware and software inventory, `SimpleUpdate`, multipart HTTP push updates,
  and `Activate` on top of a pluggable, OS-independent update backend.
- Ships an in-memory example BMC, which requires a login (admin/admin, over plain HTTP: for local use only), that passes the DMTF Redfish Service
  Validator, with Basic and with session authentication, and the Interop Validator against the OCP Baseline Hardware
  Management profile v1.1.1.

## Missing

- `$expand`, `$select`, and other query parameters are not implemented.
- No `Allow` response header yet, so validators cannot test writable properties.
- Only the resources listed in `gen/targets.txt` are generated; other resources need to be added there and regenerated.
- Only a subset of the DSP8011 base messages is used, and message registries are not served.
- The example uses static fixtures. The RAUC and Intel RSU update backends drive the `rauc` and `rsu_client`
  command line tools and have been tested on one board only (an Agilex 7 SoM).
