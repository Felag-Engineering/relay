// Package apiclient is a typed Go client for the Control API, generated from
// docs/api/openapi.yaml (`make gen-apiclient`) and not committed. Only the
// generator config, this doc and a build-tagged conformance suite live here;
// nothing in the product imports the generated client.
//
// It is the published contract's conformance test: the spec's own gate
// (internal/controlplane/api/openapi_test.go) proves the document is valid and
// matches the route table, but only generating and compiling a client catches a
// spec a real generator cannot use, such as schema names colliding with
// oapi-codegen's `<OperationId>Response` types.
//
// `make apiclient-check` (run by CI and `make verify`) generates the client,
// compiles it and runs the suite, leaving the generated file for debugging.
// The suite sits behind the `apiclient` build tag, so without generation
// `go build ./...` and `go test ./...` see an empty package; `make
// gen-apiclient` deletes a stale file before regenerating.
package apiclient
