// Package fixtures embeds the shared Wipe.me protocol test vectors, so that
// consumers can test against the set that matches their SDK version.
package fixtures

import "embed"

//go:generate node ../../scripts/sync-fixtures.mjs .

// FS holds the version 1 vectors, for example "v1/link-cases.json".
//
//go:embed v1
var FS embed.FS
