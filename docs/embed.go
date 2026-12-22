// Package handbook contains the public, source-controlled Tunnelbun user guides.
package handbook

import "embed"

// Files is read-only documentation bundled at build time. It never contains
// installation state, credentials, user uploads or information from requests.
//
//go:embed *.md assets/screenshots/*.png
var Files embed.FS
