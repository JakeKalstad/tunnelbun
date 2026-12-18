// Package buildinfo provides a common release and source identity for both executables.
package buildinfo

const Version = "0.23.0-rc.5"

// Revision is injected by Make. Direct go builds deliberately identify themselves as unstamped.
var Revision = "unstamped"

func String() string { return Version + " (" + Revision + ")" }
