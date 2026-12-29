// Package policy holds the starting AgentShield policy that Whimsey ships.
package policy

import _ "embed"

// Shipped is whimsey.toml, for veilctl to load.
//
//go:embed whimsey.toml
var Shipped string
