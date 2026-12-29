// Package model holds the types every other package speaks: names and IDs, the
// effect of a call, the request a connector asks for, and the error codes.
package model

import (
	"crypto/rand"
	"encoding/hex"
	"regexp"
)

// ReservedConnection is the connection name of Whimsey's own tools.
const ReservedConnection = "whimsey"

// ExportTool is the one tool of the reserved connection.
const ExportTool = "vault_export"

const (
	callPrefix  = "call_"
	errorPrefix = "err_"
)

var (
	connectionName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	toolName       = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	credentialName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	planeName      = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	agentName      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`) // as AgentShield
	hexID          = regexp.MustCompile(`^[0-9a-f]{32}$`)
	callID         = regexp.MustCompile(`^call_[0-9a-f]{32}$`)
	version        = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

// ValidConnectionName reports whether an operator may give a connection this name.
func ValidConnectionName(s string) bool {
	return s != ReservedConnection && connectionName.MatchString(s)
}

func ValidToolName(s string) bool          { return toolName.MatchString(s) }
func ValidCredentialName(s string) bool    { return credentialName.MatchString(s) }
func ValidPlaneName(s string) bool         { return planeName.MatchString(s) }
func ValidAgentName(s string) bool         { return agentName.MatchString(s) }
func ValidConnectionVersion(s string) bool { return version.MatchString(s) }

// ValidHexID checks a vault or entry ID.
func ValidHexID(s string) bool { return hexID.MatchString(s) }

// ValidCallID must pass before a call ID is used in a file name.
func ValidCallID(s string) bool { return callID.MatchString(s) }

// NewHexID is 128 random bits in hex.
func NewHexID() string {
	var b [16]byte
	rand.Read(b[:]) // never fails: crypto/rand panics instead
	return hex.EncodeToString(b[:])
}

func NewCallID() string  { return callPrefix + NewHexID() }
func NewErrorID() string { return errorPrefix + NewHexID() }
