// Package vault keeps Whimsey's credentials sealed on disk. Each entry has its
// own data key; the data keys are wrapped by a key that is never stored beside
// them.
package vault

import "net/netip"

// Kind is what an entry holds and how it is used.
type Kind string

const (
	KindAPIKey       Kind = "api-key"
	KindAppKey       Kind = "app-key"
	KindOAuthRefresh Kind = "oauth-refresh"
	KindOAuthClient  Kind = "oauth-client"
	KindAWSAccessKey Kind = "aws-access-key"
	KindSigningKey   Kind = "signing-key"
	KindHeldKey      Kind = "held-key"
)

// Source is where the key encryption key comes from.
type Source string

const (
	SourcePassphrase Source = "passphrase"
	SourceShamir     Source = "shamir"
	SourceKeyFile    Source = "keyfile"
)

// KeyOptions choose the key source at init and rekey.
type KeyOptions struct {
	Source     Source
	Passphrase Hidden
	Shares     int
	Threshold  int
	KeyFile    string // made if it does not exist
}

// Credential is one decrypted entry. Only the fields of its kind are set, and
// its secrets read as nil once the use of it has ended.
type Credential struct {
	Name    string
	Kind    Kind
	Version int64

	// Where it may be sent. Both are authenticated with the secret.
	Origins      []string
	AllowPrivate []netip.Prefix

	Value         Secret // api-key
	PrivateKeyPEM Secret // app-key
	ClientID      string
	ClientSecret  Secret // oauth-refresh, oauth-client
	RefreshToken  Secret // oauth-refresh
	TokenURL      string
	RevokeURL     string
	Scopes        []string
	// Account is who consented to a refresh token, where a sign-in learned it.
	Account string
	// BodyFormat is how a refresh request is encoded: "form" or "json".
	BodyFormat string
	// ClientAuth is where client credentials go: "basic", as HTTP Basic, or
	// "body", as two form fields.
	ClientAuth string

	AccessKeyID     Secret // aws-access-key
	SecretAccessKey Secret // aws-access-key
}
