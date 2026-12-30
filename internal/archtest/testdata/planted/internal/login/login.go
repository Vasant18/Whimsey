package login

import "example.com/planted/internal/vault"

// The layers allow an edge package to import a state package.
var S = vault.Open()
