//go:build unix

package chain

import (
	"crypto/ed25519"
	"slices"

	"github.com/Vasant18/whimsey/internal/vault"
)

// SignExport signs an export with the checkpoint key in use, so that an import
// can tell which vault made it. The key is returned for the operator to note.
func (c *Chain) SignExport(unsigned []byte) (signature []byte, public ed25519.PublicKey, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.room(); err != nil {
		return nil, nil, err
	}
	signature, err = c.use(vault.ExportSignedMessage(unsigned))
	if err != nil {
		return nil, nil, err
	}
	return signature, slices.Clone(c.key()), nil
}
