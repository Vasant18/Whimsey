//go:build race

package respond

// The race detector makes every offset take minutes, and these tests share
// nothing that a sample would miss.
const sampled = 7
