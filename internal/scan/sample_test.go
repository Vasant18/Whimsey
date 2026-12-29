//go:build race

package scan

// The race detector makes every place take minutes, and these tests share
// nothing that a sample would miss.
const sampled = 7
