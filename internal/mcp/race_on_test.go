//go:build race

package mcp

// bigLogLines is the size of the large log test: smaller under the race
// detector, which slows the consumer far below the fake's speed.
const bigLogLines = 20000
