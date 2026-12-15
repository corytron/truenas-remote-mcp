//go:build !race

package mcp

import "time"

const bigLogLines = 100000
const stallFor = 3 * time.Second
