// Package ui embeds the web interface into the binary.
package ui

import "embed"

//go:embed index.html app.css app.js inspect.js
var Files embed.FS
