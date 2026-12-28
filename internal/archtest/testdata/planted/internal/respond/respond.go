package respond

import (
	"example.com/planted/internal/shield"
	"net/http"
	"os"
)

var Use = shield.Use

var Args = os.Args

var H http.Header
