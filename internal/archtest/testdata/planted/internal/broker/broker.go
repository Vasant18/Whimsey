package broker

import (
	"example.com/planted/internal/vault"
	"net"
	"net/http"
	"time"
)

// An inferred type and a field name the secret without writing it.
var inferred = vault.Open()

func length() int {
	return len(vault.Get().Value)
}

func call() {
	http.Get("x")
	net.Listen("tcp", "x")
	time.Now()
}

var opener = vault.Open

var all = vault.All()

var tree = vault.Grow()
