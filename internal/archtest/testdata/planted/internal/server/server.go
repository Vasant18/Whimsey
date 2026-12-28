package server

import (
	"net/http"
)

func use(r *http.Request) {
	http.DefaultClient.Do(r)
}
