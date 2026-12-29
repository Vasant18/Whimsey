package fakegithub

import "net/http"

// Serving is what a fake does.
func Serve(h http.Handler) error { return http.ListenAndServe("127.0.0.1:0", h) }
