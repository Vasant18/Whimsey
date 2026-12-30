package respond

import (
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/scan"
)

// Inspect searches an answer that is never shown, such as a guard's, for the
// secrets the vault holds. The answer is searched whole, with its content type.
func Inspect(a Answer, known *scan.Set) ([]Leak, error) {
	if known == nil {
		return nil, refusal(model.CodeInternal, "there is nothing to search the answer with")
	}
	r := &run{known: known}
	if a.Echoed {
		r.leak("", "echo")
	}
	_, err := r.find(string(a.Response.Body))
	if _, again := r.find(a.Response.ContentType); err == nil {
		err = again
	}
	if err != nil {
		return r.leaks, unreadable(err)
	}
	return r.leaks, nil
}
