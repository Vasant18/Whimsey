package connector

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/whimsey/internal/model"
)

const (
	defaultRecipients = 5
	mostRecipients    = 100
	anyDomain         = "*"
)

// No quotes, comments, routes or literals, and no "%" or "!", which some
// mailers read as another destination.
var (
	localPart   = regexp.MustCompile(`^[A-Za-z0-9_+-]+(\.[A-Za-z0-9_+-]+)*$`)
	domainLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

var errAddress = errors.New("not one address of the form local@domain in ASCII")

// Domain reads a domain name and returns it in lower case. A name that is not
// ASCII is written in its punycode form.
func Domain(s string) (string, bool) {
	// Matched before it is lower-cased: some other letters lower-case into ASCII.
	labels := strings.Split(s, ".")
	if len(s) > 253 || len(labels) < 2 || slices.ContainsFunc(labels, func(l string) bool { return !domainLabel.MatchString(l) }) {
		return "", false
	}
	// A last label of digits alone is an IP address.
	if strings.IndexFunc(labels[len(labels)-1], func(r rune) bool { return r < '0' || r > '9' }) < 0 {
		return "", false
	}
	return strings.ToLower(s), true
}

// Address reads one email address and returns it with its domain in lower
// case. There is no other way to write what it accepts.
func Address(s string) (string, error) {
	local, domain, found := strings.Cut(s, "@")
	if !found || len(s) > 254 || len(local) > 64 || !localPart.MatchString(local) {
		return "", errAddress
	}
	domain, ok := Domain(domain)
	if !ok {
		return "", errAddress
	}
	return local + "@" + domain, nil
}

// Recipients are who a connection may send to. Domains match exactly and
// addresses without regard to case.
type Recipients struct {
	every                        bool
	domains, addresses, internal []string
	max                          int
}

// RecipientsOf reads the recipient bounds, and refuses bounds that allow nobody
// or could mean more than they say.
func RecipientsOf(b Bounds) (Recipients, error) {
	r := Recipients{max: defaultRecipients}
	if b.MaxRecipients != nil {
		if r.max = *b.MaxRecipients; r.max < 1 || r.max > mostRecipients {
			return Recipients{}, fmt.Errorf("max_recipients is from 1 to %d", mostRecipients)
		}
	}
	list := func(name string, in []string, read func(string) (string, bool)) ([]string, error) {
		var out []string
		for _, s := range in {
			v, ok := read(s)
			if !ok {
				return nil, fmt.Errorf("%s: %q cannot be used", name, s)
			}
			if slices.Contains(out, v) {
				return nil, fmt.Errorf("%s lists %q twice", name, s)
			}
			out = append(out, v)
		}
		return out, nil
	}
	to := b.SendToDomains
	if len(to) == 1 && to[0] == anyDomain {
		r.every, to = true, nil
	}
	var err error
	if r.domains, err = list("send_to_domains", to, Domain); err != nil {
		return Recipients{}, err
	}
	if r.addresses, err = list("send_to_addresses", b.SendToAddresses, func(s string) (string, bool) {
		a, err := Address(s)
		return strings.ToLower(a), err == nil
	}); err != nil {
		return Recipients{}, err
	}
	if r.internal, err = list("internal_domains", b.InternalDomains, Domain); err != nil {
		return Recipients{}, err
	}
	if !r.every && len(r.domains) == 0 && len(r.addresses) == 0 {
		return Recipients{}, errors.New("there is no recipient bound: send_to_domains or send_to_addresses must list someone, " +
			`and "*" is written out for everyone`)
	}
	return r, nil
}

func domainPart(address string) string {
	_, domain, _ := strings.Cut(address, "@")
	return strings.ToLower(domain)
}

// Allowed reports whether an address that Address returned may be sent to.
func (r Recipients) Allowed(address string) bool {
	return r.every || slices.Contains(r.domains, domainPart(address)) ||
		slices.Contains(r.addresses, strings.ToLower(address))
}

// Internal reports whether an address is in an internal domain.
func (r Recipients) Internal(address string) bool {
	return slices.Contains(r.internal, domainPart(address))
}

// Check holds all the lists of one message together to the bounds: each
// address readable and allowed, none twice, someone at all and no more than the
// limit. names are the fields, for a refusal. external counts those outside the
// internal domains.
func (r Recipients) Check(names []string, lists [][]string) (out [][]string, external int, err error) {
	seen := []string{}
	for i, list := range lists {
		checked := []string{}
		for n, s := range list {
			field := names[i] + "." + strconv.Itoa(n)
			address, err := Address(s)
			if err != nil {
				return nil, 0, refused(field, "not one address of the form local@domain in ASCII, with no name, quotes or list")
			}
			if !r.Allowed(address) {
				return nil, 0, refused(field, "the address is not allowed for this connection")
			}
			if slices.Contains(seen, strings.ToLower(address)) {
				return nil, 0, refused(field, "the address is listed twice")
			}
			if seen = append(seen, strings.ToLower(address)); len(seen) > r.max {
				return nil, 0, refused(names[i], "more than "+strconv.Itoa(r.max)+" recipients in all")
			}
			if !r.Internal(address) {
				external++
			}
			checked = append(checked, address)
		}
		out = append(out, checked)
	}
	if len(seen) == 0 {
		return nil, 0, refused(names[0], "there is no recipient")
	}
	return out, external, nil
}

func refused(field, message string) error {
	return &model.Error{Code: model.CodeBoundViolation, Field: field, Message: message}
}
