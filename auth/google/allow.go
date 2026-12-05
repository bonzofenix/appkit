package google

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// ErrNotAllowed reports an authenticated Google account that may not sign
// in. Its text is the apps' message.
var ErrNotAllowed = errors.New("this account is not allowed to sign in")

// PartnerLookup resolves an email address to a row of a partner roster
// (tangotracker's store.PartnerIDByEmail). It reports (0, nil) for an
// address on no row: a stranger at the sign-in page is not an error.
type PartnerLookup interface {
	PartnerIDByEmail(ctx context.Context, email string) (int64, error)
}

// Allow decides who may sign in, and with what reach. The zero Allow admits
// nobody: it fails closed.
//
//	gymtracker    Allow{Anyone: true}
//	phototracker  Allow{Emails: ParseList(ALLOWED_EMAILS)}
//	videotracker  Allow{Emails: []string{ADMIN_EMAIL}}
//	tangotracker  Allow{Emails: []string{ADMIN_EMAIL}, Partners: store}
//
// Emails and Domains are compared lowercased and trimmed, so casing or a
// stray space in the environment cannot lock anyone out. They are full
// reach; Partners are scoped (User.PartnerID). An address in Emails or
// Domains wins over a roster row, so the operator on their own roster is not
// demoted to a partner.
type Allow struct {
	// Anyone admits every Google account (gymtracker, whose admin pages
	// check ADMIN_EMAILS themselves).
	Anyone bool
	// Emails are the addresses with full reach.
	Emails []string
	// Domains admit every address at them ("example.com" or
	// "@example.com"), with full reach. Matched on the verified email.
	Domains []string
	// Partners admits roster addresses, scoped to their partner id. A
	// lookup that fails refuses the sign-in (an error, not ErrNotAllowed):
	// admitting someone unscoped during an outage could not be undone.
	Partners PartnerLookup
}

// ParseList splits a comma-separated list (ALLOWED_EMAILS) into its
// lowercased, trimmed, non-empty entries.
func ParseList(raw string) []string {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if e := normal(p); e != "" {
			out = append(out, e)
		}
	}
	return out
}

func normal(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// Authorize decides what email may reach: partner id 0 for full reach, the
// roster id for a partner, ErrNotAllowed for a stranger, or the lookup's
// error. tangotracker's and phototracker's token middlewares ask it again
// for the user behind an API token.
func (a Allow) Authorize(ctx context.Context, email string) (partnerID int64, err error) {
	if a.Anyone {
		return 0, nil
	}
	email = normal(email)
	if email == "" {
		return 0, ErrNotAllowed
	}
	for _, e := range a.Emails {
		if normal(e) == email {
			return 0, nil
		}
	}
	if at := strings.LastIndexByte(email, '@'); at >= 0 {
		for _, d := range a.Domains {
			if d = strings.TrimPrefix(normal(d), "@"); d != "" && email[at+1:] == d {
				return 0, nil
			}
		}
	}
	if a.Partners == nil {
		return 0, ErrNotAllowed
	}
	id, err := a.Partners.PartnerIDByEmail(ctx, email)
	if err != nil {
		return 0, fmt.Errorf("partner lookup for sign-in: %w", err)
	}
	if id == 0 {
		return 0, ErrNotAllowed
	}
	return id, nil
}

// Allowed reports whether email may sign in at all (phototracker's
// auth.Allowed). A failed partner lookup counts as no.
func (a Allow) Allowed(ctx context.Context, email string) bool {
	_, err := a.Authorize(ctx, email)
	return err == nil
}

func (a Allow) restricts() bool {
	return !a.Anyone
}
