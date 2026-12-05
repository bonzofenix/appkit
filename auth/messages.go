package auth

// Messages is the text the auth handlers show. Any field left empty takes its
// DefaultMessages value.
type Messages struct {
	// Passkey ceremonies: the {"error": ...} the sign-in script shows.
	OwnerExists         string // a registration begun once the app has an owner
	OwnerExistsSignIn   string // a first registration that lost the race to another
	TokenCannotRegister string
	SignInAgain         string // adding a passkey after the session changed
	NotVerified         string // a registration the authenticator's answer failed
	NoPasskeyYet        string // sign-in before any passkey exists
	NotAccepted         string // a sign-in with an unknown or stale passkey
	ServerError         string // any 500 from a ceremony

	// The /tokens page's notices.
	TokenSaved      string
	TokenNeedsLabel string
	TokenGone       string
}

// DefaultMessages is plants' and gigs' ceremony text ("This app...") with
// booktracker's English /tokens notices.
func DefaultMessages() Messages {
	return Messages{
		OwnerExists:         "This app already has an owner. Reload the page to sign in.",
		OwnerExistsSignIn:   "This app already has an owner. Sign in instead.",
		TokenCannotRegister: "API tokens cannot register passkeys.",
		SignInAgain:         "Sign in again to add a passkey.",
		NotVerified:         "The passkey could not be verified. Try again.",
		NoPasskeyYet:        "No passkey is registered yet. Reload the page to create one.",
		NotAccepted: "That passkey was not accepted. If passkeys were reset " +
			"on the server, it no longer works: choose a newer one, and delete this one from your device.",
		ServerError:     "Something went wrong on the server. Try again.",
		TokenSaved:      "Saved.",
		TokenNeedsLabel: "A token needs a label, so you can tell it from the others later.",
		TokenGone:       "That token is not there any more.",
	}
}

// SpanishTokenMessages are plants' and gigs' /tokens notices. The ceremony
// errors stay in English there, as they are today.
func SpanishTokenMessages(m Messages) Messages {
	m.TokenSaved = "Guardado."
	m.TokenNeedsLabel = "El token necesita un nombre, para distinguirlo de los otros."
	m.TokenGone = "Ese token ya no está."
	return m
}

// LibraryMessages is booktracker's wording: "This library already has an owner".
func LibraryMessages(m Messages) Messages {
	m.OwnerExists = "This library already has an owner. Reload the page to sign in."
	m.OwnerExistsSignIn = "This library already has an owner. Sign in instead."
	return m
}

func (m Messages) withDefaults() Messages {
	d := DefaultMessages()
	fill := func(dst *string, def string) {
		if *dst == "" {
			*dst = def
		}
	}
	fill(&m.OwnerExists, d.OwnerExists)
	fill(&m.OwnerExistsSignIn, d.OwnerExistsSignIn)
	fill(&m.TokenCannotRegister, d.TokenCannotRegister)
	fill(&m.SignInAgain, d.SignInAgain)
	fill(&m.NotVerified, d.NotVerified)
	fill(&m.NoPasskeyYet, d.NoPasskeyYet)
	fill(&m.NotAccepted, d.NotAccepted)
	fill(&m.ServerError, d.ServerError)
	fill(&m.TokenSaved, d.TokenSaved)
	fill(&m.TokenNeedsLabel, d.TokenNeedsLabel)
	fill(&m.TokenGone, d.TokenGone)
	return m
}
