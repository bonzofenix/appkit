package blob

import (
	"os"
	"strings"
)

// Config addresses one bucket. The variable names are the ones every app
// already reads (and Railway injects).
type Config struct {
	Bucket    string // BUCKET
	Endpoint  string // ENDPOINT, e.g. https://<account>.r2.cloudflarestorage.com
	Region    string // REGION, "auto" for R2
	AccessKey string // ACCESS_KEY_ID
	SecretKey string // SECRET_ACCESS_KEY
}

// Configured reports whether enough is set to talk to a bucket. Without it an
// app falls back to its local mode (Local, or serving from the vault).
func (c Config) Configured() bool {
	return c.Bucket != "" && c.AccessKey != "" && c.SecretKey != ""
}

// ConfigFromEnv reads BUCKET, ENDPOINT, REGION, ACCESS_KEY_ID and
// SECRET_ACCESS_KEY through get (os.Getenv, or LoadEnvFile's lookup). Each
// prefix is tried first, in order, then the plain name: 3d-models passes
// "R2_3D_" so it can share an environment with other apps.
func ConfigFromEnv(get func(string) string, prefixes ...string) Config {
	if get == nil {
		get = os.Getenv
	}
	pick := func(k string) string {
		for _, p := range prefixes {
			if v := get(p + k); v != "" {
				return v
			}
		}
		return get(k)
	}
	return Config{Bucket: pick("BUCKET"), Endpoint: pick("ENDPOINT"), Region: pick("REGION"),
		AccessKey: pick("ACCESS_KEY_ID"), SecretKey: pick("SECRET_ACCESS_KEY")}
}

// LoadEnvFile parses KEY=VALUE lines (a 0600 secrets file; "export " and
// quotes allowed, # comments skipped) into a lookup function.
func LoadEnvFile(path string) (func(string) string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	for _, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		ln = strings.TrimPrefix(ln, "export ")
		if i := strings.Index(ln, "="); i > 0 {
			m[strings.TrimSpace(ln[:i])] = strings.Trim(strings.TrimSpace(ln[i+1:]), `"'`)
		}
	}
	return func(k string) string { return m[k] }, nil
}
