package cli

import "github.com/glimps-re/host-connector/pkg/config"

const redactedValue = "[REDACTED]"

// redactedConfig returns a copy of c to log: Console.APIKey, GMalwareAPIToken
// and Quarantine.Password are replaced by redactedValue when set, and stay
// empty when unset. c is not modified.
func redactedConfig(c *config.Config) config.Config {
	out := *c
	out.Console.APIKey = redact(out.Console.APIKey)
	out.GMalwareAPIToken = redact(out.GMalwareAPIToken)
	out.Quarantine.Password = redact(out.Quarantine.Password)
	return out
}

func redact(secret string) string {
	if secret == "" {
		return ""
	}
	return redactedValue
}
