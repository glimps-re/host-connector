package cli

import (
	"bytes"
	"io"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/pkg/config"
	"github.com/spf13/cobra"
)

var secretMarkers = []string{"password", "secret", "token", "key"}

func isSecretField(f reflect.StructField) bool {
	if f.Tag.Get("password") == "true" {
		return true
	}
	candidates := []string{f.Name, f.Tag.Get("json"), f.Tag.Get("yaml"), f.Tag.Get("mapstructure")}
	for _, c := range candidates {
		c = strings.ToLower(c)
		for _, m := range secretMarkers {
			if strings.Contains(c, m) {
				return true
			}
		}
	}
	return false
}

// fillSecrets sets a sentinel in each secret string field under v and returns
// the sentinels. It fails on a field kind it cannot inspect (map, interface,
// non-string slice or array): a secret held there would get no sentinel and
// the leak test would pass anyway. It also fails on any pointer: masking
// behind one on the shallow copy of redactedConfig would mutate the original
// configuration, which the DeepEqual check cannot see, so the copy must be
// deep first.
func fillSecrets(t *testing.T, v reflect.Value, path string) []string {
	t.Helper()
	var sentinels []string
	typ := v.Type()
	for i := range typ.NumField() {
		f := typ.Field(i)
		if !f.IsExported() {
			continue
		}
		fv := v.Field(i)
		p := path + "." + f.Name
		switch kind := f.Type.Kind(); {
		case kind == reflect.Struct:
			sentinels = append(sentinels, fillSecrets(t, fv, p)...)
		case kind == reflect.Pointer:
			t.Fatalf("field %s is a pointer: redactedConfig must deep-copy it before the guard can accept it", p)
		case kind == reflect.Map || kind == reflect.Interface,
			(kind == reflect.Slice || kind == reflect.Array) && f.Type.Elem().Kind() != reflect.String:
			t.Fatalf("field %s has type %s, which the walk does not inspect: extend the guard", p, f.Type)
		case isSecretField(f) && kind == reflect.String:
			s := "sentinel-" + p
			fv.SetString(s)
			sentinels = append(sentinels, s)
		case isSecretField(f) && kind != reflect.Func:
			t.Fatalf("secret field %s has type %s: redactedConfig only masks strings", p, f.Type)
		}
	}
	return sentinels
}

func loggedConfigs(t *testing.T, cfg *config.Config) map[string]string {
	t.Helper()
	outputs := map[string]string{}
	for name, newHandler := range map[string]func(*bytes.Buffer) slog.Handler{
		"json": func(b *bytes.Buffer) slog.Handler {
			return slog.NewJSONHandler(b, &slog.HandlerOptions{Level: slog.LevelDebug})
		},
		"text": func(b *bytes.Buffer) slog.Handler {
			return slog.NewTextHandler(b, &slog.HandlerOptions{Level: slog.LevelDebug})
		},
	} {
		var buf bytes.Buffer
		slog.New(newHandler(&buf)).Debug("config", slog.Any("config", redactedConfig(cfg)))
		outputs[name] = buf.String()
	}
	return outputs
}

func TestRedactedConfigHidesEverySecret(t *testing.T) {
	cfg := &config.Config{}
	sentinels := fillSecrets(t, reflect.ValueOf(cfg).Elem(), "Config")
	wantSentinels := []string{
		"sentinel-Config.Console.APIKey",
		"sentinel-Config.HostConfig.CommonConnectorConfig.GMalwareAPIToken",
		"sentinel-Config.HostConfig.Quarantine.Password",
	}
	slices.Sort(sentinels)
	if !slices.Equal(sentinels, wantSentinels) {
		t.Fatalf("secret fields found by reflection = %v, want %v", sentinels, wantSentinels)
	}
	cfg.Paths = []string{"/srv/known-path"}
	cfg.Console.URL = "https://console.known.example"
	want := *cfg

	for name, out := range loggedConfigs(t, cfg) {
		for _, s := range sentinels {
			if strings.Contains(out, s) {
				t.Errorf("%s output leaks %q: %s", name, s, out)
			}
		}
		for _, keep := range []string{redactedValue, "/srv/known-path", "console.known.example"} {
			if !strings.Contains(out, keep) {
				t.Errorf("%s output lacks %q: %s", name, keep, out)
			}
		}
	}

	if !reflect.DeepEqual(*cfg, want) {
		t.Error("redactedConfig modified the original configuration")
	}
}

func TestRedactedConfigKeepsUnsetSecretsEmpty(t *testing.T) {
	cfg := &config.Config{}
	cfg.Paths = []string{"/srv/known-path"}
	got := redactedConfig(cfg)
	if got.Console.APIKey != "" || got.GMalwareAPIToken != "" || got.Quarantine.Password != "" {
		t.Errorf("unset secrets must stay empty: %+v", got)
	}
	for name, out := range loggedConfigs(t, cfg) {
		if strings.Contains(out, redactedValue) {
			t.Errorf("%s output has %s for unset secrets: %s", name, redactedValue, out)
		}
	}
}

func TestRedactedConfigMasksSetSecrets(t *testing.T) {
	cfg := &config.Config{}
	cfg.Console.APIKey = "k"
	cfg.GMalwareAPIToken = "t"
	cfg.Quarantine.Password = "p"
	got := redactedConfig(cfg)
	for name, v := range map[string]string{"APIKey": got.Console.APIKey, "token": got.GMalwareAPIToken, "password": got.Quarantine.Password} {
		if v != redactedValue {
			t.Errorf("%s = %q, want %q", name, v, redactedValue)
		}
	}
	if cfg.Console.APIKey != "k" || cfg.GMalwareAPIToken != "t" || cfg.Quarantine.Password != "p" {
		t.Error("original modified")
	}
}

func TestRootCommandPrintsNoSecret(t *testing.T) {
	cfg := &config.Config{}
	sentinels := fillSecrets(t, reflect.ValueOf(cfg).Elem(), "Config")
	cfg.Paths = []string{"/srv/known-path"}

	saved := hostConfig
	hostConfig = cfg
	t.Cleanup(func() { hostConfig = saved })

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	if err := rootCmd.RunE(cmd, nil); err != nil {
		t.Fatalf("RunE: %v", err)
	}
	got := out.String()
	for _, s := range sentinels {
		if strings.Contains(got, s) {
			t.Errorf("stdout leaks %q", s)
		}
	}
	if !strings.Contains(got, redactedValue) || !strings.Contains(got, "/srv/known-path") {
		t.Errorf("stdout lacks the redacted configuration: %s", got)
	}
}
