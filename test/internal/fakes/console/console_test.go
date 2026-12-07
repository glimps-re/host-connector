package console

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The fake console refuses what strays from the SDK protocol and says so.
func TestFakeConsole_protocol(t *testing.T) {
	c := &Console{config: map[string]any{}}
	c.Server = httptest.NewServer(http.HandlerFunc(c.serve))
	t.Cleanup(c.Close)
	do := func(method, path, auth, body string) int {
		req, err := http.NewRequestWithContext(t.Context(), method, c.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode
	}
	good := "ApiKey " + APIKey
	if got := do(http.MethodPost, "/api/v1/connectors/register", good, "{}"); got != http.StatusOK {
		t.Errorf("register = %d, want 200", got)
	}
	for name, got := range map[string]int{
		"wrong method":  do(http.MethodGet, "/api/v1/connectors/register", good, ""),
		"no key":        do(http.MethodPost, "/api/v1/connectors/register", "", "{}"),
		"unknown route": do(http.MethodPost, "/api/v1/connectors/elsewhere", good, "{}"),
		"bad event":     do(http.MethodPost, "/api/v1/connectors/events", good, "{not json"),
	} {
		if got != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", name, got)
		}
	}
	if n := len(c.Errors()); n != 4 {
		t.Errorf("protocol errors = %d, want 4: %v", n, c.Errors())
	}
	id := c.Push(t, "stop", nil)
	if _, acked := c.Ack(id); acked {
		t.Error("a task nobody acknowledged is reported acknowledged")
	}
}

// A revoked or failing console answers every route with its status and the
// body of the connector manager, counts it, and serves again afterwards.
func TestFakeConsole_revokeAndFail(t *testing.T) {
	c := &Console{config: map[string]any{}}
	c.Server = httptest.NewServer(http.HandlerFunc(c.serve))
	t.Cleanup(c.Close)
	do := func(method, route string) (int, string) {
		req, err := http.NewRequestWithContext(t.Context(), method, c.URL+"/api/v1/connectors/"+route, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "ApiKey "+APIKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var body strings.Builder
		if _, err = io.Copy(&body, io.LimitReader(resp.Body, 1<<16)); err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, body.String()
	}
	routes := map[string]string{
		"register": http.MethodPost, "config": http.MethodGet, "tasks": http.MethodGet,
		"events": http.MethodPost, "metrics": http.MethodPost,
	}
	tests := []struct {
		name     string
		set      func()
		status   int
		wantBody string
	}{
		{name: "revoked", set: func() { c.Revoke(true) }, status: http.StatusUnauthorized, wantBody: `"code":2`},
		{name: "401 by FailWith", set: func() { c.FailWith(http.StatusUnauthorized) }, status: http.StatusUnauthorized, wantBody: `"code":2`},
		{name: "invalid key", set: func() { c.Refuse(InvalidKeyCode) }, status: http.StatusUnauthorized, wantBody: `"code":1`},
		{name: "unauthorized", set: func() { c.Refuse(UnauthorizedCode) }, status: http.StatusUnauthorized, wantBody: `"code":0`},
		{name: "server error", set: func() { c.FailWith(http.StatusInternalServerError) }, status: http.StatusInternalServerError, wantBody: `"code":0`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.set()
			refused, served := c.Refused(), c.TasksServed()
			for route, method := range routes {
				status, body := do(method, route)
				if status != tt.status || !strings.Contains(body, tt.wantBody) {
					t.Errorf("%s = %d %q, want %d with %q", route, status, body, tt.status, tt.wantBody)
				}
			}
			if got := c.Refused() - refused; got != int64(len(routes)) {
				t.Errorf("refused = %d, want %d", got, len(routes))
			}
			if c.TasksServed() != served {
				t.Error("a refused request for tasks is counted served")
			}
			c.Revoke(false)
			if status, _ := do(http.MethodGet, "tasks"); status != http.StatusOK {
				t.Errorf("tasks after the end of the failure = %d, want 200", status)
			}
			if c.TasksServed() != served+1 {
				t.Errorf("served = %d, want %d", c.TasksServed(), served+1)
			}
		})
	}
	if errs := c.Errors(); len(errs) != 0 {
		t.Errorf("protocol errors: %v", errs)
	}
}
