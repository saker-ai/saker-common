package onboard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"time"
)

const maxResponse = 4 << 20

// Operator is used exclusively by the provisioning tool, never by an application.
type Operator struct{ Username, Password string }

// Options are deliberately opt-in for mutations. RepairProviderOrigin only
// permits the exact canonical origin field to change on an otherwise matching
// existing application.
type Options struct {
	Apply                bool
	RepairProviderOrigin bool
	HTTPClient           *http.Client // custom trusted transport (e.g. private fixture CA); no supplied cookies or redirects
}

type api struct {
	base string
	http *http.Client
}

func newAPI(base string, transport http.RoundTripper, authenticated bool) *api {
	if transport == nil {
		transport = http.DefaultTransport
	}
	h := &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("onboard: redirect rejected") }}
	if authenticated {
		h.Jar, _ = cookiejar.New(nil)
	}
	return &api{base, h}
}

func (a *api) call(ctx context.Context, route string, payload any, query url.Values) (json.RawMessage, error) {
	endpoint := a.base + "/api/" + route
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	var b io.Reader
	method := http.MethodGet
	if payload != nil {
		data, e := json.Marshal(payload)
		if e != nil {
			return nil, fmt.Errorf("onboard: %s encode failed", route)
		}
		b = bytes.NewReader(data)
		method = http.MethodPost
	}
	req, e := http.NewRequestWithContext(ctx, method, endpoint, b)
	if e != nil {
		return nil, fmt.Errorf("onboard: %s request invalid", route)
	}
	u, _ := url.Parse(a.base)
	req.Header.Set("Origin", u.Scheme+"://"+u.Host)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, e := a.http.Do(req)
	if e != nil {
		return nil, fmt.Errorf("onboard: %s request failed", route)
	}
	defer resp.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if e != nil || len(raw) > maxResponse || resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("onboard: %s HTTP response rejected", route)
	}
	var envelope struct {
		Status string          `json:"status"`
		Data   json.RawMessage `json:"data"`
	}
	if json.Unmarshal(raw, &envelope) != nil || envelope.Status != "ok" {
		return nil, fmt.Errorf("onboard: %s rejected", route)
	}
	// Do not return upstream messages, which may contain private credentials.
	return envelope.Data, nil
}
func (a *api) login(ctx context.Context, op Operator) error {
	if op.Username == "" || op.Password == "" {
		return errors.New("onboard: operator credentials required")
	}
	_, e := a.call(ctx, "login", map[string]any{"type": "login", "signinMethod": "Password", "organization": "built-in", "username": op.Username, "password": op.Password, "application": "app-built-in", "method": "signin", "language": "en"}, nil)
	return e
}
func (a *api) logout(ctx context.Context) error {
	_, e := a.call(ctx, "logout", map[string]any{}, nil)
	return e
}
func (a *api) get(ctx context.Context, name string) (map[string]any, error) {
	data, e := a.call(ctx, "get-application", nil, url.Values{"id": {"admin/" + name}})
	if e != nil {
		return nil, e
	}
	if len(data) == 0 {
		return nil, errors.New("onboard: missing application response")
	}
	var m map[string]any
	if json.Unmarshal(data, &m) != nil {
		return nil, errors.New("onboard: invalid application response")
	}
	return m, nil
}

// Check capability without an operator cookie before any registration write.
func (a *api) requireManagedRegistration(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.base+"/.well-known/openid-configuration", nil)
	if err != nil {
		return errors.New("onboard: invalid discovery URL")
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return errors.New("onboard: managed registration discovery failed")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	var m struct {
		Issuer    string `json:"issuer"`
		Supported bool   `json:"wardn_managed_web_registration"`
	}
	if err != nil || len(raw) > maxResponse || resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &m) != nil || m.Issuer != a.base || !m.Supported {
		return errors.New("onboard: server does not advertise managed web registration; upgrade Wardn before creating")
	}
	return nil
}
