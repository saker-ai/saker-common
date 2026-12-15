package onboard

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"time"

	"github.com/saker-ai/saker-common/wardn"
	"golang.org/x/oauth2"
)

// Report contains only public configuration and check results. It never
// contains operator credentials, client secrets, tokens, state or cookies.
type Report struct {
	Application         string `json:"application"`
	Outcome             string `json:"outcome"`
	ProviderCallback    string `json:"provider_callback"`
	CallbacksChecked    int    `json:"callbacks_checked"`
	DiscoveryVerified   bool   `json:"discovery_verified"`
	PublicLoginVerified bool   `json:"public_login_verified"`
}
type Result struct {
	Report Report
	Config wardn.Config `json:"-"`
}

func str(m map[string]any, k string) string   { v, _ := m[k].(string); return v }
func boolean(m map[string]any, k string) bool { v, _ := m[k].(bool); return v }
func stringsField(m map[string]any, k string) []string {
	items, ok := m[k].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		v, ok := item.(string)
		if !ok {
			return nil
		}
		out = append(out, v)
	}
	return out
}
func providers(m map[string]any) ([]map[string]any, error) {
	items, ok := m["providers"].([]any)
	if !ok {
		return nil, errors.New("onboard: provider list missing")
	}
	out := make([]map[string]any, 0, len(items))
	seen := map[string]bool{}
	for _, raw := range items {
		p, ok := raw.(map[string]any)
		if !ok || !identifier.MatchString(str(p, "name")) || seen[str(p, "name")] {
			return nil, errors.New("onboard: invalid or duplicate provider")
		}
		seen[str(p, "name")] = true
		out = append(out, p)
	}
	return out, nil
}
func required(s Spec, m map[string]any) error {
	ps, e := providers(m)
	if e != nil {
		return e
	}
	for _, n := range s.RequiredProviders {
		if !slices.ContainsFunc(ps, func(p map[string]any) bool { return str(p, "name") == n && boolean(p, "canSignIn") }) {
			return fmt.Errorf("onboard: required provider %s is not enabled for sign-in", n)
		}
	}
	return nil
}

// The anonymous Wardn response masks non-public providers (such as email).
// Only explicitly public providers are inspected here; admin verification
// requires the full provider list.
func publicRequired(s Spec, m map[string]any) error {
	items, ok := m["providers"].([]any)
	if !ok {
		return errors.New("onboard: public provider list missing")
	}
	seen := map[string]bool{}
	active := map[string]bool{}
	for _, raw := range items {
		p, ok := raw.(map[string]any)
		if !ok {
			return errors.New("onboard: invalid public provider")
		}
		name := str(p, "name")
		if name == "" && !boolean(p, "canSignIn") {
			continue
		}
		if !identifier.MatchString(name) || seen[name] {
			return errors.New("onboard: invalid or duplicate public provider")
		}
		seen[name] = true
		active[name] = boolean(p, "canSignIn")
		// Known Wardn OAuth providers must also expose the expected type, not
		// just a similarly named sign-in button.
		expectedType := map[string]string{githubProvider: "GitHub", "provider-wardn-feishu": "Lark"}[name]
		if expectedType != "" && active[name] {
			nested, _ := p["provider"].(map[string]any)
			if str(nested, "type") != expectedType {
				return errors.New("onboard: public provider type differs")
			}
		}
	}
	for _, name := range s.RequiredPublicProviders {
		if !active[name] {
			return fmt.Errorf("onboard: public provider %s is not enabled", name)
		}
	}
	return nil
}
func privateApp(m map[string]any) bool {
	// Require explicit false, not missing values, for security-sensitive fields.
	for _, k := range []string{"isShared", "enableGuestSignin", "enableLinkWithEmail"} {
		v, ok := m[k].(bool)
		if !ok || v {
			return false
		}
	}
	return true
}
func templateValid(s Spec, t map[string]any) error {
	if t == nil || str(t, "owner") != "admin" || str(t, "name") != s.Template || str(t, "organization") != s.Organization || str(t, "cert") == "" || !privateApp(t) {
		return errors.New("onboard: template must be a private application in the same organization with a signing certificate")
	}
	if str(t, "forcedRedirectOrigin") != s.Issuer {
		return errors.New("onboard: template provider origin is not canonical")
	}
	return required(s, t)
}
func verifyApp(s Spec, m map[string]any, ignoreOrigin bool) error {
	if m == nil || str(m, "owner") != "admin" || str(m, "name") != s.Application || str(m, "organization") != s.Organization || str(m, "clientId") != s.ClientID || !privateApp(m) || str(m, "cert") == "" {
		return errors.New("onboard: existing application identity or security settings differ")
	}
	if !sameSet(stringsField(m, "redirectUris"), s.RedirectURIs) {
		return errors.New("onboard: existing application callback list differs")
	}
	if !sameSet(stringsField(m, "grantTypes"), s.GrantTypes) {
		return errors.New("onboard: existing grant types differ")
	}
	h, ok := exactHTTPS(str(m, "homepageUrl"))
	w, _ := url.Parse(s.HomepageURL)
	if !ok || h.Host != w.Host {
		return errors.New("onboard: existing application homepage origin differs")
	}
	if !ignoreOrigin && str(m, "forcedRedirectOrigin") != s.Issuer {
		return errors.New("onboard: provider callback origin differs; explicit repair required")
	}
	secret := str(m, "clientSecret")
	if len(secret) < 16 || secret == "***" {
		return errors.New("onboard: privileged application credential unavailable")
	}
	return required(s, m)
}

func clone(s Spec, t map[string]any, secret string) (map[string]any, error) {
	home, _ := url.Parse(s.HomepageURL)
	callback, _ := url.Parse(s.RedirectURL)
	if home.Host != callback.Host {
		return nil, errors.New("onboard: new application homepage and callback origins must match")
	}
	if e := templateValid(s, t); e != nil {
		return nil, e
	}
	m := map[string]any{}
	// Copy only sign-in policy, not template identity, credentials, redirect,
	// execution/workload enrollment, custom HTML or business authorization.
	for _, k := range []string{"cert", "tokenFormat", "tokenSigningMethod", "tokenFields", "tokenAttributes", "tokenGroupFormat", "expireInHours", "cookieExpireInHours", "scopes", "enablePassword", "enableSignUp", "disableSelfSignup", "enableSigninSession", "enableAutoSignin", "enableCodeSignin", "signinMethods", "signupItems", "signinItems", "failedSigninLimit", "failedSigninFrozenTime", "codeResendTimeout", "enableWebAuthn"} {
		if v, ok := t[k]; ok {
			m[k] = v
		}
	}
	ps, e := providers(t)
	if e != nil {
		return nil, e
	}
	out := make([]map[string]any, 0, len(ps))
	for _, p := range ps {
		item := map[string]any{}
		for _, k := range []string{"owner", "name", "rule", "canSignIn", "canSignUp", "canUnlink", "bindingRule", "countryCodes", "prompted", "signupGroup"} {
			if v, ok := p[k]; ok {
				item[k] = v
			}
		}
		out = append(out, item)
	}
	m["providers"] = out
	for k, v := range map[string]any{"owner": "admin", "name": s.Application, "organization": s.Organization, "displayName": s.DisplayName, "title": s.DisplayName, "homepageUrl": s.HomepageURL, "clientId": s.ClientID, "clientSecret": secret, "redirectUris": s.RedirectURIs, "grantTypes": s.GrantTypes, "forcedRedirectOrigin": s.Issuer, "isShared": false, "enableGuestSignin": false, "enableLinkWithEmail": false} {
		m[k] = v
	}
	return m, nil
}
func randomSecret() (string, error) {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		return "", errors.New("onboard: random generation failed")
	}
	return hex.EncodeToString(b), nil
}

// Run checks an existing application or creates it from an explicitly selected
// template. The only repair supported is an empty or regional provider origin.
// All other drift is rejected; uncertain writes are never automatically retried.
func Run(ctx context.Context, spec Spec, op Operator, options Options) (result Result, err error) {
	s, e := spec.Normalize()
	if e != nil {
		return result, e
	}
	if options.RepairProviderOrigin && !options.Apply {
		return result, errors.New("onboard: repair requires apply")
	}
	var transport http.RoundTripper
	if options.HTTPClient != nil {
		transport = options.HTTPClient.Transport
	}
	a := newAPI(s.Issuer, transport, true)
	if e = a.login(ctx, op); e != nil {
		return result, e
	}
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if x := a.logout(c); x != nil && err == nil {
			err = x
		}
	}()
	result.Report = Report{Application: s.Application, Outcome: "checked", ProviderCallback: s.Issuer + "/callback"}
	m, e := a.get(ctx, s.Application)
	if e != nil {
		return result, e
	}
	if m == nil {
		if options.RepairProviderOrigin {
			return result, errors.New("onboard: cannot repair a missing application")
		}
		if !options.Apply {
			return result, errors.New("onboard: application missing; use apply to create")
		}
		if s.Template == s.Application {
			return result, errors.New("onboard: cannot create from itself")
		}
		t, e := a.get(ctx, s.Template)
		if e != nil {
			return result, e
		}
		secret, e := randomSecret()
		if e != nil {
			return result, e
		}
		input, e := clone(s, t, secret)
		if e != nil {
			return result, e
		}
		if str(t, "clientSecret") == secret || str(t, "clientId") == s.ClientID {
			return result, errors.New("onboard: template credential reuse rejected")
		}
		if _, e = a.call(ctx, "add-application", input, nil); e != nil {
			return result, e
		}
		result.Report.Outcome = "created"
		m, e = a.get(ctx, s.Application)
		if e != nil {
			return result, e
		}
		if str(m, "clientSecret") != secret {
			return result, errors.New("onboard: created application readback differs")
		}
	} else if str(m, "forcedRedirectOrigin") != s.Issuer && options.RepairProviderOrigin {
		if e = verifyApp(s, m, true); e != nil {
			return result, e
		}
		bad := str(m, "forcedRedirectOrigin")
		u, _ := url.Parse(s.Issuer)
		site := u.Scheme + "://" + u.Host
		if bad != "" && bad != site+"/cn/identity" && bad != site+"/global/identity" {
			return result, errors.New("onboard: unexpected provider origin; manual review required")
		}
		baseline := m
		// Keep the application identity and credentials exactly as returned;
		// omit nested provider data and request a single-column update.
		patch := map[string]any{}
		for k, v := range m {
			patch[k] = v
		}
		ps, _ := providers(m)
		copied := make([]map[string]any, 0, len(ps))
		for _, p := range ps {
			c := map[string]any{}
			for k, v := range p {
				if k != "provider" {
					c[k] = v
				}
			}
			copied = append(copied, c)
		}
		patch["providers"] = copied
		patch["forcedRedirectOrigin"] = s.Issuer
		q := url.Values{"id": {"admin/" + s.Application}, "columns": {"forcedRedirectOrigin"}}
		if _, e = a.call(ctx, "update-application", patch, q); e != nil {
			return result, e
		}
		result.Report.Outcome = "repaired"
		m, e = a.get(ctx, s.Application)
		if e != nil {
			return result, e
		}
		if m == nil {
			return result, errors.New("onboard: updated application missing")
		}
		// Verify readback of every other field, including independent credentials.
		for k, v := range baseline {
			if k != "forcedRedirectOrigin" && !reflect.DeepEqual(v, m[k]) {
				return result, errors.New("onboard: unrelated application field changed")
			}
		}
		for k := range m {
			if _, ok := baseline[k]; !ok && k != "forcedRedirectOrigin" {
				return result, errors.New("onboard: unrelated application field appeared")
			}
		}
	}
	if e = verifyApp(s, m, false); e != nil {
		return result, e
	}
	cfg := s.config(str(m, "clientSecret"))
	cfg.HTTPClient = options.HTTPClient
	if e = preflight(ctx, s, cfg, &result.Report); e != nil {
		return result, e
	}
	cfg.HTTPClient = nil
	result.Config = cfg
	return result, nil
}

// CheckRuntime performs anonymous preflight using an application's existing
// runtime configuration, without an operator session or modifying Wardn.
// OAuth user consent and actual callback code exchange remain separate tests.
func CheckRuntime(ctx context.Context, spec Spec, cfg wardn.Config) (Report, error) {
	s, e := spec.Normalize()
	r := Report{Application: s.Application, Outcome: "checked", ProviderCallback: s.Issuer + "/callback"}
	if e != nil {
		return r, e
	}
	want := s.config(cfg.ClientSecret)
	if cfg.Issuer != want.Issuer || cfg.DiscoveryURL != want.DiscoveryURL || cfg.ClientID != want.ClientID || cfg.RedirectURL != want.RedirectURL || cfg.Organization != want.Organization || cfg.Region != want.Region || cfg.AllowInsecureLoopback || cfg.NativeRedirectScheme != "" || len(cfg.ClientSecret) < 16 || cfg.ClientSecret == "***" {
		return r, errors.New("onboard: runtime configuration differs from spec")
	}
	e = preflight(ctx, s, cfg, &r)
	return r, e
}
func preflight(ctx context.Context, s Spec, cfg wardn.Config, r *Report) error {
	var transport http.RoundTripper
	if cfg.HTTPClient != nil {
		transport = cfg.HTTPClient.Transport
	}
	public := newAPI(s.regionalBase(), transport, false)
	for _, cb := range s.RedirectURIs {
		c := cfg
		c.RedirectURL = cb
		client, e := wardn.New(ctx, c)
		if e != nil {
			return errors.New("onboard: discovery verification failed")
		}
		state, e := randomSecret()
		if e != nil {
			return e
		}
		nonce, e := randomSecret()
		if e != nil {
			return e
		}
		target, e := client.AuthorizationURL(wardn.AuthorizationRequest{State: state, Nonce: nonce, Verifier: oauth2.GenerateVerifier()})
		if e != nil {
			return errors.New("onboard: authorization URL invalid")
		}
		u, e := url.Parse(target)
		if e != nil {
			return errors.New("onboard: authorization URL invalid")
		}
		q := u.Query()
		args := url.Values{"clientId": {q.Get("client_id")}, "responseType": {q.Get("response_type")}, "redirectUri": {q.Get("redirect_uri")}, "type": {"code"}, "scope": {q.Get("scope")}, "state": {q.Get("state")}, "nonce": {q.Get("nonce")}, "code_challenge": {q.Get("code_challenge")}, "code_challenge_method": {q.Get("code_challenge_method")}}
		data, e := public.call(ctx, "get-app-login", nil, args)
		if e != nil {
			return e
		}
		var m map[string]any
		if json.Unmarshal(data, &m) != nil || str(m, "name") != s.Application || str(m, "organization") != s.Organization || str(m, "clientId") != s.ClientID || str(m, "forcedRedirectOrigin") != s.Issuer {
			return errors.New("onboard: anonymous login page has inconsistent application/provider callback")
		}
		if e = publicRequired(s, m); e != nil {
			return e
		}
		r.CallbacksChecked++
	}
	r.DiscoveryVerified = true
	r.PublicLoginVerified = true
	return nil
}
