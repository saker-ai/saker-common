package onboard

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/saker-ai/saker-common/wardn"
)

type fixture struct {
	rejectManaged                   bool
	t                               *testing.T
	mu                              sync.Mutex
	server                          *httptest.Server
	issuer                          string
	apps                            map[string]map[string]any
	writes, logins, logouts, public int
	rejectPublic, redirectAdmin     bool
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{t: t, apps: map[string]map[string]any{}}
	f.server = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	f.issuer = f.server.URL + "/identity"
	f.apps["peek"] = map[string]any{"owner": "admin", "name": "peek", "organization": "saker", "cert": "signing", "clientId": "peek-client", "clientSecret": "template-secret-not-for-copy", "forcedRedirectOrigin": f.issuer, "homepageUrl": "https://peek.example/", "redirectUris": []any{"https://peek.example/callback"}, "grantTypes": []any{"authorization_code"}, "isShared": false, "enableGuestSignin": false, "enableLinkWithEmail": false, "enableExecution": true, "executionProfile": "never-copy", "providers": []any{map[string]any{"name": githubProvider, "owner": "admin", "canSignIn": true, "canSignUp": true, "provider": map[string]any{"clientSecret": "provider-secret-not-for-copy"}}, map[string]any{"name": "provider-wardn-resend", "owner": "admin", "canSignIn": true}}}
	t.Cleanup(f.server.Close)
	return f
}
func (f *fixture) spec() Spec {
	return Spec{Issuer: f.issuer, Region: "cn", Application: "kao", Template: "peek", Organization: "saker", ClientID: "wardn-kao", HomepageURL: "https://kao.example/", RedirectURL: "https://kao.example/auth/callback", RedirectURIs: []string{"https://kao.example/auth/callback", "https://kao.example/cn/auth/callback"}, RequiredProviders: []string{githubProvider, "provider-wardn-resend"}}
}
func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "data": v})
}
func (f *fixture) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := r.URL.Path
	q := r.URL.Query()
	if strings.Contains(p, "/.well-known/") {
		if p == "/identity/.well-known/openid-configuration" {
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": f.issuer, "wardn_managed_web_registration": !f.rejectManaged})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": f.issuer, "authorization_endpoint": f.server.URL + "/cn/identity/login/oauth/authorize", "token_endpoint": f.server.URL + "/cn/identity/api/login/oauth/access_token", "jwks_uri": f.server.URL + "/cn/identity/.well-known/jwks", "id_token_signing_alg_values_supported": []string{"RS256"}})
		return
	}
	if p == "/cn/identity/api/get-app-login" {
		f.public++
		if r.Header.Get("Cookie") != "" {
			f.t.Error("admin cookie leaked to public preflight")
		}
		if f.rejectPublic {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "error", "msg": "private fake secret"})
			return
		}
		m := f.apps["kao"]
		if m == nil || q.Get("clientId") != "wardn-kao" || q.Get("type") != "code" || q.Get("responseType") != "code" || q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 || len(q.Get("state")) != 64 || len(q.Get("nonce")) != 64 || !strings.Contains(q.Get("scope"), "openid") {
			f.t.Error("invalid public OAuth request")
			http.Error(w, "invalid", 400)
			return
		}
		found := false
		for _, v := range stringsField(m, "redirectUris") {
			if v == q.Get("redirectUri") {
				found = true
			}
		}
		if !found {
			http.Error(w, "invalid", 400)
			return
		}
		public := map[string]any{}
		for k, v := range m {
			if k != "clientSecret" {
				public[k] = v
			}
		}
		ps, _ := providers(m)
		items := make([]map[string]any, 0, len(ps))
		for _, p := range ps {
			if str(p, "name") == "provider-wardn-resend" {
				items = append(items, map[string]any{"name": "", "canSignIn": false})
				continue
			}
			item := map[string]any{}
			for k, v := range p {
				if k != "provider" {
					item[k] = v
				}
			}
			if str(p, "name") == githubProvider {
				item["provider"] = map[string]any{"name": githubProvider, "type": "GitHub"}
			}
			items = append(items, item)
		}
		public["providers"] = items
		reply(w, public)
		return
	}
	if !strings.HasPrefix(p, "/identity/api/") {
		http.NotFound(w, r)
		return
	}
	if p == "/identity/api/login" {
		f.logins++
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		if m["username"] != "admin" || m["password"] != "operator-secret" {
			f.t.Error("wrong operator credentials")
			http.Error(w, "invalid", 403)
			return
		}
		if f.redirectAdmin {
			http.Redirect(w, r, "https://untrusted.example/receive", 302)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "admin", Value: "private-cookie", Path: "/", Secure: true})
		reply(w, true)
		return
	}
	if c, e := r.Cookie("admin"); e != nil || c.Value != "private-cookie" {
		http.Error(w, "forbidden", 403)
		return
	}
	switch p {
	case "/identity/api/logout":
		f.logouts++
		reply(w, true)
	case "/identity/api/get-application":
		reply(w, f.apps[strings.TrimPrefix(q.Get("id"), "admin/")])
	case "/identity/api/add-application":
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		if f.apps[str(m, "name")] != nil {
			http.Error(w, "exists", 409)
			return
		}
		if _, ok := m["enableExecution"]; ok {
			f.t.Error("execution enrollment copied")
		}
		if _, ok := m["executionProfile"]; ok {
			f.t.Error("execution profile copied")
		}
		if _, ok := m["clientSecret"]; ok {
			f.t.Error("client supplied credential")
		}
		if _, ok := m["providers"]; ok {
			f.t.Error("client supplied provider policy")
		}
		if !boolean(m, "wardnManagedWeb") {
			f.t.Error("missing managed registration flag")
		}
		m["clientSecret"] = strings.Repeat("a", 64)
		m["cert"] = "cert-built-in"
		m["forcedRedirectOrigin"] = f.issuer
		m["isShared"] = false
		m["enableGuestSignin"] = false
		m["enableLinkWithEmail"] = false
		m["providers"] = []any{map[string]any{"name": githubProvider, "owner": "admin", "canSignIn": true}, map[string]any{"name": "provider-wardn-resend", "owner": "admin", "canSignIn": true}}

		f.writes++
		f.apps[str(m, "name")] = m
		reply(w, true)
	case "/identity/api/update-application":
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		if q.Get("id") != "admin/kao" || q.Get("columns") != "forcedRedirectOrigin" {
			f.t.Error("unexpected write scope")
			http.Error(w, "invalid", 400)
			return
		}
		f.writes++
		f.apps["kao"]["forcedRedirectOrigin"] = m["forcedRedirectOrigin"]
		reply(w, true)
	default:
		http.NotFound(w, r)
	}
}
func (f *fixture) run(t *testing.T, opt Options) (Result, error) {
	opt.HTTPClient = f.server.Client()
	return Run(t.Context(), f.spec(), Operator{Username: "admin", Password: "operator-secret"}, opt)
}
func (f *fixture) mutate(fn func(map[string]any)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f.apps["kao"])
}
func (f *fixture) stats() (int, int, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.writes, f.logins, f.logouts, f.public
}
func TestCreateIdempotentAndRepair(t *testing.T) {
	f := newFixture(t)
	if _, e := f.run(t, Options{}); e == nil {
		t.Fatal("missing app check passed")
	}
	if w, _, _, _ := f.stats(); w != 0 {
		t.Fatal("read only check wrote")
	}
	r, e := f.run(t, Options{Apply: true})
	if e != nil {
		t.Fatal(e)
	}
	if r.Report.Outcome != "created" || r.Report.CallbacksChecked != 2 || !r.Report.DiscoveryVerified || !r.Report.PublicLoginVerified || len(r.Config.ClientSecret) != 64 || r.Report.ProviderCallback != f.issuer+"/callback" {
		t.Fatal(r.Report)
	}
	report, _ := json.Marshal(r)
	if strings.Contains(string(report), r.Config.ClientSecret) || strings.Contains(string(report), "operator-secret") {
		t.Fatal("secret in report")
	}
	again, e := f.run(t, Options{Apply: true})
	if e != nil || again.Report.Outcome != "checked" || again.Config.ClientSecret != r.Config.ClientSecret {
		t.Fatal("idempotent", e)
	}
	if w, _, _, _ := f.stats(); w != 1 {
		t.Fatal("repeated apply mutated app")
	}
	f.mutate(func(m map[string]any) { m["forcedRedirectOrigin"] = f.server.URL + "/cn/identity" })
	if _, e = f.run(t, Options{}); e == nil {
		t.Fatal("regional callback allowed")
	}
	repaired, e := f.run(t, Options{Apply: true, RepairProviderOrigin: true})
	if e != nil || repaired.Report.Outcome != "repaired" || repaired.Config.ClientSecret != r.Config.ClientSecret {
		t.Fatal("repair", e)
	}
	if w, l, o, p := f.stats(); w != 2 || l != o || p != 6 {
		t.Fatalf("writes/logins/logouts/public %d %d %d %d", w, l, o, p)
	}
	f.mu.Lock()
	before := f.apps["peek"]["forcedRedirectOrigin"]
	f.mu.Unlock()
	if before != f.issuer {
		t.Fatal("template changed")
	}
}
func TestRejectDriftAndOldServer(t *testing.T) {
	f := newFixture(t)
	f.rejectManaged = true
	if _, e := f.run(t, Options{Apply: true}); e == nil {
		t.Fatal("legacy server accepted")
	}
	if w, _, _, _ := f.stats(); w != 0 {
		t.Fatal("legacy server write")
	}
	f.rejectManaged = false
	f.apps["peek"]["forcedRedirectOrigin"] = "" // irrelevant: no application template is read
	if _, e := f.run(t, Options{Apply: true}); e != nil {
		t.Fatal(e)
	}

	f.mutate(func(m map[string]any) {
		m["forcedRedirectOrigin"] = ""
		m["redirectUris"] = []any{"https://other.example/callback"}
	})
	if _, e := f.run(t, Options{Apply: true, RepairProviderOrigin: true}); e == nil {
		t.Fatal("repaired other drift")
	}
	if w, _, _, _ := f.stats(); w != 1 {
		t.Fatal("unexpected writes")
	}
	f.mutate(func(m map[string]any) {
		m["redirectUris"] = []any{"https://kao.example/auth/callback", "https://kao.example/cn/auth/callback"}
		m["forcedRedirectOrigin"] = "https://evil.example/identity"
	})
	if _, e := f.run(t, Options{Apply: true, RepairProviderOrigin: true}); e == nil {
		t.Fatal("unknown provider origin was repaired")
	}
}
func TestRuntimePreflightNoAdminAndRejectsPublicDrift(t *testing.T) {
	f := newFixture(t)
	r, e := f.run(t, Options{Apply: true})
	if e != nil {
		t.Fatal(e)
	}
	cfg := r.Config
	cfg.HTTPClient = f.server.Client()
	if res, e := CheckRuntime(t.Context(), f.spec(), cfg); e != nil || res.CallbacksChecked != 2 {
		t.Fatal(res, e)
	}
	w, l, o, p := f.stats()
	if w != 1 || l != 1 || o != 1 || p != 4 {
		t.Fatal("anonymous check used admin")
	}
	bad := cfg
	bad.DiscoveryURL = "https://evil.example/discovery"
	if _, e := CheckRuntime(t.Context(), f.spec(), bad); e == nil {
		t.Fatal("runtime discovery mismatch")
	}
	f.mutate(func(m map[string]any) { m["forcedRedirectOrigin"] = "" })
	if _, e := CheckRuntime(t.Context(), f.spec(), cfg); e == nil {
		t.Fatal("anonymous callback drift not detected")
	}
	f.mutate(func(m map[string]any) {
		m["forcedRedirectOrigin"] = f.issuer
		m["providers"] = []any{map[string]any{"name": githubProvider, "canSignIn": false}}
	})
	if _, e := CheckRuntime(t.Context(), f.spec(), cfg); e == nil {
		t.Fatal("disabled provider not detected")
	}
}
func TestRejectRedirectAndInvalidSpec(t *testing.T) {
	f := newFixture(t)
	f.redirectAdmin = true
	if _, e := f.run(t, Options{Apply: true}); e == nil {
		t.Fatal("redirect accepted")
	}
	for _, modify := range []func(*Spec){
		func(s *Spec) { s.Issuer = f.server.URL + "/cn/identity" },
		func(s *Spec) {
			s.RedirectURIs = append(s.RedirectURIs, "https://evil.example/callback")
		},
		func(s *Spec) {
			s.RedirectURIs = []string{"https://kao.example/callback?x=1"}
			s.RedirectURL = s.RedirectURIs[0]
		},
		func(s *Spec) { s.GrantTypes = []string{"authorization_code", "implicit"} },
		func(s *Spec) { s.RequiredProviders = []string{"../github"} },
	} {
		s := f.spec()
		modify(&s)
		if _, e := Run(context.Background(), s, Operator{"admin", "operator-secret"}, Options{Apply: true, HTTPClient: f.server.Client()}); e == nil {
			t.Fatal("invalid spec allowed")
		}
	}
	if w, l, _, _ := f.stats(); w != 0 || l != 1 {
		t.Fatal("invalid spec contacted upstream")
	}
}
func TestRuntimeConfigPortable(t *testing.T) {
	s, e := newFixture(t).spec().Normalize()
	if e != nil {
		t.Fatal(e)
	}
	cfg := s.config("long-fixture-secret-123456")
	if !reflect.DeepEqual(cfg, wardn.Config{Issuer: s.Issuer, DiscoveryURL: s.regionalBase() + "/.well-known/kao/openid-configuration", ClientID: s.ClientID, ClientSecret: "long-fixture-secret-123456", RedirectURL: s.RedirectURL, Organization: s.Organization, Region: s.Region}) {
		t.Fatal("config mismatch")
	}
}
