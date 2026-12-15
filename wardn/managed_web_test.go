package wardn

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestManagedWebPreflight(t *testing.T) {
	for _, mode := range []string{"managed", "legacy", "origin", "callback", "client", "organization", "missing-marker"} {
		t.Run(mode, func(t *testing.T) {
			var issuer string
			calls := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/identity/.well-known/app/openid-configuration":
					_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/login/oauth/authorize", "token_endpoint": issuer + "/api/login/oauth/access_token", "jwks_uri": issuer + "/.well-known/jwks", "id_token_signing_alg_values_supported": []string{"RS256"}, "wardn_managed_web_client": mode != "legacy"})
				case "/identity/api/get-app-login":
					calls++
					if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.URL.Query().Has("client_secret") {
						t.Error("credential sent to public endpoint")
					}
					q := r.URL.Query()
					if q.Get("clientId") != "app-client" || q.Get("redirectUri") != "https://app.example/callback" || q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 {
						t.Error("invalid preflight query")
					}
					if mode == "callback" {
						http.Error(w, "rejected", 400)
						return
					}
					data := map[string]any{"wardnManagedWeb": true, "clientId": "app-client", "organization": "saker", "forcedRedirectOrigin": issuer}
					switch mode {
					case "origin":
						data["forcedRedirectOrigin"] = issuer + "/cn"
					case "client":
						data["clientId"] = "other"
					case "organization":
						data["organization"] = "other"
					case "missing-marker":
						delete(data, "wardnManagedWeb")
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "data": data})
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			issuer = server.URL + "/identity"
			_, err := New(t.Context(), Config{Issuer: issuer, DiscoveryURL: issuer + "/.well-known/app/openid-configuration", ClientID: "app-client", ClientSecret: "private", RedirectURL: "https://app.example/callback", Region: "cn", HTTPClient: server.Client()})
			if mode == "managed" || mode == "legacy" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("invalid registration accepted")
			}
			if mode == "legacy" {
				if calls != 0 {
					t.Fatal("legacy performed new request")
				}
			} else if calls != 1 {
				t.Fatal("missing managed preflight")
			}
		})
	}
}
