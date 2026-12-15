// Package onboard provides operator-side registration for browser applications.
// It is separate from the runtime client: administrative credentials are never
// required by a downstream service.
package onboard

import (
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/saker-ai/saker-common/wardn"
)

const githubProvider = "provider-wardn-github"

var identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// Spec contains only public registration settings. RedirectURL is the primary
// runtime callback and must occur exactly in RedirectURIs. Browser HTTPS
// clients are supported; native and loopback clients need separate provisioning.
type Spec struct {
	Issuer                  string   `json:"issuer"`
	Region                  string   `json:"region"`
	Application             string   `json:"application"`
	Template                string   `json:"template,omitempty"` // Deprecated: server selects the registration policy.
	Organization            string   `json:"organization"`
	ClientID                string   `json:"client_id"`
	HomepageURL             string   `json:"homepage_url"`
	RedirectURL             string   `json:"redirect_url"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	RequiredProviders       []string `json:"required_providers,omitempty"`
	RequiredPublicProviders []string `json:"required_public_providers,omitempty"`
	DisplayName             string   `json:"display_name,omitempty"`
}

func exactHTTPS(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	return u, err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.RawPath == "" && !strings.ContainsAny(u.Path, "\\") && !strings.Contains(u.Path, "//") && !strings.Contains(u.Path, "/../") && !strings.HasSuffix(u.Path, "/..") && !strings.Contains(u.Path, "/./") && !strings.HasSuffix(u.Path, "/.")
}
func uniqueNames(v []string) bool {
	if len(v) == 0 || len(v) > 32 {
		return false
	}
	seen := map[string]bool{}
	for _, n := range v {
		if !identifier.MatchString(n) || seen[n] {
			return false
		}
		seen[n] = true
	}
	return true
}
func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}

// Normalize validates the spec before any network operation.
func (s Spec) Normalize() (Spec, error) {
	if s.Organization == "" {
		s.Organization = "saker"
	}
	if s.Region == "" {
		s.Region = "cn"
	}
	if len(s.GrantTypes) == 0 {
		s.GrantTypes = []string{"authorization_code"}
	}
	if len(s.RequiredProviders) == 0 {
		s.RequiredProviders = []string{githubProvider}
	}
	if len(s.RequiredPublicProviders) == 0 {
		s.RequiredPublicProviders = []string{githubProvider}
	}
	if s.DisplayName == "" {
		s.DisplayName = s.Application
	}
	issuer, ok := exactHTTPS(s.Issuer)
	if !ok || issuer.Path != "/identity" || (s.Region != "cn" && s.Region != "global") {
		return s, errors.New("onboard: canonical HTTPS issuer and cn/global region required")
	}
	for _, v := range []string{s.Application, s.Organization, s.ClientID} {
		if !identifier.MatchString(v) {
			return s, errors.New("onboard: invalid application/organization/client ID")
		}
	}
	if len(s.DisplayName) > 100 || strings.ContainsAny(s.DisplayName, "\r\n\t") {
		return s, errors.New("onboard: invalid display name")
	}
	_, ok = exactHTTPS(s.HomepageURL)
	if !ok {
		return s, errors.New("onboard: HTTPS homepage required")
	}
	if len(s.RedirectURIs) == 0 || len(s.RedirectURIs) > 16 || !slices.Contains(s.RedirectURIs, s.RedirectURL) {
		return s, errors.New("onboard: primary callback must be in the exact callback list")
	}
	primary, valid := exactHTTPS(s.RedirectURL)
	if !valid {
		return s, errors.New("onboard: primary callback must be HTTPS")
	}
	seen := map[string]bool{}
	for _, r := range s.RedirectURIs {
		u, ok := exactHTTPS(r)
		if !ok || u.Host != primary.Host || u.Path == "" || u.Path == "/" || strings.Contains(u.Path, "*") || seen[r] {
			return s, errors.New("onboard: callback must be unique, exact HTTPS on application origin")
		}
		seen[r] = true
	}
	if !uniqueNames(s.GrantTypes) || !slices.Contains(s.GrantTypes, "authorization_code") {
		return s, errors.New("onboard: authorization_code grant required")
	}
	for _, g := range s.GrantTypes {
		if g != "authorization_code" && g != "refresh_token" {
			return s, errors.New("onboard: only browser authorization_code/refresh_token grants supported")
		}
	}
	if !uniqueNames(s.RequiredProviders) || !uniqueNames(s.RequiredPublicProviders) {
		return s, errors.New("onboard: invalid required providers")
	}
	for _, n := range s.RequiredPublicProviders {
		if !slices.Contains(s.RequiredProviders, n) {
			return s, errors.New("onboard: public providers must be included in required providers")
		}
	}
	return s, nil
}

func (s Spec) regionalBase() string {
	u, _ := url.Parse(s.Issuer)
	u.Path = "/" + s.Region + "/identity"
	return u.String()
}
func (s Spec) config(secret string) wardn.Config {
	return wardn.Config{Issuer: s.Issuer, DiscoveryURL: s.regionalBase() + "/.well-known/" + s.Application + "/openid-configuration", ClientID: s.ClientID, ClientSecret: secret, RedirectURL: s.RedirectURL, Organization: s.Organization, Region: s.Region}
}
