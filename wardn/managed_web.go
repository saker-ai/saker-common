package wardn

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/oauth2"
)

// CheckApplication verifies the public managed-web registration without using
// the application secret or operator credentials. New invokes it automatically
// when discovery identifies a Wardn-managed web client. It does not replace an
// actual provider consent and token exchange test.
func (c *Client) CheckApplication(ctx context.Context) error {
	target, err := c.AuthorizationURL(AuthorizationRequest{State: randomToken(), Nonce: randomToken(), Verifier: oauth2.GenerateVerifier()})
	if err != nil {
		return ErrLogin
	}
	u, err := url.Parse(target)
	if err != nil {
		return ErrLogin
	}
	q := u.Query()
	args := url.Values{"clientId": {q.Get("client_id")}, "responseType": {q.Get("response_type")}, "redirectUri": {q.Get("redirect_uri")}, "type": {"code"}, "scope": {q.Get("scope")}, "state": {q.Get("state")}, "nonce": {q.Get("nonce")}, "code_challenge": {q.Get("code_challenge")}, "code_challenge_method": {q.Get("code_challenge_method")}}
	endpoint := RegionalURL(strings.TrimSuffix(c.cfg.Issuer, "/")+"/api/get-app-login", c.cfg.Region) + "?" + args.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ErrLogin
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return ErrLogin
	}
	defer resp.Body.Close()
	var result struct {
		Status string `json:"status"`
		Data   struct {
			Managed      bool   `json:"wardnManagedWeb"`
			ClientID     string `json:"clientId"`
			Organization string `json:"organization"`
			ForcedOrigin string `json:"forcedRedirectOrigin"`
		} `json:"data"`
	}
	raw, readErr := io.ReadAll(resp.Body)
	_, parseErr := strictObject(raw)
	if resp.StatusCode != http.StatusOK || readErr != nil || parseErr != nil || json.Unmarshal(raw, &result) != nil || result.Status != "ok" || !result.Data.Managed || result.Data.ClientID != c.cfg.ClientID || result.Data.Organization != c.cfg.Organization || result.Data.ForcedOrigin != c.cfg.Issuer {
		return ErrLogin
	}
	return nil
}
