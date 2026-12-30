// Package wardnlocal 将同机的 Wardn 服务端请求限定到受保护的 Unix 套接字。
package wardnlocal

import (
	"context"
	"net"
	"net/http"
	"os"
	"regexp"
	"time"
)

const socket = "/run/wardn-local/state.sock"

var metadata = regexp.MustCompile(`^/cn/identity/\.well-known/([a-zA-Z0-9_-]{1,100}/)?(openid-configuration|jwks)$`)

// Allowed 只接受原生身份服务的固定请求方法和路径。
func Allowed(method, path string) bool {
	switch method {
	case "POST":
		return path == "/cn/identity/api/login/oauth/wardn-account-state" || path == "/cn/identity/api/login/oauth/access_token"
	case "GET":
		return path == "/cn/identity/api/userinfo" || path == "/cn/identity/api/get-app-login" || path == "/cn/identity/api/get-user" || metadata.MatchString(path)
	}
	return false
}

type transport struct{ base, local http.RoundTripper }

func newLocal(path string) *http.Transport {
	return &http.Transport{MaxConnsPerHost: 32, MaxIdleConnsPerHost: 8, IdleConnTimeout: time.Minute, ResponseHeaderTimeout: 8 * time.Second, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", path)
	}}
}

var local = newLocal(socket)

// Wrap 保留原有 HTTP 客户端的非 Wardn 请求。仅在同机部署显式启用。
func Wrap(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	if os.Getenv("WARDN_SAME_HOST") != "1" {
		return base
	}
	return transport{base, local}
}
func (t transport) RoundTrip(r *http.Request) (*http.Response, error) {
	u := r.URL
	if u.Scheme != "https" || u.Host != "wardn.bxf.me" || u.User != nil || u.Opaque != "" || u.RawPath != "" || (r.Host != "" && r.Host != u.Host) || !Allowed(r.Method, u.EscapedPath()) {
		return t.base.RoundTrip(r)
	}
	// 仅改变连接目的地。失败不重试公网，外层仍按公开 HTTPS 地址处理响应。
	req := r.Clone(r.Context())
	req.URL.Scheme = "http"
	req.Host = u.Host
	res, e := t.local.RoundTrip(req)
	if res != nil {
		res.Request = r
	}
	return res, e
}
