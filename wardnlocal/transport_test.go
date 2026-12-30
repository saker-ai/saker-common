package wardnlocal

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type reject struct{}

var outside = errors.New("outside")

func (reject) RoundTrip(*http.Request) (*http.Response, error) { return nil, outside }
func TestScope(t *testing.T) {
	t.Setenv("WARDN_SAME_HOST", "")
	if Wrap(reject{}) != (reject{}) {
		t.Fatal("unexpected default")
	}
	t.Setenv("WARDN_SAME_HOST", "1")
	for _, p := range []string{"https://wardn.bxf.me/global/identity/api/get-user", "https://wardn.bxf.me/cn/identity/login", "https://wardn.bxf.me.invalid/cn/identity/api/get-user", "https://wardn.bxf.me/cn/identity/api/get%2Duser", "http://wardn.bxf.me/cn/identity/api/get-user", "https://wardn.bxf.me/cn/identity/api/login/oauth/access_token"} {
		r, _ := http.NewRequest("GET", p, nil)
		if _, e := Wrap(reject{}).RoundTrip(r); e != outside {
			t.Fatal(p)
		}
	}
}
func TestUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix")
	}
	path := filepath.Join(t.TempDir(), "s")
	l, e := net.Listen("unix", path)
	if e != nil {
		t.Fatal(e)
	}
	srv := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Host != "wardn.bxf.me" || r.URL.RawQuery != "a=1" || string(b) != "sample" || r.Header.Get("X-Test") != "yes" {
			t.Error("changed request")
		}
		w.WriteHeader(204)
	})}
	go srv.Serve(l)
	defer srv.Close()
	tr := transport{reject{}, newLocal(path)}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second*4)
	defer cancel()
	for _, p := range []string{"GET .well-known/kao/openid-configuration", "GET .well-known/peek/jwks", "GET api/get-app-login", "GET api/get-user", "GET api/userinfo", "POST api/login/oauth/access_token", "POST api/login/oauth/wardn-account-state"} {
		m, u, _ := strings.Cut(p, " ")
		r, _ := http.NewRequestWithContext(ctx, m, "https://wardn.bxf.me/cn/identity/"+u+"?a=1", strings.NewReader("sample"))
		r.Header.Set("X-Test", "yes")
		resp, e := tr.RoundTrip(r)
		if e != nil {
			t.Fatal(e)
		}
		resp.Body.Close()
		if r.URL.Scheme != "https" || resp.Request != r || resp.StatusCode != 204 {
			t.Fatal(p)
		}
	}
	srv.Close()
	r, _ := http.NewRequest("GET", "https://wardn.bxf.me/cn/identity/api/userinfo", nil)
	if _, e := tr.RoundTrip(r); e == nil || e == outside {
		t.Fatal("unexpected fallback")
	}
}
