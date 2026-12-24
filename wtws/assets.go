package wtws

import (
	_ "embed"
	"fmt"
	"net/http"
	"strings"
)

//go:embed client/demo.html
var demoHTML string

//go:embed client/wtws.js
var clientJS string

// DemoHandler serves the WTWS test/demo page (client/demo.html with the
// cert hash and WebTransport port injected) plus the browser client
// (client/wtws.js) and a /healthz probe. It is what wtwsd runs next to the
// tunnel; embedders may mount it on any HTTP server (on the fallback path
// of a wtws.Server, or standalone for local testing).
func DemoHandler(hashB64, wtPort string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		html := strings.ReplaceAll(demoHTML, "__WTWS_CERT_HASH__", hashB64)
		html = strings.ReplaceAll(html, "__WTWS_PORT__", wtPort)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, html)
	})
	mux.HandleFunc("/wtws.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, clientJS)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true,"protocol":"wtws/1"}`)
	})
	return mux
}
