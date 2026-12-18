// Package server is the waiting room's HTTP layer: the per-site gate in front
// of each upstream, the waiting page, and the internal admin/metrics API.
package server

import (
	"context"
	"embed"
	"encoding/json"
	"html/template"
	"log/slog"
	"math"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"waitingroom/internal/metrics"
	"waitingroom/internal/site"
	"waitingroom/internal/store"
	"waitingroom/internal/token"
)

// Prefix is reserved for the waiting room and never proxied.
const Prefix = "/__wr/"

const ticketCookieTTL = 6 * time.Hour

//go:embed web/waiting.html
var webFS embed.FS

var pageTmpl = template.Must(template.ParseFS(webFS, "web/waiting.html"))

// Options configures a Server.
type Options struct {
	Registry       *site.Registry
	Store          *store.Store
	Signer         *token.Signer
	Metrics        *metrics.Metrics
	Log            *slog.Logger
	AdminToken     string
	TrustedProxies []netip.Prefix
	// Transport for upstream requests; nil uses a tuned default.
	Transport http.RoundTripper
}

// Server serves the public gate and the internal API.
type Server struct {
	Options
	proxies map[string]*httputil.ReverseProxy
}

// New builds a Server with one reverse proxy per site.
func New(o Options) *Server {
	s := &Server{Options: o, proxies: map[string]*httputil.ReverseProxy{}}
	if s.Transport == nil {
		s.Transport = defaultTransport()
	}
	for _, st := range o.Registry.All() {
		s.proxies[st.ID()] = s.newProxy(st)
		o.Metrics.InitSite(st.ID())
	}
	return s
}

// Public returns the handler nginx proxies to.
func (s *Server) Public() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := s.Registry.ByHost(r.Host)
		if st == nil {
			// Health checks by IP or an unknown host. Site hosts keep their
			// own /healthz, which is proxied like any other path.
			if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
				s.health(w, r)
				return
			}
			s.Metrics.Rejected.WithLabelValues("unknown", "unknown_host").Inc()
			http.Error(w, "unknown site", http.StatusNotFound)
			return
		}
		if strings.HasPrefix(r.URL.Path, Prefix) {
			if r.URL.Path == Prefix+"status" {
				s.status(w, r, st)
				return
			}
			http.NotFound(w, r)
			return
		}
		s.gate(w, r, st)
	})
}

// Internal returns the handler for the internal listener: metrics, health and admin.
func (s *Server) Internal() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(s.Metrics.Registry, promhttp.HandlerOpts{}))
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /readyz", s.health)
	if s.AdminToken != "" {
		s.adminRoutes(mux)
	}
	return mux
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/readyz" {
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		if err := s.Store.Ping(ctx); err != nil {
			http.Error(w, "redis unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte("ok\n"))
}

// Visitor states. The same names are used for the JSON "status", the custom
// page's "reason" and the rejected_total metric's "reason".
const (
	stateAdmitted    = "admitted"
	stateOpen        = "open" // not in line, but there's room (status endpoint only)
	stateQueued      = "queued"
	statePaused      = "paused"
	stateFull        = "full"        // no room, and this request may not join the line
	stateUnavailable = "unavailable" // Redis down
)

// verdict is what happens to a request.
type verdict struct {
	state    string
	position int64  // place in line; 0 = not queued
	eta      *int64 // estimated seconds until admission; nil = unknown
}

func (v verdict) admitted() bool { return v.state == stateAdmitted }

// code is the HTTP status for v. "Wait" states use the site's
// waiting_page.status (default 429).
func (v verdict) code(st *site.Site) int {
	switch v.state {
	case stateAdmitted, stateOpen:
		return http.StatusOK
	case stateUnavailable:
		return http.StatusServiceUnavailable
	default:
		return st.Cfg.WaitingPage.Status
	}
}

// newVisitor says what decide may do for a visitor with no valid session or
// queued ticket.
type newVisitor int

const (
	enterAndQueue newVisitor = iota // HTML navigation: admit if there's room, else queue
	enterOnly                       // API call: admit if there's room, never queue
	reportOnly                      // status polling: never admit or queue (a dropped ticket rejoins)
)

// gate decides whether a request reaches the upstream.
func (s *Server) gate(w http.ResponseWriter, r *http.Request, st *site.Site) {
	nv := enterOnly
	if wantsHTML(r) {
		nv = enterAndQueue
	}
	if v := s.decide(w, r, st, nv); v.admitted() {
		s.proxy(w, r, st)
	} else {
		s.reject(w, r, st, v)
	}
}

// decide runs the session → ticket → new visitor flow, sets cookies, and
// returns the verdict. Only HTML navigations may create a queue ticket, so
// bots and API calls without cookies can't flood the queue.
func (s *Server) decide(w http.ResponseWriter, r *http.Request, st *site.Site, nv newVisitor) verdict {
	ctx, id := r.Context(), st.ID()
	p := st.Params()

	// 1. Active session.
	if tok, ok := s.readToken(r, sessionCookie(id), token.Session, id); ok && tok.Time.After(time.Now()) {
		alive, err := s.Store.Touch(ctx, id, tok.ID, p.IdleTTL, tok.Time)
		if err != nil {
			// Redis down: a validly signed, unexpired session keeps working.
			s.Log.Warn("touch failed, trusting signed session", "site", id, "err", err)
			return verdict{state: stateAdmitted}
		}
		if alive {
			return verdict{state: stateAdmitted}
		}
		s.clearCookie(w, r, sessionCookie(id))
	}

	// 2. Already queued.
	if tok, ok := s.readToken(r, ticketCookie(id), token.Ticket, id); ok {
		sid := token.NewID()
		res, err := s.Store.Poll(ctx, id, p, sid, tok.ID)
		if err != nil {
			s.Log.Error("poll failed", "site", id, "err", err)
			return verdict{state: stateUnavailable}
		}
		s.countCleanup(id, res)
		switch {
		case res.Admitted:
			s.Metrics.Wait.WithLabelValues(id).Observe(res.Now.Sub(tok.Time).Seconds())
			return s.admit(w, r, st, sid, res.Now, "queue")
		case !res.Unknown:
			return s.waiting(st, res.Position)
		}
		// The ticket was dropped (abandoned): re-join like a new visitor.
		if nv == reportOnly {
			nv = enterAndQueue
		}
	}

	// 3. New visitor.
	if nv == reportOnly {
		return s.roomCheck(r, st)
	}
	sid, tid := token.NewID(), token.NewID()
	res, err := s.Store.Enter(ctx, id, p, sid, tid, nv == enterAndQueue)
	if err != nil {
		s.Log.Error("enter failed", "site", id, "err", err)
		return verdict{state: stateUnavailable}
	}
	s.countCleanup(id, res)
	if res.Admitted {
		return s.admit(w, r, st, sid, res.Now, "direct")
	}
	if res.Position > 0 {
		s.Metrics.Enqueued.WithLabelValues(id).Inc()
		ticket := token.Token{Kind: token.Ticket, Site: id, ID: tid, Time: res.Now}
		s.setCookie(w, r, ticketCookie(id), s.Signer.Encode(ticket), ticketCookieTTL)
	}
	return s.waiting(st, res.Position)
}

// admit records an admission and gives the visitor a session cookie.
func (s *Server) admit(w http.ResponseWriter, r *http.Request, st *site.Site, sid string, now time.Time, via string) verdict {
	s.Metrics.Admitted.WithLabelValues(st.ID(), via).Inc()
	s.clearCookie(w, r, ticketCookie(st.ID()))
	maxTTL := time.Duration(st.Cfg.SessionMaxTTL)
	session := token.Token{Kind: token.Session, Site: st.ID(), ID: sid, Time: now.Add(maxTTL)}
	s.setCookie(w, r, sessionCookie(st.ID()), s.Signer.Encode(session), maxTTL)
	return verdict{state: stateAdmitted}
}

// waiting is the verdict for a visitor who can't get in yet. pos is their
// place in line, or 0 if they aren't queued.
func (s *Server) waiting(st *site.Site, pos int64) verdict {
	l := st.Limits()
	switch {
	case l.Paused:
		return verdict{state: statePaused, position: pos}
	case pos > 0:
		return verdict{state: stateQueued, position: pos, eta: eta(pos, l)}
	default:
		return verdict{state: stateFull}
	}
}

// roomCheck reports, without admitting anyone, whether a visitor with no
// place in line could get in right now.
func (s *Server) roomCheck(r *http.Request, st *site.Site) verdict {
	active, queued, err := s.Store.Stats(r.Context(), st.ID())
	if err != nil {
		return verdict{state: stateUnavailable}
	}
	if l := st.Limits(); !l.Paused && queued == 0 && active < int64(l.MaxActive) {
		return verdict{state: stateOpen}
	}
	return s.waiting(st, 0)
}

func (s *Server) countCleanup(site string, res store.Result) {
	if res.Expired > 0 {
		s.Metrics.SessionsExpired.WithLabelValues(site).Add(float64(res.Expired))
	}
	if res.Abandoned > 0 {
		s.Metrics.Abandoned.WithLabelValues(site).Add(float64(res.Abandoned))
	}
}

// status is polled by the waiting page. It only reports: it never admits a
// new visitor or creates a queue entry (that would let anyone polling it use
// up capacity). The one exception: a dropped ticket re-joins the line.
func (s *Server) status(w http.ResponseWriter, r *http.Request, st *site.Site) {
	v := s.decide(w, r, st, reportOnly)
	resp := struct {
		Status     string `json:"status"`
		Admitted   bool   `json:"admitted"`
		Queued     bool   `json:"queued"`
		Position   int64  `json:"position,omitempty"`
		ETASeconds *int64 `json:"eta_seconds"`
		Paused     bool   `json:"paused,omitempty"`
		Error      string `json:"error,omitempty"`
	}{
		Status: v.state, Admitted: v.admitted(), Queued: v.position > 0,
		Position: v.position, ETASeconds: v.eta, Paused: st.Limits().Paused,
	}
	if v.state == stateUnavailable {
		resp.Error = stateUnavailable
	}
	if v.code(st) != http.StatusOK {
		w.Header().Set("Retry-After", "5")
	}
	writeJSON(w, v.code(st), resp)
}

// reject answers a request that can't reach the upstream yet: JSON for API
// calls, a redirect to the site's custom waiting page, or the built-in page.
func (s *Server) reject(w http.ResponseWriter, r *http.Request, st *site.Site, v verdict) {
	s.Metrics.Rejected.WithLabelValues(st.ID(), v.state).Inc()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", "5")
	switch {
	case !wantsHTML(r):
		body := map[string]any{"status": v.state}
		if v.position > 0 {
			body["position"], body["eta_seconds"] = v.position, v.eta
		}
		writeJSON(w, v.code(st), body)
	case st.Cfg.WaitingPage.Redirect != nil:
		http.Redirect(w, r, s.redirectURL(r, st, v), http.StatusFound)
	default:
		s.renderPage(w, r, st, v)
	}
}

func (s *Server) renderPage(w http.ResponseWriter, r *http.Request, st *site.Site, v verdict) {
	data := struct {
		Title, Message string
		Position       int64
		Paused         bool
	}{st.Cfg.WaitingPage.Title, st.Cfg.WaitingPage.Message, v.position, v.state == statePaused}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(v.code(st))
	if r.Method == http.MethodHead {
		return
	}
	if err := pageTmpl.Execute(w, data); err != nil {
		s.Log.Error("render waiting page", "err", err)
	}
}

// redirectURL builds the custom waiting page URL. "return" is the URL the
// user asked for; the custom page sends them back there to retry (their
// ticket cookie is already set on this site's host).
func (s *Server) redirectURL(r *http.Request, st *site.Site, v verdict) string {
	scheme := "http"
	if s.isHTTPS(r) {
		scheme = "https"
	}
	etaSec := ""
	if v.eta != nil {
		etaSec = strconv.FormatInt(*v.eta, 10)
	}
	u := *st.Cfg.WaitingPage.Redirect
	q := u.Query()
	q.Set("site", st.ID())
	q.Set("reason", v.state)
	q.Set("position", strconv.FormatInt(v.position, 10))
	q.Set("eta_seconds", etaSec)
	q.Set("return", scheme+"://"+r.Host+r.URL.RequestURI())
	u.RawQuery = q.Encode()
	return u.String()
}

// eta estimates seconds until admission from the admission rate.
func eta(pos int64, l store.Limits) *int64 {
	if pos <= 0 || l.AdmitRatePerMin <= 0 || l.Paused {
		return nil
	}
	v := int64(math.Ceil(float64(pos) / (l.AdmitRatePerMin / 60)))
	return &v
}

func wantsHTML(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	a := r.Header.Get("Accept")
	return a == "" || strings.Contains(a, "text/html")
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// --- cookies ---

func sessionCookie(site string) string { return "wr_session_" + site }
func ticketCookie(site string) string  { return "wr_ticket_" + site }

func (s *Server) readToken(r *http.Request, name string, kind token.Kind, site string) (token.Token, bool) {
	c, err := r.Cookie(name)
	if err != nil {
		return token.Token{}, false
	}
	t, err := s.Signer.Decode(c.Value, kind, site)
	return t, err == nil
}

func (s *Server) setCookie(w http.ResponseWriter, r *http.Request, name, value string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: int(ttl.Seconds()),
		HttpOnly: true, Secure: s.isHTTPS(r), SameSite: http.SameSiteLaxMode,
	})
}

// clearCookie deletes a cookie the request carries.
func (s *Server) clearCookie(w http.ResponseWriter, r *http.Request, name string) {
	if _, err := r.Cookie(name); err == nil {
		s.setCookie(w, r, name, "", -time.Second)
	}
}
