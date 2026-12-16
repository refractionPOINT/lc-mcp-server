package cimd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
	"golang.org/x/sync/singleflight"
	"golang.org/x/time/rate"
)

// Cache key prefixes (Redis).
const (
	DocPrefix  = "oauth:cimd:doc:"
	HostPrefix = "oauth:cimd:host:"
	// KnownPrefix marks URLs that validated before (see fetchAndCache). The
	// marker carries no document: it only selects which fetch budget applies
	// and can never authorize anything.
	KnownPrefix = "oauth:cimd:known:"
	// GenPrefix holds a per-URL generation shared by all replicas. It orders
	// publishing a fetched document against invalidating the URL (see
	// publishDoc and invalidate).
	GenPrefix = "oauth:cimd:gen:"
	// URLPrefix counts fetches per document URL, CachedHostPrefix counts the
	// new documents a host got cached today and CachedAllKey the same across
	// every host (see mayCacheNewDoc).
	URLPrefix        = "oauth:cimd:url:"
	CachedHostPrefix = "oauth:cimd:cached-host:"
	CachedAllKey     = "oauth:cimd:cached-all"
)

// Defaults. The 5 KiB suggested by the draft is too tight for real documents
// with long redirect lists, so we allow 64 KiB; still tiny.
const (
	maxBodyBytes   = 64 << 10
	maxHeaderBytes = 16 << 10
	dialTimeout    = 4 * time.Second
	requestTimeout = 5 * time.Second

	minCacheTTL     = 5 * time.Minute
	maxCacheTTL     = 24 * time.Hour
	defaultCacheTTL = time.Hour

	// knownTTL is how long a URL stays "known" after its last validated fetch.
	knownTTL = 7 * 24 * time.Hour

	// genTTL is how long a URL's generation is kept after it last changed. A
	// fetch is bounded to requestTimeout+1s from the moment its generation is
	// read, so this only has to outlive that by a wide margin; keeping it short
	// bounds the keys that junk URLs (404s) can create.
	genTTL = 15 * time.Minute

	// The cache lives in the Redis shared with tokens and authorization codes,
	// so what can be written into it is bounded in size and in count. Real
	// documents are a few hundred bytes to ~2 KiB; 8 KiB leaves several times
	// that headroom (a document with 20 redirect URIs of 350 bytes) and is
	// far below the 64 KiB fetch limit. A larger document is still served, it
	// is just not cached.
	maxCachedDocBytes = 8 << 10
	// A registrable domain (eTLD+1, so wildcard DNS and subdomains share one
	// budget) can get this many distinct new documents cached per day, and the
	// whole cluster this many per hour. A legitimate deployment has a handful
	// of distinct client documents. Beyond the budgets a document is still
	// cached, but only for minCacheTTL and without being marked known, so a
	// client in real use keeps getting cache hits however the budgets were
	// spent, while the footprint stays bounded by the fetch rate (per process
	// at most globalRatePerSecond x minCacheTTL documents of maxCachedDocBytes).
	newDocsPerDomainPerDay = 20
	newDocsPerHour         = 1000

	maxConcurrentFetches = 16
	// Pool reserved for refreshes of known URLs (see Fetcher.knownLimiter).
	maxConcurrentKnownFetches = 8
	knownRatePerSecond        = 10
	knownRateBurst            = 20
	maxKnownFetchesPerDomain  = 2
	globalRatePerSecond       = 20
	globalRateBurst           = 40
	perHostFetchesPerMin      = 30
	// perURLFetchesPerMin bounds refreshes of a document we already resolved
	// before. They do not spend the per-host budget (so junk paths on a shared
	// host can't starve them) but are still bounded per URL.
	perURLFetchesPerMin = 6
	userAgent           = "LimaCharlie-MCP-OAuth/1 (client metadata document fetcher)"
)

// ErrorKind classifies a resolution failure.
type ErrorKind int

const (
	KindInvalidClientID ErrorKind = iota + 1 // the client_id string itself is unacceptable
	KindFetch                                // the document could not be retrieved
	KindInvalidDocument                      // retrieved but not a valid document
	KindUnsupported                          // valid document asking for something we don't do
	KindBusy                                 // we are shedding load; try again later
)

// Error is a resolution failure. Message is safe to show to the end user and
// never contains network-level detail about our infrastructure.
type Error struct {
	Kind    ErrorKind
	Message string

	// gone is set when the document server said the document no longer exists
	// (HTTP 404 or 410).
	gone bool
}

func (e *Error) Error() string { return e.Message }

// Store is the cache backend, implemented by the OAuth state manager (Redis).
type Store interface {
	GetEphemeral(ctx context.Context, key string) (string, error)
	SetEphemeral(ctx context.Context, key, value string, ttl time.Duration) error
	// ConsumeEphemeral returns and deletes a value (used to drop entries).
	ConsumeEphemeral(ctx context.Context, key string) (string, error)
	// IncrEphemeral increments a counter, starting a new window of the given
	// length when the counter is created, and returns the new value.
	IncrEphemeral(ctx context.Context, key string, window time.Duration) (int64, error)
	// PublishDocIfGeneration atomically checks that genKey still holds
	// expectedGen ("" meaning absent) and, if so, bumps it and writes docKey (and
	// knownKey when not empty). It reports whether it wrote.
	PublishDocIfGeneration(ctx context.Context, genKey, expectedGen string, genTTL time.Duration,
		docKey, doc string, docTTL time.Duration, knownKey string, knownTTL time.Duration) (bool, error)
	// InvalidateDoc atomically bumps genKey and deletes docKey; knownKey is
	// deleted too when dropKnown is set, otherwise its expiry is renewed if it
	// exists.
	InvalidateDoc(ctx context.Context, genKey string, genTTL time.Duration,
		docKey, knownKey string, dropKnown bool, knownTTL time.Duration) error
}

// Fetcher resolves CIMD client_ids to validated documents.
type Fetcher struct {
	store  Store
	logger *slog.Logger
	client *http.Client
	policy urlPolicy

	group   singleflight.Group
	sem     chan struct{}
	limiter *rate.Limiter
	// Refreshes of known URLs have their own rate and concurrency pool, so
	// lookups of unknown client_ids (anyone can send them: /authorize is
	// unauthenticated) can't starve clients already in use.
	knownSem     chan struct{}
	knownLimiter *rate.Limiter
	// knownByDomain counts in-flight known refreshes per registrable domain,
	// so one domain (whose documents could be made to hang) can hold at most
	// maxKnownFetchesPerDomain of the knownSem slots.
	knownMu       sync.Mutex
	knownByDomain map[string]int
}

// NewFetcher builds the production fetcher: SSRF-guarded dialer, no proxy, no
// redirects, no cookies, bounded time and size.
func NewFetcher(store Store, logger *slog.Logger) *Fetcher {
	return newFetcher(store, logger, newSafeClient(), urlPolicy{})
}

// NewFetcherForTesting builds a fetcher around a caller-supplied transport
// (typically httptest.Server.Client().Transport) and relaxes the URL rules that
// would otherwise rule out httptest servers (IP literal host, arbitrary port).
// The supplied transport replaces the SSRF-guarded one, so this must never be
// used outside tests. There is deliberately no configuration path (flag,
// environment variable) to reach it. Timeouts, redirect refusal and the
// absence of cookies are still the production ones.
func NewFetcherForTesting(store Store, logger *slog.Logger, transport http.RoundTripper) *Fetcher {
	return newFetcher(store, logger, clientWithTransport(transport), urlPolicy{allowAnyPort: true, allowIPLiteral: true})
}

func newFetcher(store Store, logger *slog.Logger, client *http.Client, pol urlPolicy) *Fetcher {
	return &Fetcher{
		store:         store,
		logger:        logger,
		client:        client,
		policy:        pol,
		sem:           make(chan struct{}, maxConcurrentFetches),
		limiter:       rate.NewLimiter(globalRatePerSecond, globalRateBurst),
		knownSem:      make(chan struct{}, maxConcurrentKnownFetches),
		knownLimiter:  rate.NewLimiter(knownRatePerSecond, knownRateBurst),
		knownByDomain: map[string]int{},
	}
}

// newSafeClient returns the HTTP client used for production fetches.
func newSafeClient() *http.Client {
	dialer := &net.Dialer{
		Timeout: dialTimeout,
		Control: ssrfDialControl,
	}
	transport := &http.Transport{
		Proxy:                  nil, // never honour HTTP(S)_PROXY for this client
		DialContext:            dialer.DialContext,
		TLSHandshakeTimeout:    dialTimeout,
		ResponseHeaderTimeout:  requestTimeout,
		MaxResponseHeaderBytes: maxHeaderBytes,
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           -1,
	}
	return clientWithTransport(transport)
}

func clientWithTransport(transport http.RoundTripper) *http.Client {
	return &http.Client{
		Transport: transport,
		Timeout:   requestTimeout,
		Jar:       nil, // no cookies, in or out
		// Redirects are refused: the 3xx response is returned and rejected.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Resolve returns the validated metadata document for clientID, from cache
// when possible. The returned error is an *Error.
func (f *Fetcher) Resolve(ctx context.Context, clientID string) (*Document, error) {
	if _, err := validateClientID(clientID, f.policy); err != nil {
		return nil, err
	}
	key := cacheKey(clientID)

	if doc, ok := f.cachedDoc(ctx, key); ok {
		return doc, nil
	}

	// One fetch per URL no matter how many requests want it. The shared fetch
	// is detached from any single caller's cancellation but keeps its own
	// deadline; callers still stop waiting when their own context ends.
	ch := f.group.DoChan(clientID, func() (any, error) {
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout+time.Second)
		defer cancel()
		return f.fetchAndCache(fctx, clientID, key)
	})
	select {
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(*Document), nil
	case <-ctx.Done():
		return nil, &Error{Kind: KindFetch, Message: "request cancelled while fetching the client metadata document"}
	}
}

func (f *Fetcher) fetchAndCache(ctx context.Context, clientID, key string) (*Document, error) {
	host := hostOf(clientID)

	// Another request may have populated the cache while we queued.
	if doc, ok := f.cachedDoc(ctx, key); ok {
		return doc, nil
	}

	// A URL that validated before is "known": its refreshes are budgeted per
	// URL instead of against the host, so junk paths on a shared host can't
	// starve it. This only picks a rate-limit budget; it never yields a
	// document.
	known := f.isKnown(ctx, key)

	// Abuse bounds: a global rate and concurrency cap on this process, and a
	// per-host cap (shared across replicas) so we can't be used to hammer a
	// third-party host by varying the path. A fetch that is shed fails closed
	// (KindBusy): nothing but the Cache-Control bounded cache is ever served in
	// place of a fetch, so a client that withdrew or changed its document is
	// never answered from an older copy.
	shed := func(msg string) (*Document, error) {
		return nil, &Error{Kind: KindBusy, Message: msg}
	}
	// The per-domain (or per-URL) counter comes first, so lookups it sheds
	// never spend the process-wide rate tokens; known URLs then draw on their
	// own rate and concurrency pool.
	budgetKey, budget, msg := HostPrefix+hashHex(registrableDomain(host)), int64(perHostFetchesPerMin), "too many lookups for this client's host; try again shortly"
	limiter, sem := f.limiter, f.sem
	if known {
		budgetKey, budget, msg = URLPrefix+key, perURLFetchesPerMin, "too many lookups for this client; try again shortly"
		limiter, sem = f.knownLimiter, f.knownSem
	}
	n, err := f.store.IncrEphemeral(ctx, budgetKey, time.Minute)
	if err != nil {
		f.logger.Warn("CIMD fetch counter unavailable", "error", err)
	} else if n > budget {
		f.logger.Warn("CIMD fetch shed: per-host/URL limit", "client_host", host, "known", known)
		return shed(msg)
	}
	// The per-domain cap on known refreshes comes before the rate limiter, so
	// a refresh it sheds spends no shared token.
	if known {
		domain := registrableDomain(host)
		if !f.acquireKnownDomain(domain) {
			f.logger.Warn("CIMD fetch shed: per-domain known refresh concurrency", "client_host", host)
			return shed("too many client metadata lookups in progress; try again shortly")
		}
		defer f.releaseKnownDomain(domain)
	}
	if !limiter.Allow() {
		f.logger.Warn("CIMD fetch shed: process rate limit", "client_host", host, "known", known)
		return shed("too many client metadata lookups in progress; try again shortly")
	}
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-ctx.Done():
		return shed("too many client metadata lookups in progress; try again shortly")
	}

	// The generation is read before the request is made: whatever this fetch
	// returns may only be published if no replica invalidated or published the
	// URL since (see publishDoc).
	gen, genOK := f.readGeneration(ctx, key)
	doc, ttl, err := f.fetch(ctx, clientID)
	if err != nil {
		var e *Error
		if !errors.As(err, &e) {
			e = &Error{Kind: KindFetch, Message: "could not fetch the client metadata document"}
		}
		// Failures are never cached (draft-ietf-oauth-client-id-metadata-
		// document section 4.4: the AS MUST NOT cache error responses or
		// invalid documents). A document that is gone (404/410) or now
		// definitively unacceptable also drops any cached copy, so it cannot
		// keep working until its TTL runs out. A transient error leaves the
		// cache alone: the document may well be unchanged.
		if e.gone || e.Kind == KindInvalidDocument || e.Kind == KindUnsupported {
			f.invalidate(ctx, key, true)
		}
		f.logger.Info("CIMD client rejected", "client_host", host, "outcome", "error", "kind", int(e.Kind), "reason", e.Message)
		return nil, e
	}
	f.logger.Info("CIMD client resolved", "client_host", host, "outcome", "ok", "cache_ttl_seconds", int(ttl.Seconds()))
	switch {
	case ttl <= 0:
		// no-store/no-cache/private: the new answer replaces whatever was
		// cached before. The URL stays known (a valid answer was just
		// obtained): the marker only selects the fetch budget.
		f.invalidate(ctx, key, false)
	case !genOK:
		f.logger.Warn("CIMD generation unavailable; not caching", "client_host", host)
	default:
		f.storeDoc(ctx, host, key, gen, doc, ttl, known)
	}
	return doc, nil
}

// isKnown reports whether the URL validated before (see KnownPrefix).
func (f *Fetcher) isKnown(ctx context.Context, key string) bool {
	v, err := f.store.GetEphemeral(ctx, KnownPrefix+key)
	return err == nil && v != ""
}

// readGeneration reads the URL's generation ("" when it has none yet).
func (f *Fetcher) readGeneration(ctx context.Context, key string) (string, bool) {
	gen, err := f.store.GetEphemeral(ctx, GenPrefix+key)
	if err != nil {
		f.logger.Warn("CIMD generation read failed", "error", err)
		return "", false
	}
	return gen, true
}

// invalidate removes the cached document and bumps the URL's generation in one
// atomic step, so a fetch that began earlier (on any replica) can no longer
// publish its, now stale, result. dropKnown also removes the known marker:
// right for a URL that is gone or unacceptable. A valid answer that merely
// isn't cacheable keeps (and renews) the marker, which authorizes nothing and
// only selects the fetch budget.
func (f *Fetcher) invalidate(ctx context.Context, key string, dropKnown bool) {
	if err := f.store.InvalidateDoc(ctx, GenPrefix+key, genTTL, DocPrefix+key, KnownPrefix+key, dropKnown, knownTTL); err != nil {
		f.logger.Warn("CIMD cache invalidation failed", "error", err)
	}
}

// fetch performs the HTTP exchange and validates the document. A zero ttl
// means "do not cache".
func (f *Fetcher) fetch(ctx context.Context, clientID string) (*Document, time.Duration, error) {
	// The client's own timeout, on the context, where fetch can see that it passed.
	ctx, cancel := context.WithTimeout(ctx, f.client.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return nil, 0, &Error{Kind: KindInvalidClientID, Message: "invalid client_id URL"}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	resp, err := f.client.Do(req)
	if err != nil {
		// err can name the destination address; keep it in the log only.
		f.logger.Debug("CIMD fetch failed", "client_host", hostOf(clientID), "error", err)
		return nil, 0, &Error{Kind: KindFetch, Message: "could not fetch the client metadata document"}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		// This also covers 3xx: redirects are not followed.
		return nil, 0, &Error{
			Kind:    KindFetch,
			Message: fmt.Sprintf("client metadata document request returned HTTP %d", resp.StatusCode),
			gone:    resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone,
		}
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil ||
		!(mt == "application/json" || strings.HasSuffix(mt, "+json")) {
		return nil, 0, invalidDoc("content type must be application/json")
	}
	if resp.ContentLength > maxBodyBytes {
		return nil, 0, invalidDoc("document is too large")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	// A body can end without an error after the time is up: closing a TLS
	// connection first tells the server, which may then end its answer while the
	// socket still reads. That document is cut short, not invalid: an invalid one
	// is dropped from the cache.
	if err != nil || ctx.Err() != nil {
		return nil, 0, &Error{Kind: KindFetch, Message: "could not read the client metadata document"}
	}
	if len(body) > maxBodyBytes {
		return nil, 0, invalidDoc("document is too large")
	}

	doc, err := parseDocument(clientID, body)
	if err != nil {
		return nil, 0, err
	}
	return doc, cacheTTL(resp.Header.Get("Cache-Control")), nil
}

// cacheTTL derives how long to keep a document from Cache-Control, bounded to
// [minCacheTTL, maxCacheTTL]. Zero means do not cache. Our cache is shared
// between users, so "private" and "no-cache" (which requires revalidation we
// don't do) are treated like "no-store".
func cacheTTL(cacheControl string) time.Duration {
	var maxAge, sMaxAge time.Duration = -1, -1
	for _, part := range strings.Split(cacheControl, ",") {
		name, val, _ := strings.Cut(strings.TrimSpace(part), "=")
		val = strings.Trim(val, `"`)
		switch strings.ToLower(name) {
		case "no-store", "no-cache", "private":
			return 0
		case "max-age", "s-maxage":
			secs, err := strconv.ParseInt(val, 10, 64)
			if err != nil || secs < 0 {
				continue
			}
			d := time.Duration(min(secs, int64(maxCacheTTL/time.Second))) * time.Second
			if strings.EqualFold(name, "s-maxage") {
				sMaxAge = d
			} else {
				maxAge = d
			}
		}
	}
	ttl := defaultCacheTTL
	switch {
	case sMaxAge >= 0:
		ttl = sMaxAge
	case maxAge >= 0:
		ttl = maxAge
	}
	return min(max(ttl, minCacheTTL), maxCacheTTL)
}

func (f *Fetcher) cachedDoc(ctx context.Context, key string) (*Document, bool) {
	raw, err := f.store.GetEphemeral(ctx, DocPrefix+key)
	if err != nil {
		f.logger.Warn("CIMD cache read failed", "error", err)
		return nil, false
	}
	if raw == "" {
		return nil, false
	}
	var doc Document
	if json.Unmarshal([]byte(raw), &doc) != nil {
		return nil, false
	}
	return &doc, true
}

// storeDoc caches a validated document (and marks its URL known) within the
// size and count bounds. Beyond them the document is simply not cached.
//
// gen is the URL's generation as read before the fetch that produced doc. The
// write happens only if the generation is still gen, and it bumps it: an
// invalidation (or another publication) that landed while this fetch was in
// flight wins, so a slow replica can neither bring back a document that was
// withdrawn nor overwrite a newer one. The loser's caller still gets the
// document it fetched; it just isn't cached, and the next lookup fetches again.
func (f *Fetcher) storeDoc(ctx context.Context, host, key, gen string, doc *Document, ttl time.Duration, known bool) {
	b, err := json.Marshal(doc)
	if err != nil {
		return
	}
	if len(b) > maxCachedDocBytes {
		f.logger.Info("CIMD document too large to cache", "client_host", host, "bytes", len(b))
		// The new answer still replaces what was cached before.
		f.invalidate(ctx, key, false)
		return
	}
	// Refreshing a known URL does not add a distinct entry; a new one must fit
	// the budgets. Beyond them the document is cached briefly and not marked
	// known: spending the budgets (anyone can, /authorize is unauthenticated)
	// must not stop a client in real use from being served from cache.
	knownKey := KnownPrefix + key
	if !known && !f.mayCacheNewDoc(ctx, host) {
		f.logger.Warn("CIMD new-document cache budget exhausted; caching briefly", "client_host", host)
		ttl, knownKey = min(ttl, minCacheTTL), ""
	}
	ok, err := f.store.PublishDocIfGeneration(ctx, GenPrefix+key, gen, genTTL, DocPrefix+key, string(b), ttl, knownKey, knownTTL)
	switch {
	case err != nil:
		f.logger.Warn("CIMD cache write failed", "error", err)
	case !ok:
		f.logger.Info("CIMD fetched document discarded: URL changed while fetching", "client_host", host)
	}
}

func (f *Fetcher) acquireKnownDomain(domain string) bool {
	f.knownMu.Lock()
	defer f.knownMu.Unlock()
	if f.knownByDomain[domain] >= maxKnownFetchesPerDomain {
		return false
	}
	f.knownByDomain[domain]++
	return true
}

func (f *Fetcher) releaseKnownDomain(domain string) {
	f.knownMu.Lock()
	defer f.knownMu.Unlock()
	if f.knownByDomain[domain] <= 1 {
		delete(f.knownByDomain, domain)
		return
	}
	f.knownByDomain[domain]--
}

// registrableDomain is the budget identity of a host: its registrable domain
// (eTLD+1, e.g. "evil.example" for "a.b.evil.example"), so subdomains and
// wildcard DNS can't multiply per-host budgets. Hosts without one (an eTLD
// itself, or a name the public suffix list doesn't cover) count as themselves.
func registrableDomain(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil && d != "" {
		return d
	}
	return host
}

// mayCacheNewDoc spends one unit of the per-domain (daily) and cluster-wide
// (hourly) budgets for caching a document for a URL not cached before. It
// fails closed: when a counter cannot be read nothing new is cached.
func (f *Fetcher) mayCacheNewDoc(ctx context.Context, host string) bool {
	n, err := f.store.IncrEphemeral(ctx, CachedHostPrefix+hashHex(registrableDomain(host)), 24*time.Hour)
	if err != nil || n > newDocsPerDomainPerDay {
		return false
	}
	n, err = f.store.IncrEphemeral(ctx, CachedAllKey, time.Hour)
	return err == nil && n <= newDocsPerHour
}

func cacheKey(clientID string) string { return hashHex(clientID) }

func hashHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func hostOf(clientID string) string {
	if u, err := url.Parse(clientID); err == nil {
		return u.Hostname()
	}
	return ""
}
