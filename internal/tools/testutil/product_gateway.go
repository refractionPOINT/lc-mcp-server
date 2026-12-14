package testutil

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// ProductGateway stands in for the gateway routes a product's tools use: extension requests (answered per action)
// and the org's hive records (stored in memory, with etags). Every call is recorded so a test can assert exactly
// what reached the gateway.
type ProductGateway struct {
	t   *testing.T
	oid string

	mu sync.Mutex
	// Actions answers extension requests by action: status and body. An action with no answer gets an empty
	// envelope.
	actions  map[string]func(data map[string]interface{}) (int, interface{})
	ExtCalls []ExtCall
	// Records holds "<hive>/<name>" → {data, usr_mtd, sys_mtd}.
	records    map[string]map[string]interface{}
	HiveWrites []HiveWrite
	HiveCalls  []string
	// BeforeWriteLocked, when set, runs under the gateway's lock before a record write is applied (to stand in
	// for another writer); it may call only the *Locked methods.
	BeforeWriteLocked func(w HiveWrite)
	// Routes answers any other GET by escaped path (no /v1 prefix), recording its query.
	routes  map[string]interface{}
	Queries map[string]url.Values
}

// ExtCall is one extension request the gateway received.
type ExtCall struct {
	Extension, Action string
	Data              map[string]interface{}
	// Impersonated is whether the form carried an impersonator_jwt.
	Impersonated bool
	// NoRetry is whether the request asked for at-most-once delivery (X-LC-No-Retry: true).
	NoRetry bool
}

// HiveWrite is one record write (data or metadata) the gateway received.
type HiveWrite struct {
	Hive, Key, Kind, Etag string
	Data                  map[string]interface{}
	UsrMtd                map[string]interface{}
}

// createOnlyEtag is the hive's create-only etag (hive.CreateOnlyEtag, which this package cannot import).
const createOnlyEtag = "create-only: the record must not exist"

// NewProductGateway installs the gateway on api for the rest of the test.
func NewProductGateway(t *testing.T, api *FakeAPI, oid string) *ProductGateway {
	g := &ProductGateway{
		t: t, oid: oid,
		actions: map[string]func(map[string]interface{}) (int, interface{}){},
		records: map[string]map[string]interface{}{},
		routes:  map[string]interface{}{},
		Queries: map[string]url.Values{},
	}
	api.Handle(t, g.serve)
	return g
}

// Reply sets the answer to an extension action.
func (g *ProductGateway) Reply(action string, status int, body interface{}) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.actions[action] = func(map[string]interface{}) (int, interface{}) { return status, body }
}

// ReplyFunc sets a handler for an extension action. It runs under the gateway's lock, so it may call only the
// *Locked methods.
func (g *ProductGateway) ReplyFunc(action string, h func(data map[string]interface{}) (int, interface{})) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.actions[action] = h
}

// DeleteLocked removes a stored record, as another writer would; call it only from a *Locked hook.
func (g *ProductGateway) DeleteLocked(hive, key string) {
	delete(g.records, hive+"/"+key)
}

// SetEtagLocked changes a stored record's etag, as another writer would; call it only from a *Locked hook or a ReplyFunc handler.
func (g *ProductGateway) SetEtagLocked(hive, key, etag string) {
	if rec, ok := g.records[hive+"/"+key]; ok {
		rec["sys_mtd"] = map[string]interface{}{"etag": etag}
	}
}

// Route sets the answer to a GET of path (escaped, without the /v1 prefix).
func (g *ProductGateway) Route(path string, body interface{}) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.routes[path] = body
}

// Seed stores a record.
func (g *ProductGateway) Seed(hive, key string, data, usrMtd map[string]interface{}, etag string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if usrMtd == nil {
		usrMtd = map[string]interface{}{"enabled": true}
	}
	g.records[hive+"/"+key] = map[string]interface{}{"data": data, "usr_mtd": usrMtd, "sys_mtd": map[string]interface{}{"etag": etag}}
}

// Record returns a stored record, or nil.
func (g *ProductGateway) Record(hive, key string) map[string]interface{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.records[hive+"/"+key]
}

// Snapshot returns copies of the extension calls and hive writes so far.
func (g *ProductGateway) Snapshot() ([]ExtCall, []HiveWrite) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]ExtCall(nil), g.ExtCalls...), append([]HiveWrite(nil), g.HiveWrites...)
}

func (g *ProductGateway) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	g.mu.Lock()
	defer g.mu.Unlock()
	send := func(status int, v interface{}) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	path := r.URL.EscapedPath()
	if ext, ok := strings.CutPrefix(path, ExtensionRequestPathPrefix); ok {
		form, _ := url.ParseQuery(string(raw))
		if form.Get("oid") != g.oid {
			send(400, map[string]string{"error": "wrong oid " + form.Get("oid")})
			return
		}
		call := ExtCall{
			Extension:    ext,
			Action:       form.Get("action"),
			Impersonated: form.Get("impersonator_jwt") != "",
			NoRetry:      r.Header.Get("X-LC-No-Retry") == "true",
		}
		if err := json.Unmarshal([]byte(form.Get("data")), &call.Data); err != nil {
			send(400, map[string]string{"error": "data is not a JSON object"})
			return
		}
		g.ExtCalls = append(g.ExtCalls, call)
		h := g.actions[call.Action]
		if h == nil {
			send(200, map[string]interface{}{"data": map[string]interface{}{}})
			return
		}
		status, v := h(call.Data)
		if s, ok := v.(string); ok {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(s))
			return
		}
		send(status, v)
		return
	}
	rest, ok := strings.CutPrefix(path, "/v1/hive/")
	if !ok {
		rest = strings.TrimPrefix(path, "/v1/")
		if r.Method == http.MethodGet {
			if v, ok := g.routes[rest]; ok {
				g.Queries[rest] = r.URL.Query()
				send(200, v)
				return
			}
		}
		send(404, map[string]string{"error": "unexpected call " + r.Method + " " + path})
		return
	}
	parts := strings.Split(rest, "/")
	g.HiveCalls = append(g.HiveCalls, r.Method+" "+rest)
	if len(parts) < 2 || parts[1] != g.oid {
		send(404, map[string]string{"error": "unexpected hive call " + r.Method + " " + path})
		return
	}
	if len(parts) == 2 && r.Method == http.MethodGet {
		page := map[string]interface{}{}
		for key, rec := range g.records {
			if h, name, _ := strings.Cut(key, "/"); h == parts[0] {
				page[name] = rec
			}
		}
		send(200, page)
		return
	}
	if len(parts) == 3 && r.Method == http.MethodDelete {
		parts = append(parts, "data")
	}
	if len(parts) != 4 {
		send(404, map[string]string{"error": "unexpected hive call " + r.Method + " " + path})
		return
	}
	name, _ := url.PathUnescape(parts[2])
	key, kind := parts[0]+"/"+name, parts[3]
	rec, exists := g.records[key]
	switch {
	case r.Method == http.MethodGet && !exists:
		send(404, map[string]string{"error": "lc_error_code:RECORD_NOT_FOUND"})
	case r.Method == http.MethodGet:
		send(200, rec)
	case r.Method == http.MethodDelete:
		if !exists {
			send(404, map[string]string{"error": "lc_error_code:RECORD_NOT_FOUND"})
			return
		}
		delete(g.records, key)
		send(200, map[string]interface{}{})
	case r.Method == http.MethodPost && (kind == "data" || kind == "mtd"):
		form, _ := url.ParseQuery(string(raw))
		wr := HiveWrite{Hive: parts[0], Key: name, Kind: kind, Etag: form.Get("etag")}
		if gz := form.Get("gzdata"); gz != "" {
			wr.Data = decodeGzJSON(gz)
		} else if d := form.Get("data"); d != "" {
			_ = json.Unmarshal([]byte(d), &wr.Data)
		}
		if um := form.Get("usr_mtd"); um != "" {
			_ = json.Unmarshal([]byte(um), &wr.UsrMtd)
		}
		g.HiveWrites = append(g.HiveWrites, wr)
		if g.BeforeWriteLocked != nil {
			g.BeforeWriteLocked(wr)
			rec, exists = g.records[key]
		}
		if kind == "mtd" && !exists {
			send(404, map[string]string{"error": "lc_error_code:RECORD_NOT_FOUND"})
			return
		}
		if wr.Etag == createOnlyEtag {
			// A create-only write is refused when the record exists.
			if exists {
				send(409, map[string]string{"error": "lc_error_code:ETAG_MISMATCH"})
				return
			}
		} else if wr.Etag != "" && exists {
			// As in the hive (outside the Workflows hives), the etag is checked only against a stored record: a
			// write to a missing record is a plain create.
			current, _ := rec["sys_mtd"].(map[string]interface{})["etag"].(string)
			if current != wr.Etag {
				send(409, map[string]string{"error": "lc_error_code:ETAG_MISMATCH"})
				return
			}
		}
		usr := map[string]interface{}{"enabled": true}
		data := wr.Data
		if exists {
			usr, _ = rec["usr_mtd"].(map[string]interface{})
			if kind == "mtd" {
				data, _ = rec["data"].(map[string]interface{})
			}
		}
		if wr.UsrMtd != nil {
			usr = wr.UsrMtd
		}
		g.records[key] = map[string]interface{}{"data": data, "usr_mtd": usr, "sys_mtd": map[string]interface{}{"etag": "etag-" + strconv.Itoa(len(g.HiveWrites))}}
		send(200, map[string]interface{}{})
	default:
		send(404, map[string]string{"error": "unexpected hive call " + r.Method + " " + path})
	}
}

func decodeGzJSON(s string) map[string]interface{} {
	raw, _ := base64.StdEncoding.DecodeString(s)
	z, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	var out map[string]interface{}
	_ = json.NewDecoder(z).Decode(&out)
	return out
}
