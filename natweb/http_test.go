//go:build linux

package natweb

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func apiRequest(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://manager.example"+path, strings.NewReader(body))
	if body != "" || method == http.MethodPost || method == http.MethodDelete {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func requireStatus(t *testing.T, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("HTTP status = %d, want %d: %s", w.Code, want, w.Body.String())
	}
}

func TestHTTPTaskLifecycle(t *testing.T) {
	m, r := newTestManager(t, "")
	h := m.Handler()
	w := apiRequest(h, http.MethodGet, "/api/tasks", "")
	requireStatus(t, w, http.StatusOK)
	var list struct {
		Storage string     `json:"storage"`
		Tasks   []taskView `json:"tasks"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.Storage != "memory" || list.Tasks == nil || len(list.Tasks) != 0 {
		t.Fatalf("unexpected initial response: %s", w.Body.String())
	}
	w = apiRequest(h, http.MethodPost, "/api/tasks", `{"name":"node","local":":26656"}`)
	requireStatus(t, w, http.StatusCreated)
	var task taskView
	if err := json.Unmarshal(w.Body.Bytes(), &task); err != nil {
		t.Fatal(err)
	}
	if task.ID == "" || !task.Enabled || task.Local != "0.0.0.0:26656" {
		t.Fatalf("unexpected created task: %s", w.Body.String())
	}
	first := r.next(t)
	first.publish("203.0.113.1:42000")
	awaitTask(t, m, task.ID, "running")
	w = apiRequest(h, http.MethodPost, "/api/tasks/"+task.ID+"/stop", "")
	requireStatus(t, w, http.StatusOK)
	requireCancelled(t, first)
	w = apiRequest(h, http.MethodPost, "/api/tasks/"+task.ID+"/start", "")
	requireStatus(t, w, http.StatusOK)
	second := r.next(t)
	w = apiRequest(h, http.MethodDelete, "/api/tasks/"+task.ID, "")
	requireStatus(t, w, http.StatusNoContent)
	if w.Body.Len() != 0 {
		t.Errorf("204 response contains a body: %s", w.Body.String())
	}
	requireCancelled(t, second)
	if got := m.snapshot(); len(got) != 0 {
		t.Fatalf("deleted task still listed: %+v", got)
	}
}

func TestHTTPRejectsInvalidRequests(t *testing.T) {
	m, r := newTestManager(t, "")
	h := m.Handler()
	for name, body := range map[string]string{
		"malformed":       `{`,
		"missing local":   `{"name":"node"}`,
		"invalid local":   `{"local":":0"}`,
		"unknown field":   `{"local":":26656","enabled":true}`,
		"multiple values": `{"local":":26656"} {"local":":26657"}`,
	} {
		t.Run(name, func(t *testing.T) {
			w := apiRequest(h, http.MethodPost, "/api/tasks", body)
			requireStatus(t, w, http.StatusBadRequest)
			var failure struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &failure); err != nil || failure.Error == "" {
				t.Fatalf("missing JSON error: %s (%v)", w.Body.String(), err)
			}
		})
	}
	request := httptest.NewRequest(http.MethodPost, "http://manager.example/api/tasks", strings.NewReader(`{"local":":26656"}`))
	request.Header.Set("Content-Type", "text/plain")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request)
	if w.Code != http.StatusBadRequest && w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("non-JSON content type accepted: %d %s", w.Code, w.Body.String())
	}
	w = apiRequest(h, http.MethodPost, "/api/tasks", `{"local":":26656","name":"`+strings.Repeat("x", 17000)+`"}`)
	if w.Code != http.StatusBadRequest && w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body accepted: %d %s", w.Code, w.Body.String())
	}
	w = apiRequest(h, http.MethodPost, "/api/tasks", `{"local":":26656"}`)
	requireStatus(t, w, http.StatusCreated)
	r.next(t)
	w = apiRequest(h, http.MethodPost, "/api/tasks", `{"local":"192.0.2.1:26656"}`)
	requireStatus(t, w, http.StatusConflict)
	for _, path := range []string{"/api/tasks/missing/start", "/api/tasks/missing/stop"} {
		requireStatus(t, apiRequest(h, http.MethodPost, path, ""), http.StatusNotFound)
	}
	requireStatus(t, apiRequest(h, http.MethodDelete, "/api/tasks/missing", ""), http.StatusNotFound)
}

func TestHTTPOriginProtection(t *testing.T) {
	m, r := newTestManager(t, "")
	h := m.Handler()
	for _, headers := range []map[string]string{
		{"Origin": "http://evil.example"},
		{"Sec-Fetch-Site": "cross-site"},
	} {
		req := httptest.NewRequest(http.MethodPost, "http://manager.example/api/tasks", strings.NewReader(`{"local":":26656"}`))
		req.Header.Set("Content-Type", "application/json")
		for key, value := range headers {
			req.Header.Set(key, value)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		requireStatus(t, w, http.StatusForbidden)
	}
	if len(m.snapshot()) != 0 {
		t.Fatal("cross-origin requests created a task")
	}
	req := httptest.NewRequest(http.MethodPost, "http://manager.example/api/tasks", strings.NewReader(`{"local":":26656"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://manager.example")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	requireStatus(t, w, http.StatusCreated)
	r.next(t)
}

func TestHTTPPageAndFileStorage(t *testing.T) {
	m, _ := newTestManager(t, filepath.Join(t.TempDir(), "tasks.json"))
	h := m.Handler()
	w := apiRequest(h, http.MethodGet, "/", "")
	requireStatus(t, w, http.StatusOK)
	if !strings.Contains(w.Header().Get("Content-Type"), "text/html") || !strings.Contains(strings.ToLower(w.Body.String()), "<!doctype html>") {
		t.Fatal("management page was not served as HTML")
	}
	w = apiRequest(h, http.MethodGet, "/api/tasks", "")
	requireStatus(t, w, http.StatusOK)
	var list struct {
		Storage string `json:"storage"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || list.Storage != "file" {
		t.Fatalf("unexpected storage mode: %s (%v)", w.Body.String(), err)
	}
}
