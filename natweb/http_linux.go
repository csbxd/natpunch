package natweb

import (
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
)

//go:embed index.html
var indexHTML []byte

// Handler serves the management page and its same-origin JSON API.
func (m *Manager) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(indexHTML)
	})
	mux.HandleFunc("GET /api/tasks", func(w http.ResponseWriter, r *http.Request) {
		storage := "memory"
		if m.file != "" {
			storage = "file"
		}
		writeJSON(w, http.StatusOK, struct {
			Storage string     `json:"storage"`
			Tasks   []taskView `json:"tasks"`
		}{storage, m.snapshot()})
	})
	mux.HandleFunc("POST /api/tasks", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Name  string `json:"name"`
			Local string `json:"local"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			writeError(w, http.StatusBadRequest, "请求须包含有效的 JSON 任务配置")
			return
		}
		if err := decoder.Decode(new(any)); err != io.EOF {
			writeError(w, http.StatusBadRequest, "请求只能包含一个 JSON 对象")
			return
		}
		task, err := m.create(input.Name, input.Local)
		respondTask(w, http.StatusCreated, task, err)
	})
	for path, enabled := range map[string]bool{"start": true, "stop": false} {
		mux.HandleFunc("POST /api/tasks/{id}/"+path, func(w http.ResponseWriter, r *http.Request) {
			task, err := m.setEnabled(r.PathValue("id"), enabled)
			respondTask(w, http.StatusOK, task, err)
		})
	}
	mux.HandleFunc("DELETE /api/tasks/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := m.delete(r.PathValue("id")); err != nil {
			respondError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	protection := http.NewCrossOriginProtection()
	protection.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusForbidden, "不允许跨站修改任务")
	}))
	protected := protection.Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		if r.Method == http.MethodPost || r.Method == http.MethodDelete {
			contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || contentType != "application/json" {
				writeError(w, http.StatusUnsupportedMediaType, "请使用 application/json 请求")
				return
			}
		}
		protected.ServeHTTP(w, r)
	})
}

func respondTask(w http.ResponseWriter, status int, task taskView, err error) {
	if err != nil {
		respondError(w, err)
		return
	}
	writeJSON(w, status, task)
}

func respondError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, errInvalid):
		status = http.StatusBadRequest
	case errors.Is(err, errConflict):
		status = http.StatusConflict
	case errors.Is(err, errNotFound):
		status = http.StatusNotFound
	case errors.Is(err, errClosed):
		status = http.StatusServiceUnavailable
	}
	writeError(w, status, err.Error())
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
	}{message})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
