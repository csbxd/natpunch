package natweb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

var (
	errInvalid  = errors.New("配置无效")
	errConflict = errors.New("该本地地址和端口已有任务")
	errNotFound = errors.New("任务不存在")
	errClosed   = errors.New("管理服务正在关闭")
)

type taskConfig struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Local   string `json:"local"`
	Enabled bool   `json:"enabled"`
}

type taskView struct {
	taskConfig
	Status        string     `json:"status"`
	PublicAddress string     `json:"public_address,omitempty"`
	LastSuccess   *time.Time `json:"last_success,omitempty"`
	LastError     string     `json:"last_error,omitempty"`
}

type execution struct {
	cancel context.CancelFunc
	done   chan struct{}
	err    error // Read only after done is closed.
}

type task struct {
	view taskView
	run  *execution
}

// Manager owns the task configurations and running probes. An empty file path
// keeps configurations only in memory; a file restores enabled tasks on startup.
type Manager struct {
	ops      sync.Mutex // Serializes configuration changes and start/stop operations.
	mu       sync.Mutex // Protects views and execution pointers, including callbacks.
	file     string
	tasks    []*task
	run      func(context.Context, string, func(string)) error
	closed   bool
	closeErr error
}

func New(file string) (*Manager, error) { return newManager(file, runRaw) }

func newManager(file string, run func(context.Context, string, func(string)) error) (*Manager, error) {
	m := &Manager{file: file, run: run}
	if file != "" {
		f, err := os.Open(file)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("读取任务文件: %w", err)
		}
		if err == nil {
			defer f.Close()
			var configs []taskConfig
			decoder := json.NewDecoder(f)
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&configs); err != nil {
				return nil, fmt.Errorf("读取任务配置: %w", err)
			}
			if err := decoder.Decode(new(any)); err != io.EOF || configs == nil {
				return nil, errors.New("任务文件必须包含一个 JSON 数组")
			}
			ids := make(map[string]bool)
			for _, cfg := range configs {
				if cfg.ID == "" || len(cfg.ID) > 64 || strings.IndexFunc(cfg.ID, func(r rune) bool {
					return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_')
				}) >= 0 || ids[cfg.ID] {
					return nil, errors.New("任务文件包含无效或重复的 ID")
				}
				cfg.Name, cfg.Local, err = normalizeTask(cfg.Name, cfg.Local)
				if err != nil {
					return nil, fmt.Errorf("任务 %s: %w", cfg.ID, err)
				}
				if m.overlaps(cfg.Local) {
					return nil, fmt.Errorf("任务 %s: %w", cfg.ID, errConflict)
				}
				ids[cfg.ID] = true
				m.tasks = append(m.tasks, &task{view: taskView{taskConfig: cfg, Status: "stopped"}})
			}
		}
	}
	// Validate the entire file before starting any probe.
	for _, t := range m.tasks {
		if t.view.Enabled {
			m.launch(t)
		}
	}
	return m, nil
}

func normalizeTask(name, local string) (string, string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(local))
	if err != nil {
		return "", "", fmt.Errorf("%w: 本地地址须为 IPv4:端口", errInvalid)
	}
	if host == "" {
		host = "0.0.0.0"
	}
	ip, err := netip.ParseAddr(host)
	n, portErr := strconv.Atoi(port)
	if err != nil || !ip.Is4() || ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || portErr != nil || n < 1 || n > 65535 {
		return "", "", fmt.Errorf("%w: 请使用本地 IPv4 地址和 1–65535 的端口", errInvalid)
	}
	local = netip.AddrPortFrom(ip, uint16(n)).String()
	name = strings.TrimSpace(name)
	if utf8.RuneCountInString(name) > 80 {
		return "", "", fmt.Errorf("%w: 名称不能超过 80 个字符", errInvalid)
	}
	if name == "" {
		name = local
	}
	return name, local, nil
}

// Configuration reads below are serialized by ops. Runtime callbacks only
// change status fields, and never modify configurations or the task list.
func (m *Manager) overlaps(local string) bool {
	addr := netip.MustParseAddrPort(local)
	for _, t := range m.tasks {
		other := netip.MustParseAddrPort(t.view.Local)
		if addr.Port() == other.Port() && (addr.Addr() == other.Addr() || addr.Addr().IsUnspecified() || other.Addr().IsUnspecified()) {
			return true
		}
	}
	return false
}

func (m *Manager) configs() []taskConfig {
	result := make([]taskConfig, 0, len(m.tasks))
	for _, t := range m.tasks {
		result = append(result, t.view.taskConfig)
	}
	return result
}

func (m *Manager) find(id string) (*task, int, error) {
	if m.closed {
		return nil, 0, errClosed
	}
	for i, t := range m.tasks {
		if t.view.ID == id {
			return t, i, nil
		}
	}
	return nil, 0, errNotFound
}

func (m *Manager) create(name, local string) (taskView, error) {
	name, local, err := normalizeTask(name, local)
	if err != nil {
		return taskView{}, err
	}
	m.ops.Lock()
	defer m.ops.Unlock()
	if m.closed {
		return taskView{}, errClosed
	}
	if m.overlaps(local) {
		return taskView{}, errConflict
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return taskView{}, err
	}
	cfg := taskConfig{ID: hex.EncodeToString(id[:]), Name: name, Local: local, Enabled: true}
	if err := m.save(append(m.configs(), cfg)); err != nil {
		return taskView{}, err
	}
	t := &task{view: taskView{taskConfig: cfg, Status: "stopped"}}
	m.mu.Lock()
	m.tasks = append(m.tasks, t)
	m.mu.Unlock()
	m.launch(t)
	return m.view(t), nil
}

func (m *Manager) setEnabled(id string, enabled bool) (taskView, error) {
	m.ops.Lock()
	defer m.ops.Unlock()
	t, i, err := m.find(id)
	if err != nil {
		return taskView{}, err
	}
	configs := m.configs()
	configs[i].Enabled = enabled
	if err := m.save(configs); err != nil {
		return taskView{}, err
	}
	m.mu.Lock()
	t.view.Enabled = enabled
	m.mu.Unlock()
	if err := m.stop(t); err != nil {
		return m.view(t), err
	}
	if enabled {
		m.launch(t)
	}
	return m.view(t), nil
}

func (m *Manager) delete(id string) error {
	m.ops.Lock()
	defer m.ops.Unlock()
	t, i, err := m.find(id)
	if err != nil {
		return err
	}
	configs := m.configs()
	configs = append(configs[:i], configs[i+1:]...)
	if err := m.save(configs); err != nil {
		return err
	}
	err = m.stop(t)
	m.mu.Lock()
	m.tasks = append(m.tasks[:i], m.tasks[i+1:]...)
	m.mu.Unlock()
	return err
}

func (m *Manager) launch(t *task) {
	ctx, cancel := context.WithCancel(context.Background())
	run := &execution{cancel: cancel, done: make(chan struct{})}
	m.mu.Lock()
	t.run = run
	t.view.Status, t.view.PublicAddress, t.view.LastError = "starting", "", ""
	t.view.LastSuccess = nil
	local := t.view.Local
	m.mu.Unlock()
	go func() {
		defer close(run.done)
		defer cancel()
		run.err = m.run(ctx, local, func(addr string) {
			m.mu.Lock()
			defer m.mu.Unlock()
			if t.run != run || ctx.Err() != nil {
				return
			}
			now := time.Now()
			t.view.Status, t.view.PublicAddress, t.view.LastError = "running", addr, ""
			t.view.LastSuccess = &now
		})
		if run.err == context.Canceled && ctx.Err() != nil {
			run.err = nil
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if t.run == run {
			t.run = nil
			t.view.Status = "error"
			t.view.LastError = "探测已结束，请重试"
			if run.err != nil {
				t.view.LastError = run.err.Error()
			}
		}
	}()
}

func (m *Manager) stop(t *task) error {
	m.mu.Lock()
	run := t.run
	t.run = nil // Ignore late publications from the old execution.
	t.view.Status, t.view.PublicAddress, t.view.LastError = "stopped", "", ""
	t.view.LastSuccess = nil
	m.mu.Unlock()
	if run == nil {
		return nil
	}
	run.cancel()
	<-run.done
	if run.err != nil {
		m.mu.Lock()
		t.view.Status, t.view.LastError = "error", run.err.Error()
		m.mu.Unlock()
	}
	return run.err
}

func (m *Manager) view(t *task) taskView {
	m.mu.Lock()
	defer m.mu.Unlock()
	return t.view
}

func (m *Manager) snapshot() []taskView {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make([]taskView, 0, len(m.tasks))
	for _, t := range m.tasks {
		result = append(result, t.view)
	}
	return result
}

// Close releases running probes without changing which tasks are enabled in
// the saved configuration. Repeated calls are safe.
func (m *Manager) Close() error {
	m.ops.Lock()
	defer m.ops.Unlock()
	if !m.closed {
		m.closed = true
		for _, t := range m.tasks {
			m.closeErr = errors.Join(m.closeErr, m.stop(t))
		}
	}
	return m.closeErr
}

func (m *Manager) save(configs []taskConfig) error {
	if m.file == "" {
		return nil
	}
	data, err := json.MarshalIndent(configs, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(m.file), ".natpunch-*.json")
	if err != nil {
		return fmt.Errorf("保存任务失败: %w", err)
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("保存任务失败: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("保存任务失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("保存任务失败: %w", err)
	}
	if err := os.Rename(tmp.Name(), m.file); err != nil {
		return fmt.Errorf("保存任务失败: %w", err)
	}
	return nil
}
