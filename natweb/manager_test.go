//go:build linux

package natweb

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testRun struct {
	local   string
	ctx     context.Context
	publish func(string)
	result  chan error
}

type testRunner struct{ calls chan *testRun }

func newTestRunner() *testRunner { return &testRunner{calls: make(chan *testRun, 16)} }

func (r *testRunner) run(ctx context.Context, local string, publish func(string)) error {
	call := &testRun{local: local, ctx: ctx, publish: publish, result: make(chan error, 1)}
	r.calls <- call
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-call.result:
		return err
	}
}

func (r *testRunner) next(t *testing.T) *testRun {
	t.Helper()
	select {
	case call := <-r.calls:
		return call
	case <-time.After(3 * time.Second):
		t.Fatal("runner was not started")
		return nil
	}
}

func newTestManager(t *testing.T, file string) (*Manager, *testRunner) {
	t.Helper()
	r := newTestRunner()
	m, err := newManager(file, r.run)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	})
	return m, r
}

func requireCancelled(t *testing.T, call *testRun) {
	t.Helper()
	select {
	case <-call.ctx.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("runner context was not cancelled")
	}
}

func awaitTask(t *testing.T, m *Manager, id, status string) taskView {
	t.Helper()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		for _, task := range m.snapshot() {
			if task.ID == id && task.Status == status {
				return task
			}
		}
		select {
		case <-deadline.C:
			t.Fatalf("task %s did not become %s: %+v", id, status, m.snapshot())
		case <-tick.C:
		}
	}
}

func TestManagerLifecycle(t *testing.T) {
	m, r := newTestManager(t, "")
	task, err := m.create("  node  ", ":26656")
	if err != nil {
		t.Fatal(err)
	}
	if task.ID == "" || task.Name != "node" || task.Local != "0.0.0.0:26656" || !task.Enabled {
		t.Fatalf("unexpected created task: %+v", task)
	}
	first := r.next(t)
	if first.local != task.Local {
		t.Fatalf("runner local = %q, want %q", first.local, task.Local)
	}
	first.publish("203.0.113.1:42000")
	running := awaitTask(t, m, task.ID, "running")
	if running.PublicAddress != "203.0.113.1:42000" || running.LastSuccess == nil || running.LastError != "" {
		t.Fatalf("unexpected running state: %+v", running)
	}
	stopped, err := m.setEnabled(task.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if stopped.Enabled || stopped.Status != "stopped" {
		t.Fatalf("unexpected stopped task: %+v", stopped)
	}
	requireCancelled(t, first)
	// A late callback from the previous run must not revive a stopped task.
	first.publish("203.0.113.1:49999")
	if got := m.snapshot()[0]; got.Status != "stopped" || got.PublicAddress == "203.0.113.1:49999" {
		t.Fatalf("stale callback changed stopped task: %+v", got)
	}
	if _, err := m.setEnabled(task.ID, true); err != nil {
		t.Fatal(err)
	}
	second := r.next(t)
	second.result <- errors.New("probe failed")
	failed := awaitTask(t, m, task.ID, "error")
	if !failed.Enabled || !strings.Contains(failed.LastError, "probe failed") {
		t.Fatalf("runtime failure lost desired state/error: %+v", failed)
	}
	if _, err := m.setEnabled(task.ID, true); err != nil {
		t.Fatal(err)
	}
	third := r.next(t)
	third.publish("203.0.113.1:43000")
	retried := awaitTask(t, m, task.ID, "running")
	if retried.LastError != "" || retried.PublicAddress != "203.0.113.1:43000" {
		t.Fatalf("retry retained stale runtime state: %+v", retried)
	}
	if err := m.delete(task.ID); err != nil {
		t.Fatal(err)
	}
	requireCancelled(t, third)
	if got := m.snapshot(); len(got) != 0 {
		t.Fatalf("deleted task remains: %+v", got)
	}
	if _, err := m.create("", ":26657"); err != nil {
		t.Fatal(err)
	}
	last := r.next(t)
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	requireCancelled(t, last)
}

func TestManagerValidationAndEndpointConflicts(t *testing.T) {
	m, _ := newTestManager(t, "")
	for _, local := range []string{"", "26656", ":0", ":65536", ":-1", "example.com:26656", "[::1]:26656", "1.2.3.999:26656"} {
		if _, err := m.create("", local); err == nil {
			t.Errorf("create accepted invalid local %q", local)
		}
	}
	if _, err := m.create(strings.Repeat("名", 81), ":26656"); err == nil {
		t.Error("create accepted a name longer than 80 runes")
	}
	first, err := m.create("", "192.0.2.1:26656")
	if err != nil {
		t.Fatal(err)
	}
	if first.Name != first.Local {
		t.Fatalf("default name = %q, want local %q", first.Name, first.Local)
	}
	for _, local := range []string{"192.0.2.1:26656", ":26656", "0.0.0.0:26656"} {
		if _, err := m.create("", local); err == nil {
			t.Errorf("create accepted overlapping local %q", local)
		}
	}
	if _, err := m.create("", "192.0.2.2:26656"); err != nil {
		t.Fatalf("distinct explicit source IPs should coexist: %v", err)
	}
	if _, err := m.create("", ":26657"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.create("", "192.0.2.1:26657"); err == nil {
		t.Error("create accepted explicit source overlapping an existing wildcard")
	}
}

func TestManagerPersistenceAndRestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "tasks.json")
	m, r := newTestManager(t, file)
	on, err := m.create("enabled", ":26656")
	if err != nil {
		t.Fatal(err)
	}
	first := r.next(t)
	first.publish("203.0.113.1:42000")
	awaitTask(t, m, on.ID, "running")
	off, err := m.create("disabled", ":26657")
	if err != nil {
		t.Fatal(err)
	}
	second := r.next(t)
	if _, err := m.setEnabled(off.ID, false); err != nil {
		t.Fatal(err)
	}
	requireCancelled(t, second)
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	requireCancelled(t, first)
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var saved []taskConfig
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved) != 2 {
		t.Fatalf("saved tasks = %+v", saved)
	}
	for _, cfg := range saved {
		if cfg.Enabled != (cfg.ID == on.ID) {
			t.Errorf("shutdown changed desired enabled state: %+v", cfg)
		}
	}
	if strings.Contains(string(data), "203.0.113.1") || strings.Contains(string(data), "lastSuccess") {
		t.Fatalf("persistence includes runtime state: %s", data)
	}
	restored, restarted := newTestManager(t, file)
	call := restarted.next(t)
	if call.local != on.Local {
		t.Fatalf("restored wrong enabled task: %s", call.local)
	}
	for _, task := range restored.snapshot() {
		if task.PublicAddress != "" || task.LastSuccess != nil || task.LastError != "" {
			t.Errorf("restored stale runtime state: %+v", task)
		}
		if task.ID == off.ID && (task.Enabled || task.Status != "stopped") {
			t.Errorf("disabled task was restarted: %+v", task)
		}
	}
	select {
	case extra := <-restarted.calls:
		t.Fatalf("unexpected runner for disabled task: %s", extra.local)
	default:
	}
}

func TestManagerSaveFailureLeavesTasksUnchanged(t *testing.T) {
	m, r := newTestManager(t, filepath.Join(t.TempDir(), "tasks.json"))
	on, err := m.create("enabled", ":26656")
	if err != nil {
		t.Fatal(err)
	}
	active := r.next(t)
	off, err := m.create("disabled", ":26657")
	if err != nil {
		t.Fatal(err)
	}
	r.next(t)
	if _, err := m.setEnabled(off.ID, false); err != nil {
		t.Fatal(err)
	}
	// A regular file cannot be atomically renamed over this directory.
	m.file = t.TempDir()
	if _, err := m.create("new", ":26658"); err == nil {
		t.Error("create succeeded despite failed persistence")
	}
	if _, err := m.setEnabled(off.ID, true); err == nil {
		t.Error("start succeeded despite failed persistence")
	}
	if _, err := m.setEnabled(on.ID, false); err == nil {
		t.Error("stop succeeded despite failed persistence")
	}
	if err := m.delete(on.ID); err == nil {
		t.Error("delete succeeded despite failed persistence")
	}
	if got := m.snapshot(); len(got) != 2 {
		t.Fatalf("failed save changed task count: %+v", got)
	} else {
		for _, task := range got {
			if task.Enabled != (task.ID == on.ID) {
				t.Errorf("failed save changed task state: %+v", task)
			}
		}
	}
	select {
	case <-active.ctx.Done():
		t.Error("failed save stopped the active runner")
	default:
	}
	select {
	case extra := <-r.calls:
		t.Errorf("failed save started runner: %s", extra.local)
	default:
	}
}

func TestManagerRejectsInvalidSavedConfiguration(t *testing.T) {
	for name, data := range map[string]string{
		"invalid JSON":  `[`,
		"empty ID":      `[{"id":"","local":":26656","enabled":true}]`,
		"invalid local": `[{"id":"a","local":":0","enabled":true}]`,
		"duplicate ID":  `[{"id":"a","local":":26656","enabled":true},{"id":"a","local":":26657","enabled":true}]`,
		"overlap":       `[{"id":"a","local":":26656","enabled":true},{"id":"b","local":"192.0.2.1:26656","enabled":true}]`,
	} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "tasks.json")
			if err := os.WriteFile(file, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			r := newTestRunner()
			m, err := newManager(file, r.run)
			if err == nil {
				_ = m.Close()
				t.Fatal("accepted invalid saved configuration")
			}
			select {
			case call := <-r.calls:
				t.Fatalf("started %s before validating all saved configuration", call.local)
			default:
			}
		})
	}
}

func TestManagerConcurrentControls(t *testing.T) {
	var active atomic.Int32
	m, err := newManager("", func(ctx context.Context, local string, publish func(string)) error {
		if n := active.Add(1); n != 1 {
			t.Errorf("concurrent runners for one task: %d", n)
		}
		defer active.Add(-1)
		publish("203.0.113.1:42000")
		<-ctx.Done()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.create("", ":26656")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for worker := 0; worker < 3; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if _, err := m.setEnabled(task.ID, i%2 == 0); err != nil {
					t.Error(err)
				}
				if len(m.snapshot()) != 1 {
					t.Error("concurrent controls changed task count")
				}
			}
		}()
	}
	wg.Wait()
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if n := active.Load(); n != 0 {
		t.Fatalf("runners remain after Close: %d", n)
	}
}
