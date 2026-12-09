package models

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/beego/beego/v2/core/logs"
)

func TestAlertBudgetResetsAtTheWindowAndCountsTheRest(t *testing.T) {
	b := &alertBudget{window: 10 * time.Minute, max: 2}
	t0 := time.Unix(1_000_000, 0)
	for i := 0; i < 2; i++ {
		if send, _ := b.take(t0); !send {
			t.Fatalf("alert %d within budget not sent", i)
		}
	}
	if send, n := b.take(t0.Add(time.Minute)); send || n != 1 {
		t.Errorf("over budget: send=%v suppressed=%d, want false 1", send, n)
	}
	if send, n := b.take(t0.Add(2 * time.Minute)); send || n != 2 {
		t.Errorf("over budget again: send=%v suppressed=%d, want false 2", send, n)
	}
	if send, _ := b.take(t0.Add(10*time.Minute - time.Nanosecond)); send {
		t.Error("sent just before the window ended")
	}
	if send, n := b.take(t0.Add(10 * time.Minute)); !send || n != 0 {
		t.Errorf("at the window's end: send=%v suppressed=%d, want a fresh window", send, n)
	}
}

func TestRecentKeysOncePerKeyPerPeriod(t *testing.T) {
	r := &recentKeys{every: time.Hour}
	t0 := time.Unix(1_000_000, 0)
	if !r.first("1/mismatch", t0) || r.first("1/mismatch", t0.Add(59*time.Minute)) {
		t.Error("the same key twice within the hour")
	}
	if !r.first("1/no_hash", t0) || !r.first("2/mismatch", t0) {
		t.Error("another reason or credential was held back")
	}
	if !r.first("1/mismatch", t0.Add(time.Hour)) {
		t.Error("the key was not let through after the hour")
	}
}

func TestLineBudgetPerCredential(t *testing.T) {
	b := &lineBudget{window: 10 * time.Minute, max: 2}
	t0 := time.Unix(1_000_000, 0)
	for i := 0; i < 2; i++ {
		if w, note := b.take(1, t0); !w || note != "" {
			t.Fatalf("line %d: write=%v note=%q", i, w, note)
		}
	}
	if w, note := b.take(1, t0); w || note == "" {
		t.Errorf("first over budget: write=%v note=%q, want a note that the rest is counted", w, note)
	}
	if w, note := b.take(1, t0); w || note != "" {
		t.Errorf("second over budget: write=%v note=%q, want silence", w, note)
	}
	if w, _ := b.take(2, t0); !w {
		t.Error("another credential's line was held back")
	}
	if w, note := b.take(1, t0.Add(10*time.Minute)); !w || note != "2 refusal lines not written in the last window" {
		t.Errorf("next window: write=%v note=%q", w, note)
	}
}

// The waiter cap answers busy at once; a free slot is taken; a freed slot serves the next.
func TestBcryptSlotsWaiterCapAndRelease(t *testing.T) {
	prevSlots, prevWaiters, prevWait := bcryptSlots, maxBcryptWaiters, bcryptWait
	defer func() { bcryptSlots, maxBcryptWaiters, bcryptWait = prevSlots, prevWaiters, prevWait }()
	bcryptSlots, maxBcryptWaiters, bcryptWait = make(chan struct{}, 1), 2, time.Second

	release, err := acquireBcryptSlot()
	if err != nil {
		t.Fatal(err)
	}
	// Two waiters fill the cap; a third is refused at once, without waiting.
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := acquireBcryptSlot()
			if err == nil {
				r()
			}
			results <- err
		}()
	}
	deadline := time.Now().Add(time.Second)
	for waitersNow() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	if _, err := acquireBcryptSlot(); !errors.Is(err, ErrLoginBusy) || time.Since(start) > 50*time.Millisecond {
		t.Errorf("third waiter: %v after %s, want ErrLoginBusy at once", err, time.Since(start))
	}
	release()
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Errorf("a waiter within the cap and the wait: %v", err)
		}
	}
	if waitersNow() != 0 {
		t.Errorf("%d waiters left counted", waitersNow())
	}
}

func waitersNow() int64 { return atomic.LoadInt64(&bcryptWaiters) }

// qa-1 on #10 (F2): only a true value turns step 1e's switch on; "false", "0" or a typo never does.
func TestTheHashOnlySwitchTakesOnlyATrueValue(t *testing.T) {
	cases := []struct {
		v         string
		on, valid bool
	}{
		{"1", true, true}, {"true", true, true}, {"TRUE", true, true}, {" yes ", true, true}, {"On", true, true},
		{"", false, true}, {"0", false, true}, {"false", false, true}, {"False", false, true}, {"no", false, true}, {"off", false, true},
		{"enabled", false, false}, {"2", false, false}, {"tru", false, false}, {"y", false, false},
	}
	for _, c := range cases {
		if on, valid := parseHashOnly(c.v); on != c.on || valid != c.valid {
			t.Errorf("%q: on=%v valid=%v, want %v %v", c.v, on, valid, c.on, c.valid)
		}
		t.Setenv(hashOnlyEnv, c.v)
		if got := hashOnly(); got != c.on {
			t.Errorf("%s=%q: hashOnly()=%v, want %v", hashOnlyEnv, c.v, got, c.on)
		}
	}
}

// qa-1's nit on #10: the Warn for a switch value that isn't a true one, and the mode line every
// service writes at start-up (routers' init), are asserted, not assumed.
func TestTheModeLineAndTheInvalidSwitchWarn(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "mode.log")
	if err := logs.SetLogger(logs.AdapterFile, fmt.Sprintf(`{"filename":%q,"level":7}`, file)); err != nil {
		t.Fatal(err)
	}
	defer logs.Reset()
	read := func() string { logs.GetBeeLogger().Flush(); b, _ := os.ReadFile(file); return string(b) }

	t.Setenv(hashOnlyEnv, "1")
	LogLoginMode()
	if !strings.Contains(read(), "token login mode: hash_only") {
		t.Error("no hash_only mode line")
	}
	t.Setenv(hashOnlyEnv, "")
	LogLoginMode()
	if !strings.Contains(read(), "token login mode: hash_and_plain_text") {
		t.Error("no default mode line")
	}

	hashOnlyWarnOnce = sync.Once{}
	t.Setenv(hashOnlyEnv, "enabled")
	if hashOnly() {
		t.Error("an invalid value turned hash-only on")
	}
	if !strings.Contains(read(), "TOKEN_LOGIN_HASH_ONLY has a value that is not a true one") {
		t.Error("no Warn for a value that is not a true one")
	}
}
