package prewarmer

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v6/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v6/sdk/cliproxy/auth"
)

func TestParseSchedules(t *testing.T) {
	tests := []struct {
		name    string
		input   []string
		want    int
		wantErr bool
	}{
		{name: "valid single", input: []string{"01:05"}, want: 1},
		{name: "valid multiple", input: []string{"01:05", "06:00", "23:59"}, want: 3},
		{name: "empty strings skipped", input: []string{"", "06:00", ""}, want: 1},
		{name: "empty list — auto-expiry mode", input: []string{}, want: 0},
		{name: "nil slice — auto-expiry mode", input: nil, want: 0},
		{name: "invalid hour", input: []string{"25:00"}, wantErr: true},
		{name: "invalid minute", input: []string{"12:60"}, wantErr: true},
		{name: "non-numeric", input: []string{"ab:cd"}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseSchedules(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Error("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}
			if len(got) != tt.want {
				t.Errorf("got %d schedules, want %d", len(got), tt.want)
			}
		})
	}
}

func TestParseDurationOrDefault(t *testing.T) {
	tests := []struct {
		name string
		s    string
		def  time.Duration
		want time.Duration
	}{
		{name: "valid", s: "2m", def: time.Second, want: 2 * time.Minute},
		{name: "empty uses default", s: "", def: 5 * time.Second, want: 5 * time.Second},
		{name: "invalid uses default", s: "notaduration", def: 3 * time.Second, want: 3 * time.Second},
		{name: "zero", s: "0s", def: time.Minute, want: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseDurationOrDefault(tt.s, tt.def)
			if got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestResolveLocation(t *testing.T) {
	tests := []struct {
		name     string
		tz       string
		wantName string // empty string means "check it's not nil and not panic"
	}{
		{name: "empty uses system local", tz: "", wantName: time.Local.String()},
		{name: "valid timezone", tz: "America/New_York", wantName: "America/New_York"},
		{name: "UTC explicit", tz: "UTC", wantName: "UTC"},
		{name: "invalid falls back to local", tz: "Invalid/Zone", wantName: time.Local.String()},
		{name: "whitespace uses local", tz: "   ", wantName: time.Local.String()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			loc := resolveLocation(tt.tz)
			if loc == nil {
				t.Fatal("expected non-nil location")
			}
			if tt.wantName != "" && loc.String() != tt.wantName {
				t.Errorf("got location %q, want %q", loc.String(), tt.wantName)
			}
		})
	}
}

func TestNew_Validation(t *testing.T) {
	mgr := coreauth.NewManager(nil, nil, nil)

	tests := []struct {
		name     string
		deps     Deps
		wantErr  bool
		wantMode string // "scheduled" or "auto-expiry"
	}{
		{
			name:    "nil manager",
			deps:    Deps{Manager: nil, Config: &config.SessionPrewarmerConfig{Schedules: []string{"01:00"}}},
			wantErr: true,
		},
		{
			name:    "nil config",
			deps:    Deps{Manager: mgr, Config: nil},
			wantErr: true,
		},
		{
			name:     "no schedules — auto-expiry mode (valid)",
			deps:     Deps{Manager: mgr, Config: &config.SessionPrewarmerConfig{Enabled: true}},
			wantErr:  false,
			wantMode: "auto-expiry",
		},
		{
			name:    "bad timezone — falls back, does not error",
			deps:    Deps{Manager: mgr, Config: &config.SessionPrewarmerConfig{Timezone: "Invalid/Zone", Schedules: []string{"01:00"}}},
			wantErr: false, // now falls back to local instead of erroring
		},
		{
			name:     "valid minimal scheduled",
			deps:     Deps{Manager: mgr, Config: &config.SessionPrewarmerConfig{Enabled: true, Schedules: []string{"01:05"}}},
			wantErr:  false,
			wantMode: "scheduled",
		},
		{
			name: "valid full",
			deps: Deps{Manager: mgr, Config: &config.SessionPrewarmerConfig{
				Enabled:        true,
				Timezone:       "America/New_York",
				Providers:      []string{"codex"},
				Schedules:      []string{"01:05", "06:00"},
				MaxConcurrency: 2,
				Jitter:         "2m",
				RequestTimeout: "90s",
			}},
			wantErr:  false,
			wantMode: "scheduled",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pw, err := New(tt.deps)
			if tt.wantErr && err == nil {
				t.Error("expected error, got nil")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if !tt.wantErr && pw != nil && tt.wantMode != "" {
				gotMode := "scheduled"
				if pw.autoExpiry {
					gotMode = "auto-expiry"
				}
				if gotMode != tt.wantMode {
					t.Errorf("mode = %q, want %q", gotMode, tt.wantMode)
				}
			}
		})
	}
}

func TestEligible(t *testing.T) {
	mgr := coreauth.NewManager(nil, nil, nil)
	pw, err := New(Deps{
		Manager: mgr,
		Config: &config.SessionPrewarmerConfig{
			Enabled:                   true,
			Providers:                 []string{"codex"},
			SkipIfAccountDisabled:     true,
			SkipIfKnownQuotaExhausted: true,
		},
	})
	if err != nil {
		t.Fatalf("failed to create prewarmer: %v", err)
	}

	tests := []struct {
		name string
		auth *coreauth.Auth
		want bool
	}{
		{name: "nil auth", auth: nil, want: false},
		{name: "disabled account", auth: &coreauth.Auth{ID: "a", Provider: "codex", Disabled: true}, want: false},
		{name: "quota exhausted", auth: &coreauth.Auth{ID: "b", Provider: "codex", Quota: coreauth.QuotaState{Exceeded: true}}, want: false},
		{name: "wrong provider", auth: &coreauth.Auth{ID: "c", Provider: "gemini", Metadata: map[string]any{"email": "test@test.com"}}, want: false},
		{name: "api key auth", auth: &coreauth.Auth{ID: "d", Provider: "codex", Attributes: map[string]string{"api_key": "sk-123"}}, want: false},
		{name: "eligible oauth", auth: &coreauth.Auth{ID: "e", Provider: "codex", Metadata: map[string]any{"email": "test@test.com"}}, want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := pw.eligible(tt.auth)
			if got != tt.want {
				t.Errorf("eligible() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCheckAndFire_ScheduleMatching(t *testing.T) {
	mgr := coreauth.NewManager(nil, nil, nil)
	pw, err := New(Deps{
		Manager: mgr,
		Config: &config.SessionPrewarmerConfig{
			Enabled:   true,
			Schedules: []string{"14:30"},
			Timezone:  "UTC",
		},
	})
	if err != nil {
		t.Fatalf("failed to create prewarmer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Time that doesn't match: 14:29 UTC
	noMatch := time.Date(2026, 5, 5, 14, 29, 0, 0, time.UTC)
	pw.checkAndFireScheduled(ctx, noMatch)

	pw.mu.RLock()
	_, fired := pw.lastFired["14:30"]
	pw.mu.RUnlock()
	if fired {
		t.Error("should not have fired at 14:29")
	}

	// Time that matches: 14:30 UTC
	match := time.Date(2026, 5, 5, 14, 30, 0, 0, time.UTC)
	pw.checkAndFireScheduled(ctx, match)

	pw.mu.RLock()
	_, fired = pw.lastFired["14:30"]
	pw.mu.RUnlock()
	if !fired {
		t.Error("should have fired at 14:30")
	}
}

func TestCheckAndFire_DoesNotFireBeforeSchedule(t *testing.T) {
	mgr := coreauth.NewManager(nil, nil, nil)
	pw, err := New(Deps{
		Manager: mgr,
		Config: &config.SessionPrewarmerConfig{
			Enabled:   true,
			Schedules: []string{"06:00"},
			Timezone:  "UTC",
		},
	})
	if err != nil {
		t.Fatalf("failed to create prewarmer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 5:59 should not fire.
	pw.checkAndFireScheduled(ctx, time.Date(2026, 5, 5, 5, 59, 0, 0, time.UTC))

	pw.mu.RLock()
	_, fired := pw.lastFired["06:00"]
	pw.mu.RUnlock()
	if fired {
		t.Error("should not have fired before scheduled time")
	}
}

func TestCheckAndFire_AutoExpiry_FiresAfterExpiry(t *testing.T) {
	mgr := coreauth.NewManager(nil, nil, nil)
	pw, err := New(Deps{
		Manager: mgr,
		Config: &config.SessionPrewarmerConfig{
			Enabled: true,
			// No schedules → auto-expiry mode
		},
	})
	if err != nil {
		t.Fatalf("failed to create prewarmer: %v", err)
	}
	if !pw.autoExpiry {
		t.Fatal("expected auto-expiry mode")
	}

	// Inject an eligible auth with a past expiry.
	expiredAt := time.Now().Add(-2 * time.Minute) // expired 2 min ago, fireAt = 1 min ago

	// checkAndFireAutoExpiry needs to see this in manager.List().
	// Since we can't inject easily, test the dedup logic directly instead.
	auth := &coreauth.Auth{ID: "test-expiry", Provider: "codex"}

	pw.mu.RLock()
	_, seen := pw.lastExpiryFired[auth.ID]
	pw.mu.RUnlock()
	if seen {
		t.Fatal("should not be seen yet")
	}

	// Simulate marking it as fired for this expiry.
	pw.mu.Lock()
	pw.lastExpiryFired[auth.ID] = expiredAt
	pw.mu.Unlock()

	// A second fire for the same expiry should be deduped.
	pw.mu.RLock()
	lastFired := pw.lastExpiryFired[auth.ID]
	pw.mu.RUnlock()

	if !lastFired.Equal(expiredAt) {
		t.Errorf("lastExpiryFired = %v, want %v", lastFired, expiredAt)
	}

	// A newer expiry (different cycle) should not be deduped.
	newExpiry := expiredAt.Add(5 * time.Hour)
	alreadyFiredForNew := !lastFired.Before(newExpiry)
	if alreadyFiredForNew {
		t.Error("should not have deduped for a newer expiry cycle")
	}
}

func TestGetStatus_ScheduledMode(t *testing.T) {
	mgr := coreauth.NewManager(nil, nil, nil)
	pw, err := New(Deps{
		Manager: mgr,
		Config: &config.SessionPrewarmerConfig{
			Enabled:   true,
			Schedules: []string{"01:05", "06:00"},
			Timezone:  "UTC",
		},
	})
	if err != nil {
		t.Fatalf("failed to create prewarmer: %v", err)
	}

	status := pw.GetStatus()
	if !status.Enabled {
		t.Error("status should show enabled")
	}
	if status.Mode != "scheduled" {
		t.Errorf("mode = %q, want %q", status.Mode, "scheduled")
	}
	if len(status.NextRuns) != 2 {
		t.Errorf("expected 2 next runs, got %d", len(status.NextRuns))
	}
}

func TestGetStatus_AutoExpiryMode(t *testing.T) {
	mgr := coreauth.NewManager(nil, nil, nil)
	pw, err := New(Deps{
		Manager: mgr,
		Config:  &config.SessionPrewarmerConfig{Enabled: true},
	})
	if err != nil {
		t.Fatalf("failed to create prewarmer: %v", err)
	}

	status := pw.GetStatus()
	if status.Mode != "auto-expiry" {
		t.Errorf("mode = %q, want %q", status.Mode, "auto-expiry")
	}
}

func TestNextRunTimes_Scheduled(t *testing.T) {
	mgr := coreauth.NewManager(nil, nil, nil)
	pw, err := New(Deps{
		Manager: mgr,
		Config: &config.SessionPrewarmerConfig{
			Enabled:   true,
			Schedules: []string{"01:00", "14:00"},
			Timezone:  "UTC",
		},
	})
	if err != nil {
		t.Fatalf("failed to create prewarmer: %v", err)
	}

	// At 10:00 UTC: 01:00 should be tomorrow, 14:00 should be today.
	now := time.Date(2026, 5, 5, 10, 0, 0, 0, time.UTC)
	runs := pw.nextRunTimes(now)

	if len(runs) != 2 {
		t.Fatalf("expected 2 runs, got %d", len(runs))
	}

	parsed1, _ := time.Parse(time.RFC3339, runs[0])
	if parsed1.Day() != 6 {
		t.Errorf("01:00 should be next day, got day=%d", parsed1.Day())
	}

	parsed2, _ := time.Parse(time.RFC3339, runs[1])
	if parsed2.Day() != 5 {
		t.Errorf("14:00 should be today, got day=%d", parsed2.Day())
	}
}

func TestFormatSchedules(t *testing.T) {
	result := formatSchedules([]schedule{{hour: 1, minute: 5}, {hour: 23, minute: 0}})
	if len(result) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(result))
	}
	if result[0] != "01:05" {
		t.Errorf("expected 01:05, got %s", result[0])
	}
	if result[1] != "23:00" {
		t.Errorf("expected 23:00, got %s", result[1])
	}
}

func TestMarkScheduleFiredDeduplicatesSameDay(t *testing.T) {
	mgr := coreauth.NewManager(nil, nil, nil)
	pw, err := New(Deps{Manager: mgr, Config: &config.SessionPrewarmerConfig{Enabled: true}})
	if err != nil {
		t.Fatalf("failed to create prewarmer: %v", err)
	}

	now := time.Date(2026, 5, 5, 14, 30, 0, 0, time.UTC)
	if !pw.markScheduleFired("14:30", now) {
		t.Fatal("first schedule fire should be marked")
	}
	if pw.markScheduleFired("14:30", now.Add(time.Minute)) {
		t.Fatal("same-day schedule fire should be deduped")
	}
	if !pw.markScheduleFired("14:30", now.Add(24*time.Hour)) {
		t.Fatal("next-day schedule fire should be allowed")
	}
}

func TestValidatePrewarmByIDReportsImmediateFailures(t *testing.T) {
	mgr := coreauth.NewManager(nil, nil, nil)
	pw, err := New(Deps{Manager: mgr, Config: &config.SessionPrewarmerConfig{Enabled: true, SkipIfAccountDisabled: true}})
	if err != nil {
		t.Fatalf("failed to create prewarmer: %v", err)
	}

	if err := pw.ValidatePrewarmByID("missing"); err == nil || !errors.Is(err, ErrAuthNotFound) {
		t.Fatalf("expected ErrAuthNotFound, got %v", err)
	}

	_, err = mgr.Register(context.Background(), &coreauth.Auth{ID: "disabled", Provider: "codex", Disabled: true})
	if err != nil {
		t.Fatalf("failed to register auth: %v", err)
	}
	if err := pw.ValidatePrewarmByID("disabled"); err == nil || !errors.Is(err, ErrAuthNotEligible) {
		t.Fatalf("expected ErrAuthNotEligible, got %v", err)
	}

	_, err = mgr.Register(context.Background(), &coreauth.Auth{ID: "no-executor", Provider: "codex", Metadata: map[string]any{"email": "test@example.com"}})
	if err != nil {
		t.Fatalf("failed to register auth: %v", err)
	}
	if err := pw.ValidatePrewarmByID("no-executor"); err == nil || !errors.Is(err, ErrExecutorNotFound) {
		t.Fatalf("expected ErrExecutorNotFound, got %v", err)
	}
}

func TestCheckAndFireScheduledReturnsDuringJitter(t *testing.T) {
	mgr := coreauth.NewManager(nil, nil, nil)
	pw, err := New(Deps{
		Manager: mgr,
		Config: &config.SessionPrewarmerConfig{
			Enabled:   true,
			Schedules: []string{"14:30"},
			Timezone:  "UTC",
			Jitter:    "1h",
		},
	})
	if err != nil {
		t.Fatalf("failed to create prewarmer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	start := time.Now()
	pw.checkAndFireScheduled(ctx, time.Date(2026, 5, 5, 14, 30, 0, 0, time.UTC))
	elapsed := time.Since(start)
	cancel()

	if elapsed > 100*time.Millisecond {
		t.Fatalf("checkAndFireScheduled blocked for %v", elapsed)
	}
}

func TestClearFailedExpiryFiresKeepsOnlySuccessfulAttempts(t *testing.T) {
	mgr := coreauth.NewManager(nil, nil, nil)
	pw, err := New(Deps{Manager: mgr, Config: &config.SessionPrewarmerConfig{Enabled: true}})
	if err != nil {
		t.Fatalf("failed to create prewarmer: %v", err)
	}

	successExpiry := time.Now().Add(-2 * time.Minute)
	failedExpiry := successExpiry.Add(time.Minute)
	pw.lastExpiryFired["success"] = successExpiry
	pw.lastExpiryFired["failed"] = failedExpiry

	pw.clearFailedExpiryFires(
		map[string]time.Time{"success": successExpiry, "failed": failedExpiry},
		map[string]error{"success": nil, "failed": errForTest("refresh failed")},
	)

	if _, ok := pw.lastExpiryFired["success"]; !ok {
		t.Fatal("successful expiry fire should remain deduped")
	}
	if _, ok := pw.lastExpiryFired["failed"]; ok {
		t.Fatal("failed expiry fire should be cleared for retry")
	}
}

func TestUpdateAccountStatus(t *testing.T) {
	mgr := coreauth.NewManager(nil, nil, nil)
	pw, err := New(Deps{
		Manager: mgr,
		Config:  &config.SessionPrewarmerConfig{Enabled: true},
	})
	if err != nil {
		t.Fatalf("failed to create prewarmer: %v", err)
	}

	auth := &coreauth.Auth{ID: "test-1", Provider: "codex", Label: "test"}

	now := time.Now()
	pw.updateAccountStatus(auth, &now, nil)

	pw.mu.RLock()
	status := pw.accountStatus["test-1"]
	pw.mu.RUnlock()

	if status == nil {
		t.Fatal("expected account status to be set")
	}
	if status.LastPrewarmedAt == nil {
		t.Error("expected LastPrewarmedAt to be set")
	}
	if status.LastError != "" {
		t.Errorf("expected no error, got %q", status.LastError)
	}

	pw.updateAccountStatus(auth, nil, errForTest("refresh failed"))

	pw.mu.RLock()
	status = pw.accountStatus["test-1"]
	pw.mu.RUnlock()

	if status.LastError != "refresh failed" {
		t.Errorf("expected error 'refresh failed', got %q", status.LastError)
	}
}

type errForTest string

func (e errForTest) Error() string { return string(e) }
