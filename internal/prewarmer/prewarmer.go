// Package prewarmer provides a background session prewarmer that periodically
// refreshes OAuth sessions for registered accounts at configured wall-clock times,
// or automatically 1 minute after each account's session expires when no schedules
// are configured.
package prewarmer

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v6/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v6/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

var (
	ErrAuthNotFound     = errors.New("auth not found")
	ErrAuthNotEligible  = errors.New("auth not eligible")
	ErrExecutorNotFound = errors.New("executor not found")
)

const (
	// checkInterval is how often the scheduler checks wall-clock time.
	checkInterval = 30 * time.Second

	// defaultRequestTimeout is the per-account timeout when not configured.
	defaultRequestTimeout = 90 * time.Second

	// firingWindow is how long after a scheduled time we still consider it eligible.
	// This prevents missed fires if the check loop drifts slightly past the minute mark.
	firingWindow = 90 * time.Second

	// expiryDelay is how long after a session expires we wait before prewarming.
	// This gives the provider time to finalize quota reset before we refresh.
	expiryDelay = 1 * time.Minute
)

// schedule represents a parsed HH:MM wall-clock time.
type schedule struct {
	hour   int
	minute int
}

// AccountStatus captures the prewarmer state for a single auth entry.
type AccountStatus struct {
	ID              string     `json:"id"`
	Provider        string     `json:"provider"`
	Label           string     `json:"label,omitempty"`
	LastPrewarmedAt *time.Time `json:"last_prewarmed_at,omitempty"`
	LastError       string     `json:"last_error,omitempty"`
}

// Status describes the overall prewarmer state for management API reporting.
type Status struct {
	Enabled  bool            `json:"enabled"`
	Mode     string          `json:"mode"` // "scheduled" or "auto-expiry"
	NextRuns []string        `json:"next_runs,omitempty"`
	Accounts []AccountStatus `json:"accounts,omitempty"`
}

// Deps holds the dependencies needed to construct a SessionPrewarmer.
type Deps struct {
	Manager *coreauth.Manager
	Config  *config.SessionPrewarmerConfig
}

// SessionPrewarmer implements the background session prewarmer scheduler.
type SessionPrewarmer struct {
	manager        *coreauth.Manager
	cfg            config.SessionPrewarmerConfig
	location       *time.Location
	schedules      []schedule // empty means auto-expiry mode
	autoExpiry     bool       // true when no schedules configured
	providerFilter map[string]bool
	maxConcurrency int
	jitter         time.Duration
	requestTimeout time.Duration
	logger         *log.Entry

	// mu protects accountStatus, lastFired, and lastExpiryFired.
	mu              sync.RWMutex
	accountStatus   map[string]*AccountStatus
	lastFired       map[string]time.Time // key: "HH:MM", value: date it last fired (scheduled mode)
	lastExpiryFired map[string]time.Time // key: auth ID, value: expiry time it already fired for (auto-expiry mode)
}

// New creates a SessionPrewarmer from the given dependencies.
// Returns an error if the configuration is invalid (e.g., bad timezone or malformed schedules).
func New(deps Deps) (*SessionPrewarmer, error) {
	if deps.Manager == nil {
		return nil, fmt.Errorf("prewarmer: manager is required")
	}
	if deps.Config == nil {
		return nil, fmt.Errorf("prewarmer: config is required")
	}
	cfg := *deps.Config

	// Parse timezone — default to the system's local timezone.
	loc := resolveLocation(cfg.Timezone)

	// Parse schedules. Empty list → auto-expiry mode.
	schedules, err := parseSchedules(cfg.Schedules)
	if err != nil {
		return nil, fmt.Errorf("prewarmer: %w", err)
	}
	autoExpiry := len(schedules) == 0

	// Build provider filter.
	providerFilter := make(map[string]bool)
	for _, p := range cfg.Providers {
		key := strings.ToLower(strings.TrimSpace(p))
		if key != "" {
			providerFilter[key] = true
		}
	}

	// Parse durations.
	maxConcurrency := cfg.MaxConcurrency
	if maxConcurrency <= 0 {
		maxConcurrency = 1
	}

	jitter := parseDurationOrDefault(cfg.Jitter, 0)
	requestTimeout := parseDurationOrDefault(cfg.RequestTimeout, defaultRequestTimeout)

	return &SessionPrewarmer{
		manager:         deps.Manager,
		cfg:             cfg,
		location:        loc,
		schedules:       schedules,
		autoExpiry:      autoExpiry,
		providerFilter:  providerFilter,
		maxConcurrency:  maxConcurrency,
		jitter:          jitter,
		requestTimeout:  requestTimeout,
		logger:          log.WithField("component", "session-prewarmer"),
		accountStatus:   make(map[string]*AccountStatus),
		lastFired:       make(map[string]time.Time),
		lastExpiryFired: make(map[string]time.Time),
	}, nil
}

// resolveLocation returns the time.Location for the given IANA timezone string.
// When tz is empty or invalid, it falls back to the system's local timezone.
func resolveLocation(tz string) *time.Location {
	tz = strings.TrimSpace(tz)
	if tz == "" {
		return time.Local
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		log.WithFields(log.Fields{
			"component": "session-prewarmer",
			"timezone":  tz,
		}).Warnf("invalid timezone, falling back to system local: %v", err)
		return time.Local
	}
	return loc
}

// Run starts the prewarmer scheduler loop and blocks until the context is cancelled.
func (p *SessionPrewarmer) Run(ctx context.Context) {
	mode := "scheduled"
	if p.autoExpiry {
		mode = "auto-expiry"
	}
	p.logger.WithFields(log.Fields{
		"timezone":        p.location.String(),
		"mode":            mode,
		"schedules":       formatSchedules(p.schedules),
		"providers":       p.cfg.Providers,
		"max_concurrency": p.maxConcurrency,
		"jitter":          p.jitter.String(),
	}).Info("session prewarmer started")

	ticker := time.NewTicker(checkInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			p.logger.Info("session prewarmer stopped")
			return
		case now := <-ticker.C:
			p.checkAndFire(ctx, now)
		}
	}
}

// RunNow triggers an immediate prewarm for all eligible accounts.
// It is safe to call from any goroutine (used by the management API).
func (p *SessionPrewarmer) RunNow(ctx context.Context) {
	p.logger.Info("manual prewarm triggered")
	p.prewarmAll(ctx)
}

// PrewarmByID triggers an immediate prewarm for a single auth ID.
func (p *SessionPrewarmer) PrewarmByID(ctx context.Context, authID string) error {
	auth, err := p.prewarmAuthByID(authID)
	if err != nil {
		return err
	}
	return p.prewarmOne(ctx, auth)
}

func (p *SessionPrewarmer) ValidatePrewarmByID(authID string) error {
	_, err := p.prewarmAuthByID(authID)
	return err
}

func (p *SessionPrewarmer) prewarmAuthByID(authID string) (*coreauth.Auth, error) {
	auth, ok := p.manager.GetByID(authID)
	if !ok || auth == nil {
		return nil, fmt.Errorf("%w: %q", ErrAuthNotFound, authID)
	}
	if !p.eligible(auth) {
		return nil, fmt.Errorf("%w: %q", ErrAuthNotEligible, authID)
	}
	provider := strings.ToLower(strings.TrimSpace(auth.Provider))
	if exec, ok := p.manager.Executor(provider); !ok || exec == nil {
		return nil, fmt.Errorf("%w for provider %q", ErrExecutorNotFound, provider)
	}
	return auth, nil
}

// GetStatus returns the current prewarmer status for management API reporting.
func (p *SessionPrewarmer) GetStatus() Status {
	p.mu.RLock()
	defer p.mu.RUnlock()

	accounts := make([]AccountStatus, 0, len(p.accountStatus))
	for _, as := range p.accountStatus {
		accounts = append(accounts, *as)
	}

	mode := "scheduled"
	if p.autoExpiry {
		mode = "auto-expiry"
	}

	return Status{
		Enabled:  p.cfg.Enabled,
		Mode:     mode,
		NextRuns: p.nextRunTimes(time.Now().In(p.location)),
		Accounts: accounts,
	}
}

// checkAndFire dispatches to the appropriate firing strategy.
func (p *SessionPrewarmer) checkAndFire(ctx context.Context, now time.Time) {
	if p.autoExpiry {
		p.checkAndFireAutoExpiry(ctx, now)
	} else {
		p.checkAndFireScheduled(ctx, now)
	}
}

// checkAndFireScheduled checks if the current wall-clock time matches any configured schedule.
func (p *SessionPrewarmer) checkAndFireScheduled(ctx context.Context, now time.Time) {
	localNow := now.In(p.location)

	for _, s := range p.schedules {
		key := fmt.Sprintf("%02d:%02d", s.hour, s.minute)

		// Calculate the scheduled time for today.
		scheduledTime := time.Date(
			localNow.Year(), localNow.Month(), localNow.Day(),
			s.hour, s.minute, 0, 0, p.location,
		)

		// Check if we're within the firing window.
		elapsed := localNow.Sub(scheduledTime)
		if elapsed < 0 || elapsed > firingWindow {
			continue
		}

		if !p.markScheduleFired(key, localNow) {
			continue
		}

		p.logger.WithField("schedule", key).Info("schedule triggered")
		go p.applyJitterAndRun(ctx)
	}
}

func (p *SessionPrewarmer) markScheduleFired(key string, localNow time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	lastFired, fired := p.lastFired[key]
	if fired && lastFired.Year() == localNow.Year() && lastFired.YearDay() == localNow.YearDay() {
		return false
	}
	p.lastFired[key] = localNow
	return true
}

// checkAndFireAutoExpiry fires a per-account prewarm 1 minute after each account's session expires.
func (p *SessionPrewarmer) checkAndFireAutoExpiry(ctx context.Context, now time.Time) {
	auths := p.manager.List()
	if len(auths) == 0 {
		return
	}

	var toWarm []*coreauth.Auth
	expiries := make(map[string]time.Time)

	for _, auth := range auths {
		if !p.eligible(auth) {
			continue
		}

		expiry, hasExpiry := auth.ExpirationTime()
		if !hasExpiry || expiry.IsZero() {
			continue
		}

		// Fire when: expiry + expiryDelay has passed.
		fireAt := expiry.Add(expiryDelay)
		if now.Before(fireAt) {
			continue
		}

		// Deduplicate: skip if we already fired for this particular expiry.
		p.mu.RLock()
		lastFired, seen := p.lastExpiryFired[auth.ID]
		p.mu.RUnlock()

		if seen && !lastFired.Before(expiry) {
			// We fired after this expiry already.
			continue
		}

		p.mu.Lock()
		p.lastExpiryFired[auth.ID] = expiry
		p.mu.Unlock()
		expiries[auth.ID] = expiry

		p.logger.WithFields(log.Fields{
			"auth_id":  auth.ID,
			"provider": auth.Provider,
			"expired":  expiry.Format(time.RFC3339),
			"fire_at":  fireAt.Format(time.RFC3339),
		}).Info("auto-expiry prewarm triggered")

		toWarm = append(toWarm, auth)
	}

	if len(toWarm) == 0 {
		return
	}

	go p.applyJitterAndRunAutoExpiry(ctx, toWarm, expiries)
}

// applyJitterAndRun applies configured jitter then runs prewarmAll.
func (p *SessionPrewarmer) applyJitterAndRun(ctx context.Context) {
	if !p.waitForJitter(ctx) {
		return
	}
	p.prewarmAll(ctx)
}

func (p *SessionPrewarmer) applyJitterAndRunAutoExpiry(ctx context.Context, auths []*coreauth.Auth, expiries map[string]time.Time) {
	if !p.waitForJitter(ctx) {
		return
	}
	results := p.prewarmAccounts(ctx, auths)
	p.clearFailedExpiryFires(expiries, results)
}

func (p *SessionPrewarmer) waitForJitter(ctx context.Context) bool {
	if p.jitter <= 0 {
		return true
	}
	jitterDelay := time.Duration(rand.Int63n(int64(p.jitter)))
	p.logger.WithField("jitter_delay", jitterDelay.String()).Debug("applying jitter delay")
	select {
	case <-ctx.Done():
		return false
	case <-time.After(jitterDelay):
		return true
	}
}

func (p *SessionPrewarmer) clearFailedExpiryFires(expiries map[string]time.Time, results map[string]error) {
	for id, expiry := range expiries {
		if err, ok := results[id]; ok && err == nil {
			continue
		}
		p.mu.Lock()
		if lastFired, seen := p.lastExpiryFired[id]; seen && lastFired.Equal(expiry) {
			delete(p.lastExpiryFired, id)
		}
		p.mu.Unlock()
	}
}

// prewarmAll refreshes sessions for all eligible accounts.
func (p *SessionPrewarmer) prewarmAll(ctx context.Context) {
	auths := p.manager.List()
	if len(auths) == 0 {
		p.logger.Debug("no auth accounts found")
		return
	}

	eligible := make([]*coreauth.Auth, 0, len(auths))
	for _, auth := range auths {
		if p.eligible(auth) {
			eligible = append(eligible, auth)
		}
	}
	p.prewarmAccounts(ctx, eligible)
}

// prewarmAccounts refreshes sessions for the given list of accounts concurrently.
func (p *SessionPrewarmer) prewarmAccounts(ctx context.Context, auths []*coreauth.Auth) map[string]error {
	results := make(map[string]error, len(auths))
	if len(auths) == 0 {
		p.logger.Debug("no eligible accounts for prewarm")
		return results
	}

	p.logger.WithField("count", len(auths)).Info("prewarming eligible accounts")

	sem := make(chan struct{}, p.maxConcurrency)
	var wg sync.WaitGroup
	var resultsMu sync.Mutex

	for _, auth := range auths {
		wg.Add(1)
		go func(a *coreauth.Auth) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				resultsMu.Lock()
				results[a.ID] = ctx.Err()
				resultsMu.Unlock()
				return
			}

			err := p.prewarmOne(ctx, a)
			resultsMu.Lock()
			results[a.ID] = err
			resultsMu.Unlock()
		}(auth)
	}

	wg.Wait()
	p.logger.Info("prewarm run completed")
	return results
}

// prewarmOne refreshes the session for a single auth entry.
func (p *SessionPrewarmer) prewarmOne(ctx context.Context, auth *coreauth.Auth) error {
	ctx, cancel := context.WithTimeout(ctx, p.requestTimeout)
	defer cancel()

	logger := p.logger.WithFields(log.Fields{
		"auth_id":  auth.ID,
		"provider": auth.Provider,
	})

	provider := strings.ToLower(strings.TrimSpace(auth.Provider))
	exec, ok := p.manager.Executor(provider)
	if !ok || exec == nil {
		err := fmt.Errorf("no executor for provider %q", provider)
		logger.Warn("no executor registered, skipping prewarm")
		p.updateAccountStatus(auth, nil, err)
		return err
	}

	// Prefer SessionPrewarmingExecutor if the executor implements it.
	if warmer, ok := exec.(coreauth.SessionPrewarmingExecutor); ok {
		logger.Debug("using SessionPrewarmingExecutor.PrewarmSession")
		updated, err := warmer.PrewarmSession(ctx, auth)
		if err != nil {
			logger.WithError(err).Warn("PrewarmSession failed")
			p.updateAccountStatus(auth, nil, err)
			return err
		}
		if updated != nil {
			now := time.Now()
			updated.LastRefreshedAt = now
			updated.UpdatedAt = now
			updated.LastError = nil
			if _, updateErr := p.manager.Update(ctx, updated); updateErr != nil {
				logger.WithError(updateErr).Warn("failed to persist prewarmed auth")
			}
		}
		logger.Info("session prewarmed successfully via PrewarmSession")
		p.updateAccountStatus(auth, timePtr(time.Now()), nil)
		return nil
	}

	// Fall back to the standard Refresh path via the public RefreshAuth method.
	logger.Debug("using standard Refresh path")
	p.manager.RefreshAuth(ctx, auth.ID)

	// Check if refresh succeeded by reading the updated auth state.
	refreshed, exists := p.manager.GetByID(auth.ID)
	if exists && refreshed != nil && refreshed.LastError == nil {
		logger.Info("session prewarmed successfully via Refresh")
		p.updateAccountStatus(auth, timePtr(time.Now()), nil)
		return nil
	}

	errMsg := "refresh failed"
	if refreshed != nil && refreshed.LastError != nil {
		errMsg = refreshed.LastError.Message
	}
	err := fmt.Errorf("%s", errMsg)
	logger.WithField("error", errMsg).Warn("session prewarm via Refresh failed")
	p.updateAccountStatus(auth, nil, err)
	return err
}

// eligible returns whether an auth entry should be prewarmed.
func (p *SessionPrewarmer) eligible(auth *coreauth.Auth) bool {
	if auth == nil {
		return false
	}

	// Skip API-key based auths (no session to warm).
	accountType, _ := auth.AccountInfo()
	if accountType == "api_key" {
		return false
	}

	// Skip disabled accounts.
	if p.cfg.SkipIfAccountDisabled && (auth.Disabled || auth.Status == coreauth.StatusDisabled) {
		return false
	}

	// Skip quota-exhausted accounts.
	if p.cfg.SkipIfKnownQuotaExhausted && auth.Quota.Exceeded {
		return false
	}

	// Apply provider filter.
	if len(p.providerFilter) > 0 {
		provider := strings.ToLower(strings.TrimSpace(auth.Provider))
		if !p.providerFilter[provider] {
			return false
		}
	}

	return true
}

// updateAccountStatus records the prewarm result for a specific account.
func (p *SessionPrewarmer) updateAccountStatus(auth *coreauth.Auth, prewarmedAt *time.Time, err error) {
	if auth == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	status, ok := p.accountStatus[auth.ID]
	if !ok {
		status = &AccountStatus{
			ID:       auth.ID,
			Provider: auth.Provider,
			Label:    auth.Label,
		}
		p.accountStatus[auth.ID] = status
	}

	if prewarmedAt != nil {
		status.LastPrewarmedAt = prewarmedAt
		status.LastError = ""
	}
	if err != nil {
		status.LastError = err.Error()
	}
}

// nextRunTimes calculates the next scheduled times for status reporting.
// In auto-expiry mode, it inspects live auth expiry times instead.
func (p *SessionPrewarmer) nextRunTimes(localNow time.Time) []string {
	if p.autoExpiry {
		return p.nextRunTimesAutoExpiry(localNow)
	}
	var next []string
	for _, s := range p.schedules {
		scheduledTime := time.Date(
			localNow.Year(), localNow.Month(), localNow.Day(),
			s.hour, s.minute, 0, 0, p.location,
		)
		if !scheduledTime.After(localNow) {
			// Already passed today, schedule for tomorrow.
			scheduledTime = scheduledTime.Add(24 * time.Hour)
		}
		next = append(next, scheduledTime.Format(time.RFC3339))
	}
	return next
}

// nextRunTimesAutoExpiry returns the next prewarm times derived from per-account expiries.
func (p *SessionPrewarmer) nextRunTimesAutoExpiry(localNow time.Time) []string {
	auths := p.manager.List()
	var next []string
	for _, auth := range auths {
		if !p.eligible(auth) {
			continue
		}
		expiry, hasExpiry := auth.ExpirationTime()
		if !hasExpiry || expiry.IsZero() {
			continue
		}
		fireAt := expiry.Add(expiryDelay)
		if fireAt.After(localNow) {
			next = append(next, fireAt.In(p.location).Format(time.RFC3339))
		}
	}
	return next
}

// parseSchedules parses "HH:MM" strings into schedule structs.
func parseSchedules(raw []string) ([]schedule, error) {
	var schedules []schedule
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		var hour, minute int
		_, err := fmt.Sscanf(s, "%d:%d", &hour, &minute)
		if err != nil {
			return nil, fmt.Errorf("invalid schedule %q: expected HH:MM format", s)
		}
		if hour < 0 || hour > 23 || minute < 0 || minute > 59 {
			return nil, fmt.Errorf("invalid schedule %q: hour must be 0-23, minute 0-59", s)
		}
		schedules = append(schedules, schedule{hour: hour, minute: minute})
	}
	return schedules, nil
}

// formatSchedules formats schedule structs back into "HH:MM" for logging.
func formatSchedules(schedules []schedule) []string {
	var result []string
	for _, s := range schedules {
		result = append(result, fmt.Sprintf("%02d:%02d", s.hour, s.minute))
	}
	return result
}

// parseDurationOrDefault parses a duration string, returning def on failure.
func parseDurationOrDefault(s string, def time.Duration) time.Duration {
	s = strings.TrimSpace(s)
	if s == "" {
		return def
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return def
	}
	return d
}

func timePtr(t time.Time) *time.Time {
	return &t
}
