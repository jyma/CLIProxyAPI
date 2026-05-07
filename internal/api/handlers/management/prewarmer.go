package management

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v6/internal/prewarmer"
)

const manualPrewarmerTimeout = 30 * time.Minute

var sessionPrewarmer atomic.Pointer[prewarmer.SessionPrewarmer]

// SetSessionPrewarmer registers the prewarmer instance for management API endpoints.
func SetSessionPrewarmer(pw *prewarmer.SessionPrewarmer) {
	sessionPrewarmer.Store(pw)
}

// GetSessionPrewarmerStatus returns the current session prewarmer status.
func (h *Handler) GetSessionPrewarmerStatus(c *gin.Context) {
	pw := sessionPrewarmer.Load()
	if pw == nil {
		c.JSON(http.StatusOK, gin.H{
			"enabled":  false,
			"message":  "session prewarmer is not enabled",
			"accounts": []any{},
		})
		return
	}
	c.JSON(http.StatusOK, pw.GetStatus())
}

// PostSessionPrewarmerRun triggers an immediate prewarm for all eligible accounts.
func (h *Handler) PostSessionPrewarmerRun(c *gin.Context) {
	pw := sessionPrewarmer.Load()
	if pw == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "session prewarmer is not enabled"})
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), manualPrewarmerTimeout)
	go func() {
		defer cancel()
		pw.RunNow(ctx)
	}()
	c.JSON(http.StatusOK, gin.H{"status": "prewarm triggered"})
}

// PostSessionPrewarmerRunByID triggers an immediate prewarm for a specific auth ID.
func (h *Handler) PostSessionPrewarmerRunByID(c *gin.Context) {
	pw := sessionPrewarmer.Load()
	if pw == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "session prewarmer is not enabled"})
		return
	}
	authID := c.Param("id")
	if authID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "auth id is required"})
		return
	}
	if err := pw.ValidatePrewarmByID(authID); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, prewarmer.ErrAuthNotFound) {
			status = http.StatusNotFound
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), manualPrewarmerTimeout)
	go func() {
		defer cancel()
		if err := pw.PrewarmByID(ctx, authID); err != nil {
			_ = err
		}
	}()
	c.JSON(http.StatusOK, gin.H{"status": "prewarm triggered", "auth_id": authID})
}
