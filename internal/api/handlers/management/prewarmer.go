package management

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v6/internal/prewarmer"
)

// sessionPrewarmer is the prewarmer instance set by the server.
// Access is synchronized through the management handler mutex.
var sessionPrewarmer *prewarmer.SessionPrewarmer

// SetSessionPrewarmer registers the prewarmer instance for management API endpoints.
func SetSessionPrewarmer(pw *prewarmer.SessionPrewarmer) {
	sessionPrewarmer = pw
}

// GetSessionPrewarmerStatus returns the current session prewarmer status.
func (h *Handler) GetSessionPrewarmerStatus(c *gin.Context) {
	pw := sessionPrewarmer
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
	pw := sessionPrewarmer
	if pw == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "session prewarmer is not enabled"})
		return
	}
	go pw.RunNow(c.Request.Context())
	c.JSON(http.StatusOK, gin.H{"status": "prewarm triggered"})
}

// PostSessionPrewarmerRunByID triggers an immediate prewarm for a specific auth ID.
func (h *Handler) PostSessionPrewarmerRunByID(c *gin.Context) {
	pw := sessionPrewarmer
	if pw == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "session prewarmer is not enabled"})
		return
	}
	authID := c.Param("id")
	if authID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "auth id is required"})
		return
	}
	go func() {
		if err := pw.PrewarmByID(c.Request.Context(), authID); err != nil {
			// Error is logged by the prewarmer; nothing to report to the async caller.
			_ = err
		}
	}()
	c.JSON(http.StatusOK, gin.H{"status": "prewarm triggered", "auth_id": authID})
}
