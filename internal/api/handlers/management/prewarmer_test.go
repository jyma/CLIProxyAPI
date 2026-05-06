package management

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v6/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v6/internal/prewarmer"
	coreauth "github.com/router-for-me/CLIProxyAPI/v6/sdk/cliproxy/auth"
)

func TestPostSessionPrewarmerRunByIDReturnsNotFoundForMissingAuth(t *testing.T) {
	gin.SetMode(gin.TestMode)

	pw, err := prewarmer.New(prewarmer.Deps{
		Manager: coreauth.NewManager(nil, nil, nil),
		Config:  &config.SessionPrewarmerConfig{Enabled: true},
	})
	if err != nil {
		t.Fatalf("failed to create prewarmer: %v", err)
	}
	SetSessionPrewarmer(pw)
	defer SetSessionPrewarmer(nil)

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/session-prewarmer/run/missing", nil)
	ctx.Params = gin.Params{{Key: "id", Value: "missing"}}

	(&Handler{}).PostSessionPrewarmerRunByID(ctx)

	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusNotFound)
	}
}
