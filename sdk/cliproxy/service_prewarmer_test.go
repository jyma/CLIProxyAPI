package cliproxy

import (
	"testing"

	coreauth "github.com/router-for-me/CLIProxyAPI/v6/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v6/sdk/config"
)

func TestApplySessionPrewarmerConfig_StartsAndStopsPrewarmer(t *testing.T) {
	service := &Service{
		cfg:         &config.Config{},
		coreManager: coreauth.NewManager(nil, nil, nil),
	}

	service.applySessionPrewarmerConfig(config.SessionPrewarmerConfig{Enabled: true})
	if service.PrewarmerInstance() == nil {
		t.Fatal("expected prewarmer to start when enabled")
	}
	if service.prewarmerCancel == nil {
		t.Fatal("expected prewarmer cancel function to be set")
	}

	service.applySessionPrewarmerConfig(config.SessionPrewarmerConfig{Enabled: false})
	if service.PrewarmerInstance() != nil {
		t.Fatal("expected prewarmer to stop when disabled")
	}
	if service.prewarmerCancel != nil {
		t.Fatal("expected prewarmer cancel function to be cleared")
	}
}
