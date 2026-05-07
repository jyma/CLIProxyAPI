package cliproxy

import (
	"testing"

	coreauth "github.com/router-for-me/CLIProxyAPI/v6/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v6/sdk/config"
)

func TestApplySessionPrewarmerConfig_RecreatesRunningPrewarmer(t *testing.T) {
	service := &Service{
		cfg:         &config.Config{},
		coreManager: coreauth.NewManager(nil, nil, nil),
	}

	service.applySessionPrewarmerConfig(config.SessionPrewarmerConfig{Enabled: true, Schedules: []string{"01:00"}})
	first := service.PrewarmerInstance()
	if first == nil {
		t.Fatal("expected prewarmer to start when enabled")
	}

	service.applySessionPrewarmerConfig(config.SessionPrewarmerConfig{Enabled: true, Schedules: []string{"06:00"}})
	second := service.PrewarmerInstance()
	if second == nil {
		t.Fatal("expected prewarmer to remain enabled")
	}
	if first == second {
		t.Fatal("expected enabled config reload to recreate prewarmer")
	}

	service.applySessionPrewarmerConfig(config.SessionPrewarmerConfig{Enabled: false})
}

func TestApplySessionPrewarmerConfig_InvalidReloadStopsPrewarmer(t *testing.T) {
	service := &Service{
		cfg:         &config.Config{},
		coreManager: coreauth.NewManager(nil, nil, nil),
	}

	service.applySessionPrewarmerConfig(config.SessionPrewarmerConfig{Enabled: true, Schedules: []string{"01:00"}})
	if service.PrewarmerInstance() == nil {
		t.Fatal("expected prewarmer to start when enabled")
	}

	service.applySessionPrewarmerConfig(config.SessionPrewarmerConfig{Enabled: true, Schedules: []string{"bad"}})
	if service.PrewarmerInstance() != nil {
		t.Fatal("expected invalid enabled reload to stop prewarmer")
	}
}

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
