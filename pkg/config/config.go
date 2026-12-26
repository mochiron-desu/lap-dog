package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	TelegramBotToken     string        `yaml:"telegram_bot_token" json:"telegram_bot_token"`
	TelegramChatID       int64         `yaml:"telegram_chat_id" json:"telegram_chat_id"`
	PollIntervalSeconds  int           `yaml:"poll_interval_seconds" json:"poll_interval_seconds"`
	DeviceID             string        `yaml:"device_id" json:"device_id"`
	Hostname             string        `yaml:"hostname" json:"hostname"`
	AwayMode             bool          `yaml:"away_mode" json:"away_mode"`
	StoragePath          string        `yaml:"storage_path" json:"storage_path"`
	LogLevel             string        `yaml:"log_level" json:"log_level"`
	FailedLoginThreshold int           `yaml:"failed_login_threshold" json:"failed_login_threshold"`
	FailedLoginWindowSec int           `yaml:"failed_login_window_seconds" json:"failed_login_window_seconds"`
	RateLimitPerMin      int           `yaml:"rate_limit_per_min" json:"rate_limit_per_min"`
	MockMode             bool          `yaml:"mock_mode" json:"mock_mode"`
	WebcamCaptureEnabled bool             `yaml:"webcam_capture_enabled" json:"webcam_capture_enabled"`
		WebcamCaptureDir     string        `yaml:"webcam_capture_dir" json:"webcam_capture_dir"`
	ConnectorURL         string        `yaml:"connector_url" json:"connector_url"`
	ConnectorDevicesPath string        `yaml:"connector_devices_path" json:"connector_devices_path"`
	KnownUSBDevices      []KnownUSBDevice `yaml:"known_usb_devices,omitempty" json:"known_usb_devices,omitempty"`
	TrustedLogins        []TrustedLogin  `yaml:"trusted_logins,omitempty" json:"trusted_logins,omitempty"`
	TrustCorrelationSec  int             `yaml:"trust_correlation_seconds" json:"trust_correlation_seconds"`
}

// TrustedLogin describes a source whose logins are known to be the owner's own
// tools (lap-deck, the antigravity-telegram-connector, peer laptops) and must not
// raise an alert.
//
// A rule matches a direct login when every criterion it sets matches:
//   - users: the login user must be in this list (empty = any user)
//   - source_ips / source_cidrs: the source IP must match (empty = any IP)
//   - ssh_key_fingerprints: the SSH public key must match (empty = any key)
//
type TrustedLogin struct {
	Name               string   `yaml:"name" json:"name"`
	Users              []string `yaml:"users,omitempty" json:"users,omitempty"`
	SourceIPs          []string `yaml:"source_ips,omitempty" json:"source_ips,omitempty"`
	SourceCIDRs        []string `yaml:"source_cidrs,omitempty" json:"source_cidrs,omitempty"`
	SSHKeyFingerprints []string `yaml:"ssh_key_fingerprints,omitempty" json:"ssh_key_fingerprints,omitempty"`
}

// KnownUSBDevice represents a whitelisted or identified USB accessory
type KnownUSBDevice struct {
	Name      string `yaml:"name" json:"name"`
	VendorID  string `yaml:"vendor_id" json:"vendor_id"`
	ProductID string `yaml:"product_id" json:"product_id"`
	Action    string `yaml:"action,omitempty" json:"action,omitempty"` // "allow" (default) or "ignore"
}

func DefaultConfig() *Config {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "lapdog-host"
	}

	deviceID := generateDeviceID(hostname)

	homeDir, _ := os.UserHomeDir()
	defaultStorage := filepath.Join(homeDir, ".lapdog", "lapdog_store.json")
	defaultCaptures := filepath.Join(homeDir, ".lapdog", "captures")

	return &Config{
		TelegramBotToken:     "",
		TelegramChatID:       0,
		PollIntervalSeconds:  3,
		DeviceID:             deviceID,
		Hostname:             hostname,
		AwayMode:             true, // Default away mode ON for security
		StoragePath:          defaultStorage,
		LogLevel:             "info",
		FailedLoginThreshold: 3,
		FailedLoginWindowSec: 120, // 2 minutes
		RateLimitPerMin:      5,
		MockMode:             false,
		WebcamCaptureEnabled: false,
		WebcamCaptureDir:     defaultCaptures,
		ConnectorURL:         strings.TrimSpace(os.Getenv("LAPDOG_CONNECTOR_URL")),
		ConnectorDevicesPath: strings.TrimSpace(os.Getenv("LAPDOG_CONNECTOR_DEVICES_PATH")),
		TrustCorrelationSec:  30,
		// lap-deck and the antigravity-telegram-connector both reach this laptop
		// over the tailnet (CGNAT range 100.64.0.0/10), so their SSH logins are
		// trusted by default. Add ssh_key_fingerprints to tighten a rule, or
		// remove these rules to get every alert again.
		TrustedLogins: []TrustedLogin{
			{
				Name:        "lap-deck",
				SourceCIDRs: []string{"100.64.0.0/10"},
			},
			{
				Name:        "antigravity-telegram-connector",
				SourceCIDRs: []string{"100.64.0.0/10"},
			},
		},
	}
}

func LoadConfig(path string) (*Config, error) {
	cfg := DefaultConfig()

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			// Save default config if not existing
			if saveErr := SaveConfig(path, cfg); saveErr != nil {
				return nil, fmt.Errorf("failed to save default config: %w", saveErr)
			}
			return cfg, nil
		}
		return nil, fmt.Errorf("failed to read config file %s: %w", path, err)
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config: %w", err)
	}

	if strings.HasPrefix(cfg.StoragePath, "~/") {
		home, _ := os.UserHomeDir()
		cfg.StoragePath = filepath.Join(home, cfg.StoragePath[2:])
	}

	if strings.HasPrefix(cfg.WebcamCaptureDir, "~/") {
		home, _ := os.UserHomeDir()
		cfg.WebcamCaptureDir = filepath.Join(home, cfg.WebcamCaptureDir[2:])
	}

	if cfg.DeviceID == "" {
		cfg.DeviceID = generateDeviceID(cfg.Hostname)
	}

	return cfg, nil
}

func SaveConfig(path string, cfg *Config) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("failed to create config directory %s: %w", dir, err)
		}
	}

	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("failed to write config file %s: %w", path, err)
	}

	return nil
}

func generateDeviceID(hostname string) string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s-%s", hostname, hex.EncodeToString(b))
}

func (c *Config) FailedLoginWindow() time.Duration {
	if c.FailedLoginWindowSec <= 0 {
		return 2 * time.Minute
	}
	return time.Duration(c.FailedLoginWindowSec) * time.Second
}

// TrustWindow is how long a PAM / systemd-logind session may trail the trusted
// SSH login it belongs to.
func (c *Config) TrustWindow() time.Duration {
	if c.TrustCorrelationSec <= 0 {
		return 30 * time.Second
	}
	return time.Duration(c.TrustCorrelationSec) * time.Second
}

func (c *Config) PollInterval() time.Duration {
	if c.PollIntervalSeconds <= 0 {
		return 3 * time.Second
	}
	return time.Duration(c.PollIntervalSeconds) * time.Second
}
