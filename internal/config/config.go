package config

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

type ServerConfig struct {
	FSPListen    string `yaml:"fsp_listen"`
	HTTPListen   string `yaml:"http_listen"`
	DatabasePath string `yaml:"database_path"`
}

type SecurityConfig struct {
	ServerPrivateKey       string              `yaml:"server_private_key"`
	PicoPublicKey          string              `yaml:"pico_public_key"`
	AllowedClientPublicKey map[string][]string `yaml:"allowed_client_public_keys"`
}

type RuntimeConfig struct {
	MaxFrameSize int `yaml:"max_frame_size"`
	SignTimeout  int `yaml:"sign_timeout_ms"`
}

type MQTTConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Broker   string `yaml:"broker"`
	ClientID string `yaml:"client_id"`
	Topic    string `yaml:"topic"`
}

type Config struct {
	Server   ServerConfig   `yaml:"server"`
	Security SecurityConfig `yaml:"security"`
	Runtime  RuntimeConfig  `yaml:"runtime"`
	MQTT     MQTTConfig     `yaml:"mqtt"`
}

func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config: %w", err)
	}

	cfg.applyDefaults()
	if err := cfg.validateServer(); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

func (c Config) SignTimeoutDuration() time.Duration {
	return time.Duration(c.Runtime.SignTimeout) * time.Millisecond
}

func (c *Config) applyDefaults() {
	if c.Server.FSPListen == "" {
		c.Server.FSPListen = ":8080"
	}
	if c.Server.HTTPListen == "" {
		c.Server.HTTPListen = ":8090"
	}
	if c.Server.DatabasePath == "" {
		c.Server.DatabasePath = "data/chain.db"
	}
	if c.Runtime.MaxFrameSize <= 0 {
		c.Runtime.MaxFrameSize = 1024 * 1024
	}
	if c.Runtime.SignTimeout <= 0 {
		c.Runtime.SignTimeout = 15000
	}
	if c.Security.AllowedClientPublicKey == nil {
		c.Security.AllowedClientPublicKey = map[string][]string{}
	}
}

func (c Config) validateServer() error {
	if c.Security.ServerPrivateKey == "" {
		return fmt.Errorf("security.server_private_key is required")
	}
	if c.Security.PicoPublicKey == "" {
		return fmt.Errorf("security.pico_public_key is required")
	}
	return nil
}
