package server

import (
	"encoding/json"
	"log"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
	"github.com/nxcybernet/forgesentinel/internal/chain"
	"github.com/nxcybernet/forgesentinel/internal/config"
)

type MQTTBridge struct {
	client mqtt.Client
	config config.MQTTConfig
}

func NewMQTTBridge(cfg config.MQTTConfig) (*MQTTBridge, error) {
	if !cfg.Enabled || cfg.Broker == "" {
		return nil, nil // Disabled
	}

	opts := mqtt.NewClientOptions()
	opts.AddBroker(cfg.Broker)
	clientID := cfg.ClientID
	if clientID == "" {
		clientID = "hsm-gateway-01"
	}
	opts.SetClientID(clientID)

	opts.SetConnectTimeout(3 * time.Second)

	client := mqtt.NewClient(opts)
	if token := client.Connect(); token.WaitTimeout(3*time.Second) && token.Error() != nil {
		return nil, token.Error()
	}

	log.Printf("MQTT bridge connect initiated to %s", cfg.Broker)

	return &MQTTBridge{
		client: client,
		config: cfg,
	}, nil
}

func (m *MQTTBridge) PublishBlock(block chain.Block) {
	if m == nil || m.client == nil {
		return
	}
	payload, _ := json.Marshal(block)
	topic := m.config.Topic
	if topic == "" {
		topic = "hsm/blocks"
	}
	m.client.Publish(topic, 1, false, payload)
}

func (m *MQTTBridge) PublishEvent(eventType string, data any) {
	if m == nil || m.client == nil {
		return
	}
	envelope := map[string]any{
		"type": eventType,
		"data": data,
	}
	payload, _ := json.Marshal(envelope)
	topic := m.config.Topic
	if topic == "" {
		topic = "hsm/events"
	} else {
		topic = topic + "/events"
	}
	m.client.Publish(topic, 1, false, payload)
}

func (m *MQTTBridge) Close() {
	if m != nil && m.client != nil {
		m.client.Disconnect(250)
	}
}
