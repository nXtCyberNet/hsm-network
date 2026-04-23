#include <WiFi.h>
#include <PubSubClient.h>
#include <ArduinoJson.h> // Ensure you install ArduinoJson via Library Manager

// WiFi Credentials
const char* ssid = "moto";
const char* password = "12345678";

// MQTT Broker (Replace with the IP address of your computer running the Go Server/Docker Mosquitto)
// Do NOT use 127.0.0.1 or localhost on the ESP32. It must be a LAN IP, e.g., 192.168.1.100
const char* mqtt_server = "192.168.1.100";  
const int mqtt_port = 1883;

WiFiClient espClient;
PubSubClient client(espClient);

void setup_wifi() {
  delay(10);
  Serial.println();
  Serial.print("Connecting to ");
  Serial.println(ssid);

  WiFi.mode(WIFI_STA);
  WiFi.begin(ssid, password);

  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }

  Serial.println("");
  Serial.println("WiFi connected");
  Serial.print("IP address: ");
  Serial.println(WiFi.localIP());
}

void reconnect() {
  // Loop until we're reconnected
  while (!client.connected()) {
    Serial.print("Attempting MQTT connection...");
    // Create a random client ID
    String clientId = "ESP32Producer-";
    clientId += String(random(0xffff), HEX);
    
    // Attempt to connect (no username/password because mosquitto.conf allows anonymous)
    if (client.connect(clientId.c_str())) {
      Serial.println("connected");
      // Once connected, publish an announcement
      client.publish("hsm-dev-test/events", "{\"online\": true, \"device\": \"esp32-sensor\"}");
    } else {
      Serial.print("failed, rc=");
      Serial.print(client.state());
      Serial.println(" try again in 5 seconds");
      delay(5000);
    }
  }
}

void setup() {
  Serial.begin(115200);
  setup_wifi();
  
  client.setServer(mqtt_server, mqtt_port);
  // Optional: Add a callback if you want the ESP32 to also SUBSCRIBE to HSM blocks
  // client.setCallback(callback);
}

void loop() {
  if (!client.connected()) {
    reconnect();
  }
  client.loop();

  // Every 5 seconds, publish a "sensor/event" that your Go Server could theoretically ingest to sign.
  static unsigned long lastMsg = 0;
  unsigned long now = millis();
  
  if (now - lastMsg > 5000) {
    lastMsg = now;

    // Create a dynamic JSON payload using ArduinoJson
    StaticJsonDocument<200> doc;
    doc["sensor_id"] = "esp32-factory-floor-1";
    doc["temperature"] = random(2000, 3000) / 100.0; // Simulated temperature (20.00 - 30.00)
    doc["humidity"] = random(4000, 6000) / 100.0;    // Simulated humidity
    doc["timestamp"] = now;

    // Serialize JSON into a string buffer
    char payload[256];
    serializeJson(doc, payload);

    Serial.print("Publishing message: ");
    Serial.println(payload);

    // Publish to the local Mosquitto Broker
    client.publish("factory/sensors/telemetry", payload);
  }
}