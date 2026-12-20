#pragma once

#include "esphome/core/component.h"
#include "esphome/components/ble_client/ble_client.h"
#include "esphome/components/esp32_ble_tracker/esp32_ble_tracker.h"
#include "esphome/components/sensor/sensor.h"
#include "esphome/components/text_sensor/text_sensor.h"

#ifdef USE_ESP32

#include <array>
#include <cmath>
#include <cstdint>
#include <deque>
#include <string>
#include <vector>

namespace esphome {
namespace bluesecur {

namespace espbt = esphome::esp32_ble_tracker;

class BlueSecurComponent : public Component,
                           public ble_client::BLEClientNode,
                           public espbt::ESPBTDeviceListener {
 public:
  void setup() override;
  void loop() override;
  void dump_config() override;
  float get_setup_priority() const override { return setup_priority::AFTER_BLUETOOTH; }

  void gattc_event_handler(esp_gattc_cb_event_t event, esp_gatt_if_t gattc_if,
                           esp_ble_gattc_cb_param_t *param) override;
#ifdef USE_ESP32_BLE_DEVICE
  bool parse_device(const espbt::ESPBTDevice &device) override;
  // Called from the YAML `esp32_ble_tracker: on_ble_advertise:` trigger.  This
  // path is known to work reliably, so it is the primary source for the gate
  // status; parse_device() (the listener path) feeds the same code as a
  // fallback.
  bool handle_advertisement(const espbt::ESPBTDevice &device);
#endif
  // The gate status comes from the raw advertising data (advertising packet +
  // scan response).  Using the raw path avoids depending on the parsed-device
  // feature and lets us split advertising and scan response deterministically.
  bool parse_devices(const espbt::BLEScanResult *scan_results, size_t count) override;
  espbt::AdvertisementParserType get_advertisement_parser_type() override {
    return espbt::AdvertisementParserType::RAW_ADVERTISEMENTS;
  }

  // Configuration setters (called from the generated code).
  void set_key_hex(const std::string &key) { this->key_hex_ = key; }
  void set_key_type(uint8_t key_type) { this->key_type_ = key_type; }
  void set_root_id(uint16_t root_id) { this->root_id_ = root_id; }
  void set_user_id(uint8_t user_id) { this->user_id_ = user_id; }
  void set_valid_from(uint64_t valid_from) { this->valid_from_ = valid_from; }
  void set_valid_until(uint64_t valid_until) { this->valid_until_ = valid_until; }
  void set_otk_id(uint16_t otk_id) { this->otk_id_ = otk_id; }
  void set_address_type(uint8_t address_type) { this->address_type_ = address_type; }
  void set_status_text_sensor(text_sensor::TextSensor *sensor) { this->status_text_sensor_ = sensor; }
  void set_last_state_sensor(sensor::Sensor *sensor) { this->last_state_sensor_ = sensor; }
  void set_gate_state_text_sensor(text_sensor::TextSensor *sensor) { this->gate_state_text_sensor_ = sensor; }
  void set_gate_position_sensor(sensor::Sensor *sensor) { this->gate_position_sensor_ = sensor; }

  // Public API for YAML lambdas, e.g. from a template button:
  //   - lambda: 'id(bluesecur).send_channel(1);'
  bool send_channel(uint8_t channel);

 protected:
  enum class Phase : uint8_t {
    IDLE,
    STOPPING_SCAN,
    CONNECTING,
    DISCOVERING,
    ENABLING_NOTIFY,
    WAIT_ENABLED,
    READY,
    SENDING,
    SENDING_NO_RSP,
    WAITING_RESPONSE,
    DISCONNECTING,
  };

  bool parse_key_();
  bool build_command_(uint8_t channel, std::vector<uint8_t> &frame);
  void start_next_request_();
  void begin_connection_();
  void send_current_command_();
  void send_next_chunk_();
  void handle_notification_(const uint8_t *data, uint16_t length);
  void process_signed_payload_(const uint8_t *data, size_t length);
  void publish_gate_advertisement_(const uint8_t *data, size_t length);
  void handle_gate_payload_(const std::vector<uint8_t> &payload);
  void register_tracker_listener_();
  void finish_active_();
  void fail_active_(const std::string &reason);
  void reset_link_state_();
  void publish_status_(const std::string &status);
  void publish_last_state_(uint16_t state);
  const char *key_type_name_() const;
  const char *address_type_name_() const;
  ble_client::BLEClient *ble_parent_() const { return this->ble_client::BLEClientNode::parent_; }

  static bool time_reached_(uint32_t now, uint32_t deadline) {
    return static_cast<int32_t>(now - deadline) >= 0;
  }
  static void put_u16_(std::vector<uint8_t> &out, uint16_t value);
  static void put_u64_(std::vector<uint8_t> &out, uint64_t value);
  static uint16_t get_u16_(const uint8_t *data);
  static bool hmac_sha256_(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len,
                           const uint8_t *challenge, size_t challenge_len, uint8_t *out);

  std::string key_hex_;
  std::array<uint8_t, 32> key_{};
  bool key_valid_{false};

  uint8_t key_type_{0};  // 0=root, 1=user, 2=one-time key
  uint16_t root_id_{0};
  uint8_t user_id_{0};
  uint64_t valid_from_{0};
  uint64_t valid_until_{0};
  uint16_t otk_id_{0};
  // esp_ble_addr_type_t: 0=public, 1=random, 2=RPA public, 3=RPA random.
  uint8_t address_type_{1};

  text_sensor::TextSensor *status_text_sensor_{nullptr};
  sensor::Sensor *last_state_sensor_{nullptr};
  text_sensor::TextSensor *gate_state_text_sensor_{nullptr};
  sensor::Sensor *gate_position_sensor_{nullptr};
  int8_t last_gate_state_{-1};
  float last_gate_position_{NAN};
  bool tracker_listener_registered_{false};

  // Cached advertising fragment (the part of the manufacturer data that sits in
  // the advertising packet).  Used to complete the scan-response fragment into
  // the full status payload.
  std::vector<uint8_t> adv_fragment_;
  uint32_t adv_fragment_ms_{0};

  // Lightweight advertisement diagnostics (logged at INFO, at most once per
  // 10 s) so the advertisement path can be checked without DEBUG-level floods.
  uint32_t adv_stats_ms_{0};
  uint32_t adv_count_{0};
  // How often the parsed-advertisement callback (parse_device) reached us.
  // Used only for diagnostics: distinguishes "listener not registered" from
  // "raw path not selected".
  uint32_t adv_parsed_calls_{0};
  uint32_t adv_match_{0};
  uint32_t adv_complete_{0};
  uint32_t adv_fragment_count_{0};
  uint32_t adv_with_rsp_{0};
  uint8_t adv_max_rsp_len_{0};

  std::deque<uint8_t> request_queue_;
  Phase phase_{Phase::IDLE};
  uint8_t active_channel_{0};
  uint32_t deadline_{0};
  uint32_t next_chunk_ms_{0};
  // Grace period after a disconnect/close event.  The ESP-IDF BLE stack sends
  // DISCONNECT_EVT and CLOSE_EVT in an unspecified order depending on whether
  // the disconnect was initiated locally or by the drive.  Reconnecting from
  // inside the event callback can race with the controller cleanup.
  uint32_t start_allowed_ms_{0};
  bool scan_stop_requested_{false};
  bool expect_disconnect_{false};
  bool in_loop_{false};

  uint16_t rx_handle_{0};
  uint16_t tx_handle_{0};
  bool write_with_response_{true};
  bool notify_registered_{false};
  bool have_challenge_{false};
  bool enabled_received_{false};
  std::array<uint8_t, 8> challenge_{};

  std::vector<uint8_t> tx_frame_;
  size_t tx_offset_{0};
  uint16_t tx_chunk_len_{0};

  std::vector<uint8_t> rx_buffer_;
  size_t rx_expected_{0};
};

}  // namespace bluesecur
}  // namespace esphome

#endif  // USE_ESP32
