#include "bluesecur.h"

#ifdef USE_ESP32

#include "esphome/core/log.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <ctime>

#include <mbedtls/md.h>

namespace esphome {
namespace bluesecur {

static const char *const TAG = "bluesecur";

// GATT identifiers used by the BlueSecur / BlueConnect protocol.
static const char *const SERVICE_UUID = "669a9001-0008-968f-e311-6050405558b3";
static const char *const RX_UUID = "669a900a-0008-968f-e311-6050405558b3";
static const char *const TX_UUID = "669a900c-0008-968f-e311-6050405558b3";

static const uint16_t NOTIFY_ENABLED = 4;
static const uint16_t NOTIFY_GATE_STATE = 1;
static const uint16_t NOTIFY_REQUEST_CLOCK = 5;
static const uint16_t NOTIFY_CLOCK_DATA = 3;
static const uint16_t NOTIFY_IMPULS_INVALID_CLOCK = 22;

// Company ID in the manufacturer-specific advertising data.  The payload
// starts with the 2-byte device ID followed by 13 status bytes and the serial
// number.  See BLEAdvertisementData / ServiceProduct in the app.
//
// The app contains an unused code path that assumes company ID 89 (0x0059).
// A real drive (verified against a SupraMatic 4) advertises under 0x07B4 and
// splits its 23-byte payload over two records that share this company ID:
// the advertising packet carries the first 6 bytes, the scan response the
// remaining 17 bytes.  Both IDs are accepted so either firmware works.
static const uint16_t ADVERTISEMENT_COMPANY_ID = 0x07B4;
static const uint16_t ADVERTISEMENT_COMPANY_ID_LEGACY = 0x0059;

static const char *gate_state_name(uint8_t state) {
  switch (state) {
    case 0:
      return "unbekannt";
    case 1:
      return "nicht angelernt";
    case 2:
      return "nicht referenziert";
    case 3:
      return "offen";
    case 4:
      return "geschlossen";
    case 5:
      return "teilgeöffnet";
    case 6:
      return "Lüftungsposition";
    case 7:
      return "Zwischenposition";
    case 8:
      return "RWA-Position";
    default:
      return "unbekannt";
  }
}

void BlueSecurComponent::setup() {
  this->node_state = espbt::ClientState::INIT;
  this->key_valid_ = this->parse_key_();
  if (!this->key_valid_) {
    ESP_LOGE(TAG, "Der konfigurierte Schlüssel ist ungültig (32 Byte / 64 Hex-Zeichen erwartet).");
    this->mark_failed();
    return;
  }
  this->register_tracker_listener_();
  ESP_LOGI(TAG, "BlueSecur-Komponente bereit (Schlüsseltyp: %s).", this->key_type_name_());
}

void BlueSecurComponent::register_tracker_listener_() {
  if (this->tracker_listener_registered_ || espbt::global_esp32_ble_tracker == nullptr) {
    return;
  }
  espbt::global_esp32_ble_tracker->register_listener(this);
  // The status sensors are fed from advertisements.  Keep the scanner active
  // between commands; start_next_request_() stops it again before connecting.
  espbt::global_esp32_ble_tracker->set_scan_continuous(true);
  this->tracker_listener_registered_ = true;
  ESP_LOGI(TAG, "Beim BLE-Tracker als Listener registriert (Parser-Typ %u, 0=parsed, 1=raw).",
           static_cast<unsigned>(this->get_advertisement_parser_type()));
}

bool BlueSecurComponent::parse_key_() {
  std::string hex;
  hex.reserve(64);
  for (char c : this->key_hex_) {
    if (std::isxdigit(static_cast<unsigned char>(c))) {
      hex.push_back(c);
    }
  }
  if (hex.size() != 64) {
    return false;
  }

  auto nibble = [](char c) -> uint8_t {
    if (c >= '0' && c <= '9')
      return static_cast<uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f')
      return static_cast<uint8_t>(c - 'a' + 10);
    return static_cast<uint8_t>(c - 'A' + 10);
  };

  for (size_t i = 0; i < 32; i++) {
    this->key_[i] = static_cast<uint8_t>((nibble(hex[i * 2]) << 4) | nibble(hex[i * 2 + 1]));
  }
  return true;
}

const char *BlueSecurComponent::key_type_name_() const {
  switch (this->key_type_) {
    case 0:
      return "Root-Key";
    case 1:
      return "User-Key";
    case 2:
      return "One-Time-Key";
    default:
      return "unbekannt";
  }
}

const char *BlueSecurComponent::address_type_name_() const {
  switch (this->address_type_) {
    case 0:
      return "public";
    case 1:
      return "random";
    case 2:
      return "rpa_public";
    case 3:
      return "rpa_random";
    default:
      return "unbekannt";
  }
}

void BlueSecurComponent::dump_config() {
  ESP_LOGCONFIG(TAG, "BlueSecur:");
  ESP_LOGCONFIG(TAG, "  Schlüsseltyp: %s", this->key_type_name_());
  ESP_LOGCONFIG(TAG, "  Root-ID: %u", this->root_id_);
  if (this->key_type_ != 0) {
    ESP_LOGCONFIG(TAG, "  User-ID: %u", this->user_id_);
    ESP_LOGCONFIG(TAG, "  Gültig von: %llu", static_cast<unsigned long long>(this->valid_from_));
    ESP_LOGCONFIG(TAG, "  Gültig bis: %llu", static_cast<unsigned long long>(this->valid_until_));
  }
  if (this->key_type_ == 2) {
    ESP_LOGCONFIG(TAG, "  OTK-ID: %u", this->otk_id_);
  }
  ESP_LOGCONFIG(TAG, "  Schlüssel: 32 Byte (wird nicht geloggt)");
  ESP_LOGCONFIG(TAG, "  BLE-Adresstyp: %s", this->address_type_name_());
  ESP_LOGCONFIG(TAG, "  Status-Textsensor: %s", YESNO(this->status_text_sensor_ != nullptr));
  ESP_LOGCONFIG(TAG, "  Torstatus-Textsensor: %s", YESNO(this->gate_state_text_sensor_ != nullptr));
  ESP_LOGCONFIG(TAG, "  Torpositions-Sensor: %s", YESNO(this->gate_position_sensor_ != nullptr));
  ESP_LOGCONFIG(TAG, "  Advertisement-Listener: %s", YESNO(this->tracker_listener_registered_));
  if (this->ble_parent_() != nullptr) {
    uint64_t address = this->ble_parent_()->get_address();
    ESP_LOGCONFIG(TAG, "  MAC: %02X:%02X:%02X:%02X:%02X:%02X",
                  static_cast<unsigned>((address >> 40) & 0xFF), static_cast<unsigned>((address >> 32) & 0xFF),
                  static_cast<unsigned>((address >> 24) & 0xFF), static_cast<unsigned>((address >> 16) & 0xFF),
                  static_cast<unsigned>((address >> 8) & 0xFF), static_cast<unsigned>(address & 0xFF));
  }
}

bool BlueSecurComponent::send_channel(uint8_t channel) {
  if (!this->key_valid_) {
    ESP_LOGE(TAG, "Schlüssel ist ungültig; Kanal %u wird nicht gesendet.", channel);
    this->publish_status_("Fehler: Schlüssel ist ungültig");
    return false;
  }
  if (channel < 1 || channel > 6) {
    ESP_LOGW(TAG, "Ungültiger Kanal %u (erlaubt: 1..6).", channel);
    return false;
  }
  if (this->request_queue_.size() >= 4) {
    ESP_LOGW(TAG, "Warteschlange voll; Kanal %u wurde nicht eingereiht.", channel);
    return false;
  }
  this->request_queue_.push_back(channel);
  ESP_LOGI(TAG, "Kanal %u eingereiht (%u Anfrage(n) offen).", channel,
           static_cast<unsigned>(this->request_queue_.size()));
  return true;
}

void BlueSecurComponent::publish_status_(const std::string &status) {
  ESP_LOGI(TAG, "%s", status.c_str());
  if (this->status_text_sensor_ != nullptr) {
    this->status_text_sensor_->publish_state(status);
  }
}

void BlueSecurComponent::publish_last_state_(uint16_t state) {
  if (this->last_state_sensor_ != nullptr) {
    this->last_state_sensor_->publish_state(static_cast<float>(state));
  }
}

// Appends every manufacturer-specific payload with a matching company ID found
// in an advertising / scan-response buffer (EIR) to `out`, preserving order.
static void collect_manufacturer_payload_(const uint8_t *payload, uint8_t len, std::vector<uint8_t> &out) {
  size_t offset = 0;
  while (offset + 2 < len) {
    const uint8_t field_length = payload[offset++];  // length of the AD record (type + data)
    if (field_length == 0) {
      continue;  // zero padding
    }
    const uint8_t record_type = payload[offset++];
    const uint8_t *record = &payload[offset];
    const uint8_t record_length = field_length - 1;
    offset += record_length;

    if (record_type == ESP_BLE_AD_MANUFACTURER_SPECIFIC_TYPE && record_length >= 2) {
      const uint16_t company_id = static_cast<uint16_t>(record[0] | (record[1] << 8));
      if (company_id == ADVERTISEMENT_COMPANY_ID || company_id == ADVERTISEMENT_COMPANY_ID_LEGACY) {
        out.insert(out.end(), record + 2, record + record_length);
      }
    }
  }
}

bool BlueSecurComponent::parse_devices(const espbt::BLEScanResult *scan_results, size_t count) {
  bool matched = false;
  const uint64_t expected = this->ble_parent_() != nullptr ? this->ble_parent_()->get_address() : 0;

  for (size_t i = 0; i < count; i++) {
    const auto &scan_result = scan_results[i];
    this->adv_count_++;

    const uint64_t address = (static_cast<uint64_t>(scan_result.bda[0]) << 40) |
                             (static_cast<uint64_t>(scan_result.bda[1]) << 32) |
                             (static_cast<uint64_t>(scan_result.bda[2]) << 24) |
                             (static_cast<uint64_t>(scan_result.bda[3]) << 16) |
                             (static_cast<uint64_t>(scan_result.bda[4]) << 8) |
                             static_cast<uint64_t>(scan_result.bda[5]);
    if (this->ble_parent_() == nullptr || address != expected) {
      continue;
    }
    matched = true;
    this->adv_match_++;
    if (scan_result.scan_rsp_len > 0) {
      this->adv_with_rsp_++;
      if (scan_result.scan_rsp_len > this->adv_max_rsp_len_) {
        this->adv_max_rsp_len_ = scan_result.scan_rsp_len;
      }
    }

    // The drive's 23-byte status payload (device ID 2 + 13 status bytes + 8
    // serial bytes) is split over the advertising packet and the scan response.
    // ESP-IDF stores the advertising data first and the scan response directly
    // after it, so collecting the manufacturer records of both parts in buffer
    // order rebuilds the full payload.
    const uint16_t total_len =
        static_cast<uint16_t>(scan_result.adv_data_len) + static_cast<uint16_t>(scan_result.scan_rsp_len);
    std::vector<uint8_t> payload;
    collect_manufacturer_payload_(scan_result.ble_adv, static_cast<uint8_t>(total_len), payload);

    ESP_LOGD(TAG, "Advertisement %02X:%02X:%02X:%02X:%02X:%02X: Adv %u Byte, Scan-Response %u Byte, Payload %u Byte",
             scan_result.bda[0], scan_result.bda[1], scan_result.bda[2], scan_result.bda[3], scan_result.bda[4],
             scan_result.bda[5], static_cast<unsigned>(scan_result.adv_data_len),
             static_cast<unsigned>(scan_result.scan_rsp_len), static_cast<unsigned>(payload.size()));

    this->handle_gate_payload_(payload);
  }
  return matched;
}

void BlueSecurComponent::handle_gate_payload_(const std::vector<uint8_t> &payload) {
  if (payload.size() < 2) {
    return;
  }

  // payload[0] is the product ID, payload[1] the product class.  A start
  // fragment is recognised by a known product class.
  const bool looks_like_start = payload[1] >= 1 && payload[1] <= 3;

  if (looks_like_start) {
    if (payload.size() < 15) {
      // Advertising fragment only: remember it until the scan response (which
      // carries the gate position) arrives.
      this->adv_fragment_count_++;
      this->adv_fragment_ = payload;
      this->adv_fragment_ms_ = millis();
      return;
    }
    if (payload.size() < 23 && !this->adv_fragment_.empty() &&
        static_cast<uint32_t>(millis() - this->adv_fragment_ms_) < 3000) {
      // Ambiguous length: prefer combining with the advertising fragment seen
      // moments ago, which yields the complete payload.
      std::vector<uint8_t> combined = this->adv_fragment_;
      combined.insert(combined.end(), payload.begin(), payload.end());
      this->adv_complete_++;
      this->publish_gate_advertisement_(combined.data(), combined.size());
      return;
    }
    // Advertising + scan response merged (or a complete single record).
    this->adv_complete_++;
    this->publish_gate_advertisement_(payload.data(), payload.size());
    return;
  }

  // No valid start byte: this is the scan-response fragment without its
  // advertising part.  Complete it with the fragment captured moments ago.
  if (!this->adv_fragment_.empty() && static_cast<uint32_t>(millis() - this->adv_fragment_ms_) < 3000) {
    std::vector<uint8_t> combined = this->adv_fragment_;
    combined.insert(combined.end(), payload.begin(), payload.end());
    if (combined.size() >= 15 && combined[1] >= 1 && combined[1] <= 3) {
      this->adv_complete_++;
      this->publish_gate_advertisement_(combined.data(), combined.size());
      return;
    }
  }

  this->adv_fragment_count_++;
  ESP_LOGD(TAG, "Herstellerdaten ohne gültigen Produkt-Start (%u Byte) verworfen.",
           static_cast<unsigned>(payload.size()));
}

#ifdef USE_ESP32_BLE_DEVICE
bool BlueSecurComponent::parse_device(const espbt::ESPBTDevice &device) {
  // Parsed-advertisement listener path.  May be invoked in addition to the
  // YAML on_ble_advertise trigger; duplicate deliveries are harmless because
  // the status is only published on change.
  return this->handle_advertisement(device);
}

bool BlueSecurComponent::handle_advertisement(const espbt::ESPBTDevice &device) {
  this->adv_parsed_calls_++;
  if (this->ble_parent_() == nullptr || device.address_uint64() != this->ble_parent_()->get_address()) {
    return false;
  }

  const auto company_uuid = espbt::ESPBTUUID::from_uint16(ADVERTISEMENT_COMPANY_ID);
  const auto legacy_uuid = espbt::ESPBTUUID::from_uint16(ADVERTISEMENT_COMPANY_ID_LEGACY);
  std::vector<uint8_t> payload;
  for (const auto &md : device.get_manufacturer_datas()) {
    if (md.uuid == company_uuid || md.uuid == legacy_uuid) {
      payload.insert(payload.end(), md.data.begin(), md.data.end());
    }
  }
  if (payload.empty()) {
    for (const auto &md : device.get_manufacturer_datas()) {
      if (md.data.size() >= 2) {
        payload.assign(md.data.begin(), md.data.end());
        break;
      }
    }
  }
  if (payload.size() < 2) {
    return false;
  }
  this->handle_gate_payload_(payload);
  return true;
}
#endif

void BlueSecurComponent::publish_gate_advertisement_(const uint8_t *data, size_t length) {
  // Layout in the manufacturer data (company ID already removed by the BLE
  // scanner): device ID (2 bytes), status data (13 bytes), serial number.
  // The app copies the 13 status bytes into ServiceProduct::ParseData().
  static constexpr size_t MIN_LENGTH = 15;
  if (data == nullptr || length < MIN_LENGTH) {
    return;
  }

  const uint8_t product_class = data[1];
  uint8_t position_state;
  float opening_progress;

  if (product_class == 2) {
    // SupraMatic 4, Rollmatic 2, SilentDrive 2, SupraMatic 4 H4.
    position_state = data[6] & 0x0F;
    opening_progress = static_cast<float>(data[7]) / 2.0f;
  } else if (product_class == 3) {
    // ST560/ST545.
    position_state = data[7];
    opening_progress = static_cast<float>(data[8]) / 2.0f;
  } else {
    // HET devices do not advertise a gate position.
    return;
  }

  const bool in_action = (data[2] & 0x40) != 0;
  if (opening_progress > 100.0f) {
    opening_progress = 100.0f;
  }

  ESP_LOGD(TAG, "Advertising: Produkt-ID %u, Produktklasse %u, Torstatus %u (%.1f %%), Bewegung: %s", data[0],
           product_class, position_state, opening_progress, in_action ? "ja" : "nein");
  ESP_LOGD(TAG, "  Rohdaten (%u Byte): %s", static_cast<unsigned>(length),
           format_hex_pretty(data, length).c_str());

  if (this->gate_state_text_sensor_ != nullptr && this->last_gate_state_ != static_cast<int8_t>(position_state)) {
    this->gate_state_text_sensor_->publish_state(gate_state_name(position_state));
    this->last_gate_state_ = static_cast<int8_t>(position_state);
  }

  if (this->gate_position_sensor_ != nullptr &&
      (std::isnan(this->last_gate_position_) ||
       std::fabs(opening_progress - this->last_gate_position_) >= 0.25f)) {
    this->gate_position_sensor_->publish_state(opening_progress);
    this->last_gate_position_ = opening_progress;
  }
}

void BlueSecurComponent::reset_link_state_() {
  this->rx_buffer_.clear();
  this->rx_expected_ = 0;
  this->tx_frame_.clear();
  this->tx_offset_ = 0;
  this->tx_chunk_len_ = 0;
  this->have_challenge_ = false;
  this->challenge_.fill(0);
  this->notify_registered_ = false;
  this->enabled_received_ = false;
  this->rx_handle_ = 0;
  this->tx_handle_ = 0;
  this->write_with_response_ = true;
}

void BlueSecurComponent::start_next_request_() {
  if (this->phase_ != Phase::IDLE || this->request_queue_.empty() || this->ble_parent_() == nullptr ||
      this->ble_parent_()->state() != espbt::ClientState::IDLE) {
    return;
  }
  this->active_channel_ = this->request_queue_.front();
  this->request_queue_.pop_front();

  this->reset_link_state_();
  this->start_allowed_ms_ = 0;
  this->expect_disconnect_ = false;
  this->phase_ = Phase::STOPPING_SCAN;
  this->deadline_ = millis() + 5000;
  this->scan_stop_requested_ = false;

  // The scanner runs between commands to receive the advertisements that
  // carry the gate state.  Stop it first and wait until ESP-IDF reports IDLE;
  // connecting while a scan is still winding down can fail with GATT 133 /
  // HCI reason 0x3E.  loop() calls begin_connection_() once the scanner has
  // stopped.
  auto *tracker = espbt::global_esp32_ble_tracker;
  if (tracker == nullptr || tracker->get_scanner_state() == espbt::ScannerState::IDLE ||
      tracker->get_scanner_state() == espbt::ScannerState::FAILED) {
    this->begin_connection_();
  } else {
    this->publish_status_("Stoppe BLE-Scan ...");
    if (tracker->get_scanner_state() == espbt::ScannerState::RUNNING) {
      tracker->stop_scan();
      this->scan_stop_requested_ = true;
    }
  }
}

void BlueSecurComponent::begin_connection_() {
  if (this->phase_ != Phase::STOPPING_SCAN || this->ble_parent_() == nullptr) {
    return;
  }

  // BlueSecur drives normally use a random static BLE address.  ESPHome's
  // ble_client with auto_connect:false never sees the scan result and would
  // otherwise use the default public address type, which fails with
  // GATT status 133 / HCI reason 0x3E.
  this->ble_parent_()->set_remote_addr_type(static_cast<esp_ble_addr_type_t>(this->address_type_));

  this->phase_ = Phase::CONNECTING;
  this->deadline_ = millis() + 12000;
  this->publish_status_("Verbinde mit Antrieb ...");
  this->ble_parent_()->connect();

  // stop_scan() disables continuous scanning.  Enable it again after the
  // connection has been initiated, so scanning resumes once the command is
  // finished without racing the connection setup.
  if (espbt::global_esp32_ble_tracker != nullptr) {
    espbt::global_esp32_ble_tracker->set_scan_continuous(true);
  }
}

void BlueSecurComponent::loop() {
  // loop() is invoked both by the Application and by the parent BLE client.
  // The guard prevents a double state-machine step in the same scheduler tick.
  if (this->in_loop_) {
    return;
  }
  this->in_loop_ = true;

  // The BLE tracker may not have been set up yet when this component's
  // setup() ran.  Retry once per loop until registration succeeds.
  this->register_tracker_listener_();

  const uint32_t now = millis();

  // Periodic advertisement diagnostic (INFO, every 10 s).  This runs from the
  // component loop, so it also reports when no advertisement reaches us at all.
  if (time_reached_(now, this->adv_stats_ms_)) {
    this->adv_stats_ms_ = now + 10000;
    auto *tracker = espbt::global_esp32_ble_tracker;
    const char *scanner_state = "kein Tracker";
    if (tracker != nullptr) {
      switch (tracker->get_scanner_state()) {
        case espbt::ScannerState::IDLE:
          scanner_state = "IDLE";
          break;
        case espbt::ScannerState::STARTING:
          scanner_state = "STARTING";
          break;
        case espbt::ScannerState::RUNNING:
          scanner_state = "RUNNING";
          break;
        case espbt::ScannerState::FAILED:
          scanner_state = "FAILED";
          break;
        case espbt::ScannerState::STOPPING:
          scanner_state = "STOPPING";
          break;
      }
    }
    ESP_LOGI(TAG,
             "Diagnose: Listener %s (Parser-Typ %u), Scanner %s, gesehen %u (davon Antrieb %u), geparst %u; komplett %u, "
             "nur Fragment %u, mit Scan-Response %u (max %u Byte)",
             YESNO(this->tracker_listener_registered_), static_cast<unsigned>(this->get_advertisement_parser_type()),
             scanner_state, static_cast<unsigned>(this->adv_count_), static_cast<unsigned>(this->adv_match_),
             static_cast<unsigned>(this->adv_parsed_calls_), static_cast<unsigned>(this->adv_complete_),
             static_cast<unsigned>(this->adv_fragment_count_), static_cast<unsigned>(this->adv_with_rsp_),
             static_cast<unsigned>(this->adv_max_rsp_len_));
    this->adv_count_ = 0;
    this->adv_parsed_calls_ = 0;
    this->adv_match_ = 0;
    this->adv_complete_ = 0;
    this->adv_fragment_count_ = 0;
    this->adv_with_rsp_ = 0;
    this->adv_max_rsp_len_ = 0;
  }

  if (this->phase_ == Phase::IDLE && !this->request_queue_.empty() && this->ble_parent_() != nullptr &&
      this->ble_parent_()->state() == espbt::ClientState::IDLE &&
      (this->start_allowed_ms_ == 0 || time_reached_(now, this->start_allowed_ms_))) {
    this->start_next_request_();
  }

  if (this->phase_ == Phase::STOPPING_SCAN) {
    auto *tracker = espbt::global_esp32_ble_tracker;
    if (tracker == nullptr || tracker->get_scanner_state() == espbt::ScannerState::IDLE ||
        tracker->get_scanner_state() == espbt::ScannerState::FAILED) {
      this->begin_connection_();
    } else if (tracker->get_scanner_state() == espbt::ScannerState::RUNNING &&
               !this->scan_stop_requested_) {
      this->scan_stop_requested_ = true;
      tracker->stop_scan();
    }
  }

  if (this->phase_ == Phase::SENDING_NO_RSP && time_reached_(now, this->next_chunk_ms_)) {
    this->tx_offset_ += this->tx_chunk_len_;
    if (this->tx_offset_ < this->tx_frame_.size()) {
      this->send_next_chunk_();
    } else {
      this->phase_ = Phase::WAITING_RESPONSE;
      this->deadline_ = millis() + 7000;
      this->publish_status_("Warte auf Antwort des Antriebs ...");
    }
  }

  if (this->deadline_ != 0 && this->phase_ != Phase::IDLE && time_reached_(now, this->deadline_)) {
    if (this->phase_ == Phase::DISCONNECTING) {
      this->phase_ = Phase::IDLE;
      this->deadline_ = 0;
      this->reset_link_state_();
      this->active_channel_ = 0;
      this->start_allowed_ms_ = millis() + 150;
    } else {
      this->fail_active_("Zeitüberschreitung");
    }
  }

  this->in_loop_ = false;
}

void BlueSecurComponent::gattc_event_handler(esp_gattc_cb_event_t event, esp_gatt_if_t gattc_if,
                                             esp_ble_gattc_cb_param_t *param) {
  switch (event) {
    case ESP_GATTC_CONNECT_EVT: {
      if (this->phase_ == Phase::CONNECTING) {
        this->phase_ = Phase::DISCOVERING;
        this->deadline_ = millis() + 12000;
      }
      break;
    }
    case ESP_GATTC_OPEN_EVT: {
      if (param->open.status != ESP_GATT_OK && param->open.status != ESP_GATT_ALREADY_OPEN &&
          this->phase_ != Phase::IDLE) {
        this->fail_active_("Verbindungsaufbau fehlgeschlagen");
      } else if (this->phase_ == Phase::CONNECTING) {
        this->phase_ = Phase::DISCOVERING;
        this->deadline_ = millis() + 12000;
      }
      break;
    }
    case ESP_GATTC_SEARCH_CMPL_EVT: {
      if (this->phase_ != Phase::DISCOVERING && this->phase_ != Phase::CONNECTING) {
        break;
      }
      if (this->ble_parent_() == nullptr) {
        this->fail_active_("Kein BLE-Client");
        break;
      }

      auto service_uuid = espbt::ESPBTUUID::from_raw(SERVICE_UUID);
      auto rx_uuid = espbt::ESPBTUUID::from_raw(RX_UUID);
      auto tx_uuid = espbt::ESPBTUUID::from_raw(TX_UUID);

      auto *service = this->ble_parent_()->get_service(service_uuid);
      if (service == nullptr) {
        this->fail_active_("BlueSecur-Service nicht gefunden");
        break;
      }
      auto *rx = service->get_characteristic(rx_uuid);
      auto *tx = service->get_characteristic(tx_uuid);
      if (rx == nullptr || tx == nullptr) {
        this->fail_active_("BlueSecur-Charakteristiken nicht gefunden");
        break;
      }

      if ((rx->properties & ESP_GATT_CHAR_PROP_BIT_NOTIFY) == 0) {
        this->fail_active_("RX-Charakteristik unterstützt keine Notifications");
        break;
      }
      if ((tx->properties & ESP_GATT_CHAR_PROP_BIT_WRITE) != 0) {
        this->write_with_response_ = true;
      } else if ((tx->properties & ESP_GATT_CHAR_PROP_BIT_WRITE_NR) != 0) {
        this->write_with_response_ = false;
      } else {
        this->fail_active_("TX-Charakteristik ist nicht beschreibbar");
        break;
      }

      this->rx_handle_ = rx->handle;
      this->tx_handle_ = tx->handle;

      auto status = esp_ble_gattc_register_for_notify(this->ble_parent_()->get_gattc_if(),
                                                      this->ble_parent_()->get_remote_bda(), this->rx_handle_);
      if (status != ESP_OK) {
        ESP_LOGE(TAG, "esp_ble_gattc_register_for_notify fehlgeschlagen: %d", status);
        this->fail_active_("Notify-Registrierung fehlgeschlagen");
        break;
      }

      this->phase_ = Phase::ENABLING_NOTIFY;
      this->deadline_ = millis() + 6000;
      ESP_LOGD(TAG, "BlueSecur-Service gefunden (RX-Handle 0x%04X, TX-Handle 0x%04X).",
               this->rx_handle_, this->tx_handle_);
      break;
    }
    case ESP_GATTC_REG_FOR_NOTIFY_EVT: {
      if (param->reg_for_notify.handle != this->rx_handle_) {
        break;
      }
      if (param->reg_for_notify.status != ESP_GATT_OK) {
        ESP_LOGE(TAG, "Notify-Registrierung Status %d", param->reg_for_notify.status);
        this->fail_active_("Notify-Registrierung abgelehnt");
        break;
      }
      this->notify_registered_ = true;
      this->node_state = espbt::ClientState::ESTABLISHED;
      if (this->enabled_received_ && this->have_challenge_) {
        // The drive sent ENABLED before the registration event arrived.
        this->phase_ = Phase::READY;
        this->deadline_ = 0;
        this->send_current_command_();
      } else {
        this->phase_ = Phase::WAIT_ENABLED;
        this->deadline_ = millis() + 5000;
        ESP_LOGD(TAG, "Notifications aktiviert; warte auf ENABLED.");
      }
      break;
    }
    case ESP_GATTC_WRITE_CHAR_EVT: {
      if (param->write.handle != this->tx_handle_ || this->phase_ != Phase::SENDING) {
        break;
      }
      if (param->write.status != ESP_GATT_OK) {
        ESP_LOGE(TAG, "Schreiben fehlgeschlagen: %d", param->write.status);
        this->fail_active_("Schreiben fehlgeschlagen");
        break;
      }
      this->tx_offset_ += this->tx_chunk_len_;
      if (this->tx_offset_ < this->tx_frame_.size()) {
        this->send_next_chunk_();
      } else {
        this->phase_ = Phase::WAITING_RESPONSE;
        this->deadline_ = millis() + 7000;
        this->publish_status_("Warte auf Antwort des Antriebs ...");
      }
      break;
    }
    case ESP_GATTC_NOTIFY_EVT: {
      if (param->notify.handle != this->rx_handle_ || param->notify.value_len == 0) {
        break;
      }
      this->handle_notification_(param->notify.value, param->notify.value_len);
      break;
    }
    case ESP_GATTC_DISCONNECT_EVT: {
      this->notify_registered_ = false;
      if (this->phase_ == Phase::DISCONNECTING) {
        ESP_LOGD(TAG, "Verbindung getrennt (erwartet).");
      } else if (this->phase_ != Phase::IDLE) {
        const uint8_t reason = param->disconnect.reason;
        const uint8_t channel = this->active_channel_;
        // The command has only been written once we reach SENDING/WAITING_RESPONSE.
        // A disconnect before that is a pure link-layer problem; afterwards the
        // drive has actively dropped the link (e.g. channel not released/taught).
        const bool command_sent = this->phase_ == Phase::SENDING || this->phase_ == Phase::SENDING_NO_RSP ||
                                  this->phase_ == Phase::WAITING_RESPONSE;
        ESP_LOGW(TAG, "Verbindung unerwartet getrennt (Grund 0x%02X, Kanal %u%s).", reason, channel,
                 command_sent ? ", Befehl gesendet" : ", noch kein Befehl");
        if (reason == 0x3B) {
          // 0x3B is an HCI error ("unacceptable connection parameters").  It is
          // reported both when the link never came up and when the drive drops
          // an established link.  The channel number cannot influence the
          // connection setup itself, so do not blame the channel here.
          if (command_sent && channel != 0) {
            ESP_LOGW(TAG,
                     "Der Antrieb hat die Verbindung nach dem Befehl abgelehnt. Kanal %u ist "
                     "vermutlich nicht freigegeben oder nicht eingelernt.",
                     channel);
            this->publish_status_("Antrieb hat Verbindung abgelehnt (Kanal " + std::to_string(channel) +
                                  " nicht verfügbar?)");
          } else {
            ESP_LOGW(TAG, "Verbindungsaufbau abgelehnt (0x3B). Erneut versuchen und Abstand prüfen.");
            this->publish_status_("Verbindungsaufbau abgelehnt (0x3B)");
          }
        } else if (reason == 0x3E) {
          ESP_LOGW(TAG,
                   "Hinweis zu 0x3E: Bluetooth am Smartphone ausschalten, aktuelle MAC per "
                   "BLE-Scan prüfen und ESP32 näher an den Antrieb bringen.");
          this->publish_status_("Verbindung fehlgeschlagen (0x3E): Handy-BT/MAC/Abstand prüfen");
        } else {
          this->publish_status_("Verbindung getrennt");
        }
      }
      this->phase_ = Phase::IDLE;
      this->deadline_ = 0;
      this->expect_disconnect_ = false;
      this->reset_link_state_();
      this->active_channel_ = 0;
      // Do not reconnect from inside the GATT callback.  The matching CLOSE_EVT
      // may still be pending; loop() waits for the grace period and for the
      // parent client to reach IDLE.
      this->start_allowed_ms_ = millis() + 150;
      break;
    }
    case ESP_GATTC_CLOSE_EVT: {
      this->notify_registered_ = false;
      if (this->phase_ == Phase::DISCONNECTING) {
        ESP_LOGD(TAG, "GATT-Verbindung geschlossen (erwartet).");
      } else if (this->phase_ != Phase::IDLE) {
        ESP_LOGW(TAG, "GATT-Verbindung unerwartet geschlossen.");
        this->publish_status_("Verbindung getrennt");
      }
      this->phase_ = Phase::IDLE;
      this->deadline_ = 0;
      this->expect_disconnect_ = false;
      this->reset_link_state_();
      this->active_channel_ = 0;
      this->start_allowed_ms_ = millis() + 150;
      break;
    }
    default:
      break;
  }
}

void BlueSecurComponent::handle_notification_(const uint8_t *data, uint16_t length) {
  if (this->rx_expected_ == 0) {
    if (length < 3) {
      ESP_LOGW(TAG, "Notification zu kurz (%u Byte).", length);
      return;
    }
    const uint8_t io_id = data[0];
    const uint16_t total_length = static_cast<uint16_t>(data[1] | (data[2] << 8));
    if (io_id != 1 || total_length < 3 || total_length > 1024) {
      ESP_LOGW(TAG, "Ungültiger IO-Rahmen: IO-ID 0x%02X, Länge %u.", io_id, total_length);
      return;
    }
    this->rx_expected_ = total_length - 3;
    // Keep ALL received bytes — the drive may send extra status data beyond what we
    // expect for this notification type.  Truncating loses useful payload.
    this->rx_buffer_.assign(data + 3, data + length);
  } else {
    this->rx_buffer_.insert(this->rx_buffer_.end(), data, data + length);
  }

  if (this->rx_expected_ > 0 && this->rx_buffer_.size() >= static_cast<size_t>(this->rx_expected_)) {
    const size_t handled = std::min(this->rx_buffer_.size(),
                                    static_cast<size_t>(this->rx_expected_));
    this->process_signed_payload_(this->rx_buffer_.data(), handled);

    // If the drive sent more bytes than expected, log them compactly once per cycle.
    if (this->rx_buffer_.size() > static_cast<size_t>(this->rx_expected_)) {
      ESP_LOGD(TAG, "Notification: %u gesamt/Body; extra %u Byte nach Expected verworfen.",
               static_cast<unsigned>(length),
               static_cast<unsigned>(this->rx_buffer_.size() - this->rx_expected_));
    }

    this->rx_buffer_.clear();
    this->rx_expected_ = 0;
  }
}

void BlueSecurComponent::process_signed_payload_(const uint8_t *data, size_t length) {
  if (length < 12) {
    ESP_LOGW(TAG, "Signierte Notification zu kurz (%u Byte).", static_cast<unsigned>(length));
    if (this->phase_ == Phase::WAIT_ENABLED || this->phase_ == Phase::WAITING_RESPONSE) {
      this->fail_active_("Ungültige Notification");
    }
    return;
  }

  std::memcpy(this->challenge_.data(), data, 8);
  this->have_challenge_ = true;

  const uint16_t type = get_u16_(data + 8);
  // Bytes 10..11 contain a length/reserved field; the app ignores it.
  const uint8_t *payload = data + 12;
  const size_t payload_len = length - 12;

  ESP_LOGD(TAG, "Notification Typ 0x%04X, Nutzdaten %u Byte.", type,
           static_cast<unsigned>(payload_len));

  switch (type) {
    case NOTIFY_ENABLED: {
      this->enabled_received_ = true;
      if (this->phase_ == Phase::WAIT_ENABLED) {
        this->phase_ = Phase::READY;
        this->deadline_ = 0;
        this->send_current_command_();
      } else if (this->phase_ == Phase::ENABLING_NOTIFY) {
        // The ENABLED notification overtook ESP_GATTC_REG_FOR_NOTIFY_EVT.
        // send_current_command_() is called once the registration event is
        // processed.
        ESP_LOGD(TAG, "ENABLED vor REG_FOR_NOTIFY_EVT empfangen.");
      }
      break;
    }
    case NOTIFY_GATE_STATE: {
      if (payload_len > 15) {
        const uint16_t state = get_u16_(payload);
        this->publish_last_state_(state);
        // The notification may overtake the ESP_GATTC_WRITE_CHAR_EVT for the
        // last chunk.  In that case the command has already been sent
        // completely even though the state machine is still in SENDING.
        const bool all_chunks_queued =
            !this->tx_frame_.empty() &&
            this->tx_offset_ + this->tx_chunk_len_ >= this->tx_frame_.size();
        const bool response_phase =
            this->phase_ == Phase::WAITING_RESPONSE ||
            ((this->phase_ == Phase::SENDING || this->phase_ == Phase::SENDING_NO_RSP) &&
             all_chunks_queued);
        if (response_phase) {
          this->finish_active_();
        }
      } else {
        // The original app treats GATE_STATE with <= 15 payload bytes as a
        // non-final message and keeps waiting for the complete response.
        ESP_LOGD(TAG, "GATE_STATE-Zwischenmeldung (%u Byte).", static_cast<unsigned>(payload_len));
      }
      break;
    }
    case NOTIFY_REQUEST_CLOCK: {
      this->publish_status_("Antrieb bittet um Zeitsynchronisation (bitte App verwenden)");
      break;
    }
    case NOTIFY_CLOCK_DATA: {
      ESP_LOGD(TAG, "CLOCK_DATA empfangen.");
      break;
    }
    case NOTIFY_IMPULS_INVALID_CLOCK: {
      this->fail_active_("Antriebsuhr ist nicht gesetzt (IMPULS_INVALID_CLOCK)");
      break;
    }
    default: {
      if (type >= 65280) {
        char message[64];
        std::snprintf(message, sizeof(message), "Antrieb meldet Fehler 0x%04X", type);
        this->fail_active_(message);
      } else {
        ESP_LOGW(TAG, "Unerwartete Notification 0x%04X ignoriert.", type);
      }
      break;
    }
  }
}

void BlueSecurComponent::send_current_command_() {
  if (this->phase_ != Phase::READY) {
    return;
  }
  if (!this->have_challenge_) {
    this->fail_active_("Kein Challenge vom Antrieb erhalten");
    return;
  }

  this->tx_frame_.clear();
  if (!this->build_command_(this->active_channel_, this->tx_frame_)) {
    this->fail_active_("Befehl konnte nicht erstellt werden");
    return;
  }

  this->tx_offset_ = 0;
  this->phase_ = Phase::SENDING;
  this->deadline_ = millis() + 6000;
  this->publish_status_("Sende Befehl für Kanal " + std::to_string(this->active_channel_) + " ...");
  this->send_next_chunk_();
}

void BlueSecurComponent::send_next_chunk_() {
  if (this->ble_parent_() == nullptr || this->tx_offset_ >= this->tx_frame_.size()) {
    return;
  }
  if (this->tx_handle_ == 0) {
    this->fail_active_("TX-Handle fehlt");
    return;
  }

  const size_t chunk = std::min<size_t>(20, this->tx_frame_.size() - this->tx_offset_);
  this->tx_chunk_len_ = static_cast<uint16_t>(chunk);
  const esp_gatt_write_type_t write_type =
      this->write_with_response_ ? ESP_GATT_WRITE_TYPE_RSP : ESP_GATT_WRITE_TYPE_NO_RSP;

  auto status = esp_ble_gattc_write_char(this->ble_parent_()->get_gattc_if(), this->ble_parent_()->get_conn_id(),
                                         this->tx_handle_, this->tx_chunk_len_,
                                         this->tx_frame_.data() + this->tx_offset_, write_type,
                                         ESP_GATT_AUTH_REQ_NONE);
  if (status != ESP_OK) {
    ESP_LOGE(TAG, "esp_ble_gattc_write_char fehlgeschlagen: %d", status);
    this->fail_active_("BLE-Schreibvorgang fehlgeschlagen");
    return;
  }

  this->phase_ = this->write_with_response_ ? Phase::SENDING : Phase::SENDING_NO_RSP;
  this->deadline_ = millis() + 6000;
  if (!this->write_with_response_) {
    this->next_chunk_ms_ = millis() + 40;
  }
}

bool BlueSecurComponent::build_command_(uint8_t channel, std::vector<uint8_t> &frame) {
  if (!this->key_valid_ || !this->have_challenge_) {
    return false;
  }
  if (channel < 1 || channel > 6) {
    return false;
  }

  uint16_t command = static_cast<uint16_t>(0x0011 + (channel - 1));
  if (this->key_type_ != 0) {
    command |= 0x0100;
  }

  std::vector<uint8_t> payload;
  if (this->key_type_ == 0) {
    const time_t now = std::time(nullptr);
    if (now < 1600000000) {
      ESP_LOGE(TAG, "Systemzeit ist nicht synchronisiert; Root-Key-Befehl benötigt eine gültige Uhrzeit.");
      this->publish_status_("Systemzeit nicht synchronisiert");
      return false;
    }
    put_u64_(payload, static_cast<uint64_t>(now));
  } else if (this->key_type_ == 1) {
    payload.push_back(this->user_id_);
    put_u64_(payload, this->valid_from_);
    put_u64_(payload, this->valid_until_);
  } else if (this->key_type_ == 2) {
    payload.push_back(this->user_id_);
    put_u64_(payload, this->valid_from_);
    put_u64_(payload, this->valid_until_);
    put_u16_(payload, this->otk_id_);
  } else {
    return false;
  }

  const size_t signed_length = 6 + payload.size() + 32;
  if (signed_length + 3 > 0xFFFF) {
    return false;
  }

  std::vector<uint8_t> signed_frame;
  signed_frame.reserve(signed_length);
  put_u16_(signed_frame, this->root_id_);
  put_u16_(signed_frame, command);
  put_u16_(signed_frame, static_cast<uint16_t>(signed_length));
  signed_frame.insert(signed_frame.end(), payload.begin(), payload.end());

  std::array<uint8_t, 32> mac{};
  if (!hmac_sha256_(this->key_.data(), this->key_.size(), signed_frame.data(), signed_frame.size(),
                    this->challenge_.data(), this->challenge_.size(), mac.data())) {
    return false;
  }
  signed_frame.insert(signed_frame.end(), mac.begin(), mac.end());

  frame.clear();
  frame.reserve(signed_frame.size() + 3);
  frame.push_back(1);
  put_u16_(frame, static_cast<uint16_t>(signed_frame.size() + 3));
  frame.insert(frame.end(), signed_frame.begin(), signed_frame.end());
  return true;
}

void BlueSecurComponent::finish_active_() {
  const uint8_t channel = this->active_channel_;
  this->publish_status_("Kanal " + std::to_string(channel) + " ausgelöst");
  this->active_channel_ = 0;
  this->deadline_ = millis() + 12000;
  this->expect_disconnect_ = true;
  this->phase_ = Phase::DISCONNECTING;
  if (this->ble_parent_() == nullptr || this->ble_parent_()->state() == espbt::ClientState::IDLE) {
    this->phase_ = Phase::IDLE;
    this->deadline_ = 0;
    this->reset_link_state_();
    this->start_allowed_ms_ = millis() + 150;
    return;
  }
  this->ble_parent_()->disconnect();
}

void BlueSecurComponent::fail_active_(const std::string &reason) {
  if (this->phase_ == Phase::IDLE || this->phase_ == Phase::DISCONNECTING) {
    return;
  }
  const uint8_t channel = this->active_channel_;
  ESP_LOGE(TAG, "Kanal %u: %s", channel, reason.c_str());
  this->publish_status_(std::string("Fehler: ") + reason);
  this->active_channel_ = 0;
  this->phase_ = Phase::DISCONNECTING;
  this->expect_disconnect_ = true;
  this->deadline_ = millis() + 12000;

  if (this->ble_parent_() == nullptr || this->ble_parent_()->state() == espbt::ClientState::IDLE) {
    this->phase_ = Phase::IDLE;
    this->deadline_ = 0;
    this->reset_link_state_();
    this->start_allowed_ms_ = millis() + 150;
    return;
  }
  this->ble_parent_()->disconnect();
}

void BlueSecurComponent::put_u16_(std::vector<uint8_t> &out, uint16_t value) {
  out.push_back(static_cast<uint8_t>(value & 0xFF));
  out.push_back(static_cast<uint8_t>((value >> 8) & 0xFF));
}

void BlueSecurComponent::put_u64_(std::vector<uint8_t> &out, uint64_t value) {
  for (uint8_t i = 0; i < 8; i++) {
    out.push_back(static_cast<uint8_t>((value >> (8 * i)) & 0xFF));
  }
}

uint16_t BlueSecurComponent::get_u16_(const uint8_t *data) {
  return static_cast<uint16_t>(data[0] | (data[1] << 8));
}

bool BlueSecurComponent::hmac_sha256_(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len,
                                      const uint8_t *challenge, size_t challenge_len, uint8_t *out) {
  const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (info == nullptr) {
    return false;
  }

  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  int ret = mbedtls_md_setup(&ctx, info, 1);
  if (ret != 0) {
    mbedtls_md_free(&ctx);
    return false;
  }

  ret = mbedtls_md_hmac_starts(&ctx, key, key_len);
  if (ret == 0) {
    ret = mbedtls_md_hmac_update(&ctx, data, data_len);
  }
  if (ret == 0) {
    ret = mbedtls_md_hmac_update(&ctx, challenge, challenge_len);
  }
  if (ret == 0) {
    ret = mbedtls_md_hmac_finish(&ctx, out);
  }

  mbedtls_md_free(&ctx);
  return ret == 0;
}

}  // namespace bluesecur
}  // namespace esphome

#endif  // USE_ESP32
