# ESPHome BlueSecur Component

ESPHome integration for Hörmann BlueSecur / BlueConnect BLE protocol used in
modern Hörmann garage door drives (SupraMatic 4, Rollmatic 2, SilentDrive 2, etc.).

This component implements the authenticated "execute channel" command over BLE.
It does **not** talk to the Hörmann cloud.

## Overview

The BlueSecur component connects to a Hörmann drive via BLE and sends
authenticated channel commands (open, close, stop, lighting, vent positions).
The protocol uses HMAC-SHA256 for authentication, with the key supplied by
the user.

### Supported Drives

- SupraMatic 4
- Rollmatic 2
- SilentDrive 2
- SupraMatic 4 H4
- ST560/ST545 (product class 3)
- HET drives (limited functionality)

### Key Types

- **Root Key (0)**: Most secure, contains root ID. Requires current Unix timestamp.
- **User Key (1)**: User-supplied, valid from/to dates.
- **One-Time Key (2)**: Single-use key with OTK ID.

## Installation

1. Copy the `components/bluesecur` directory into your ESPHome project's
   `components/` folder, or add it as an external component.

2. Add the BlueSecur component to your `configuration.yaml`:

   ```yaml
   esphome:
     name: your_garage_name

   external_components:
     - source:
         type: local
         path: /path/to/esphome-bluesecure/components
       components: [bluesecur]

   esp32:
     board: esp32dev

   ble_client:
     - mac_address: !secret bluesecur_mac
       id: drive_ble
       auto_connect: false

   bluesecur:
     id: bluesecur_drive
     ble_client_id: drive_ble
     key: !secret bluesecur_key
     root_id: !secret bluesecur_root_id
     key_type: !secret bluesecur_key_type
     address_type: random

     # Optional sensors
     status_text_sensor: bluesecur_status
     last_state_sensor: bluesecur_state
     gate_position_sensor: bluesecur_position
   ```

3. Configure secrets in `secrets.yaml`:

   ```yaml
   bluesecur_mac: "AA:BB:CC:DD:EE:FF"   # MAC address of the drive (see below)
   bluesecur_key: "0123456789ABCDEFFEDCBA9876543210"  # 32-byte key (64 hex chars)
   bluesecur_root_id: "1"                # Root ID (uint16), only for root key type
   bluesecur_key_type: "root"            # "root", "user", or "otk"
   bluesecur_user_id: "0"                # Only for user/otk key types
   bluesecur_valid_from: "0"             # Only for user/otk key types
   bluesecur_valid_until: "0"            # Only for user/otk key types
   bluesecur_otk_id: "0"                 # Only for otk key type
   ```

## BLE Scanning

To find the MAC address of your drive:

1. Use the `ble_scan.yaml` configuration:
   ```yaml
   esphome:
     name: bluesecur-scan

   esp32:
     board: esp32dev
     framework:
       type: esp-idf

   logger:
     level: DEBUG

   wifi:
     ssid: !secret wifi_ssid
     password: !secret wifi_password

   esp32_ble_tracker:
     scan_parameters:
       active: true
       continuous: true
     on_ble_advertise:
       - lambda: |-
           static const auto target =
               esphome::esp32_ble_tracker::ESPBTUUID::from_raw(
                   "669a9001-0008-968f-e311-6050405558b3");
           for (const auto &uuid : x.get_service_uuids()) {
             if (uuid == target) {
               uint64_t a = x.address_uint64();
               ESP_LOGI("bluesecur_scan",
                        "BlueSecur gefunden: %02X:%02X:%02X:%02X:%02X:%02X, "
                        "Adresstyp %u (0=public, 1=random), RSSI %d dBm",
                        (unsigned) ((a >> 40) & 0xFF), (unsigned) ((a >> 32) & 0xFF),
                        (unsigned) ((a >> 24) & 0xFF), (unsigned) ((a >> 16) & 0xFF),
                        (unsigned) ((a >> 8) & 0xFF), (unsigned) (a & 0xFF),
                        (unsigned) x.get_address_type(), x.get_rssi());
             }
           }
   ```

2. Flash and monitor the output. The drive will appear as:
   `BlueSecur gefunden: XX:XX:XX:XX:XX:XX, Adresstyp 1 (random), RSSI -xx dBm`

3. Copy the MAC address to `secrets.yaml` as `bluesecur_mac`.

## Channel Commands

The component supports 6 channels. Refer to the Hörmann app for your specific
drive's channel mapping:

| Channel | Typical Function (SupraMatic 4) |
|---------|----------------------------------|
| 1       | Impuls (trigger)                 |
| 2       | Licht (light)                    |
| 3       | Teil-Auf (partial open)          |
| 4       | Auf (open)                       |
| 5       | Zu (close)                       |
| 6       | Lüftungsposition (vent position) |

Usage in Home Assistant templates:

```yaml
button:
  - platform: template
    name: "Kanal 1 – Impuls"
    on_press:
      - lambda: 'id(bluesecur_drive).send_channel(1);'
```

## Configuration Options

| Option | Description | Required |
|--------|-------------|----------|
| `key` | 32-byte key (64 hex characters) | Yes |
| `key_type` | "root", "user", or "otk" (default: "root") | No |
| `root_id` | Root ID (uint16), required for root key type | Yes (if root) |
| `user_id` | User ID (uint8), required for user key type | No (default: 0) |
| `valid_from` | Validity start (Unix timestamp), required for user/otk | No (default: 0) |
| `valid_until` | Validity end (Unix timestamp), required for user/otk | No (default: 0) |
| `otk_id` | One-Time Key ID (uint16), required for otk key type | No (default: 0) |
| `address_type` | BLE address type: "public", "random", "rpa_public", "rpa_random" (default: "random") | No |
| `ble_client_id` | ID of the ble_client component | Yes |
| `status_text_sensor` | Optional text sensor for status messages | No |
| `last_state_sensor` | Optional sensor for raw gate state | No |
| `gate_state_text_sensor` | Optional text sensor for gate state text | No |
| `gate_position_sensor` | Optional sensor for gate opening progress (%) | No |

## Protocol Summary

The BlueSecur/BlueConnect protocol over BLE:

1. **Discovery**: Advertisements with company ID 0x07B4 (or legacy 0x0059)
   contain manufacturer data split across advertising packet and scan response.

2. **Connection**: GATT Client connects to:
   - Service UUID: `669a9001-0008-968f-e311-6050405558b3`
   - RX characteristic: `669a900a-0008-968f-e311-6050405558b3` (notify)
   - TX characteristic: `669a900c-0008-968f-e311-6050405558b3` (write)

3. **Authentication**:
   - Device sends a challenge (8 bytes) upon connection
   - Commands are built with: IO-ID (0x01), Root-ID, Command, payload,
     and HMAC-SHA256 signature
   - The key is used to compute the HMAC over the signed payload + challenge

4. **Command Format** (per channel):
   ```
   01                          # IO-ID (BlueConnect)
   uint16 LE                   # Total length from IO-ID (3 + signed_frame)
   uint16 LE                   # Root-ID
   uint16 LE                   # Command (0x0011..0x0016, +0x0100 for user/otk)
   uint16 LE                   # Length of signed_frame (6 + payload + 32)
   payload                     # Varies by key type (timestamp/user_id/validity/otk_id)
   HMAC-SHA256(key, signed_payload || challenge)  # 32 bytes
   ```

5. **Notifications**: After command, listen for gate state notifications
   (type 0x0001) on the RX characteristic.

## troubleshooting

- **Connection fails with GATT 133 / HCI 0x3E**: Change `address_type` from
  "random" to "public" (default is "random" as drives typically use random
  static addresses).

- **Drive rejects command with IMPULS_INVALID_CLOCK**: Ensure the ESP32 has
  valid time (via SNTP or Home Assistant time sync).

- **No gate state data**: Verify the drive is advertising and the MAC address
  is correct. Some drives split the 23-byte payload across advertising and
  scan response packets.

- **Key invalid**: The key must be exactly 32 bytes (64 hex characters).
  Use `tools/bluesecur_key.py` to extract from a cloud backup or SQLite
  database if needed.

## External Components

This project uses an external `bluesecur` component located in the `components/`
directory. The component is loaded locally and does not require any online
services beyond the initial key extraction (which uses the official BlueSecur
cloud API or a local SQLite database).

## Screenshot

Unten sehen Sie einen Screenshot der Home Assistant Benutzeroberfläche, der die BlueSecur-Steuerungen und -Sensoren zeigt, nachdem der ESP32 installiert und mit Home Assistant verbunden wurde.

![BlueSecur Home Assistant Screenshot]((screenshots/ha-view.png))

*Das Bild wurde vom Projektmaintainer hochgeladen und zeigt typische Konfigurationen mit Template-Buttons für die Kanäle sowie Sensoren für Torstatus, -position und BLE-Verbindungsstatus.*


## Disclaimer

Use of this software is at your own risk.

This project is an unofficial, private open-source project. It is not affiliated with Hörmann GmbH or its legal successors, and it is neither supported nor authorized by them.

The software is provided without warranty of any kind, either express or implied. This includes, in particular, any warranty of functionality, fitness for a particular purpose, or freedom from errors.

The authors and contributors accept no liability for any damages arising directly or indirectly from the use of this software. This includes, but is not limited to:

- Damage to the hardware
- Loss of warranty or guarantee claims against the manufacturer or installer
- Loss of yield or other consequential damages

