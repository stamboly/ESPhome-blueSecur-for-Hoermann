# ESPHome BlueSecur Komponente

ESPHome-Integration für das Hörmann BlueSecur-/BlueConnect-BLE-Protokoll, wie es
in modernen Hörmann-Garagentorantrieben (SupraMatic 4, Rollmatic 2, SilentDrive 2
usw.) verwendet wird.

Die Komponente implementiert den authentifizierten „Kanal ausführen“-Befehl über
BLE. Sie kommuniziert **nicht** mit der Hörmann-Cloud.

## Überblick

Die BlueSecur-Komponente verbindet sich per BLE mit einem Hörmann-Antrieb und
sendet authentifizierte Kanalbefehle (Öffnen, Schließen, Stopp, Licht,
Lüftungsposition). Die Authentifizierung erfolgt über HMAC-SHA256 mit dem vom
Benutzer bereitgestellten Schlüssel.

### Unterstützte Antriebe

- SupraMatic 4
- Rollmatic 2
- SilentDrive 2
- SupraMatic 4 H4
- ST560/ST545 (Produktklasse 3)
- HET-Antriebe (eingeschränkte Funktion)

### Schlüsseltypen

- **Root-Key (0)**: Sicherster Typ, enthält die Root-ID. Benötigt die aktuelle
  Unix-Zeit.
- **User-Key (1)**: Benutzerschlüssel mit Gültigkeitszeitraum.
- **One-Time-Key (2)**: Einmal-Schlüssel mit OTK-ID.

## Aufbau und Ablageorte – was kommt wohin?

Dieses Projekt besteht aus drei voneinander unabhängigen Teilen. Wichtig ist,
sie nicht zu verwechseln:

| Teil | Dateien | Ablageort | Zweck |
|------|---------|-----------|-------|
| **ESP32-Firmware** | `garagegate.yaml`, `components/bluesecur/` | ESPHome-Konfigurationsordner → per ESPHome **auf den ESP32 flashen** | Läuft auf dem ESP32 und steuert das Tor |
| **Schlüssel-Extraktion** | `tools/bluesecur_key.py`, `tools/bluesecur_protocol.py` | **PC** (einmalig ausführen) | Schlüssel und MAC ermitteln, Protokoll prüfen |
| **Home Assistant** | – (keine Datei nötig) | – | Gerät wird automatisch erkannt, Entitäten erscheinen von selbst |

**Kurz gesagt:**

- **Auf den ESP32 geflasht** wird ausschließlich die Firmware, die aus
  `garagegate.yaml` zusammen mit der Komponente `components/bluesecur/` gebaut
  wird.
- **In das Home-Assistant-Verzeichnis kopiert** werden muss **keine** Datei aus
  diesem Projekt. Nach dem Flashen und Verbinden mit dem WLAN erscheinen die
  Buttons und Sensoren automatisch über die ESPHome-Integration.
- Die Python-Skripte unter `tools/` laufen **nur auf dem PC** – weder auf dem
  ESP32 noch in Home Assistant.

## Installation

### Voraussetzungen

- ESP32-Board (z. B. `esp32dev`)
- ESPHome – als Home-Assistant-Add-on **oder** als Standalone-Installation auf
  dem PC
- Home Assistant mit ESPHome-Integration
- BlueSecur-Schlüssel und MAC-Adresse des Antriebs (siehe Schritt 1)

### Schritt 1: Schlüssel und MAC-Adresse ermitteln (auf dem PC)

Dieser Schritt passiert **nicht** auf dem ESP32 und **nicht** in Home Assistant,
sondern auf dem PC.

1. **MAC-Adresse** des Antriebs per BLE-Scan ermitteln (siehe Abschnitt
   [BLE-Scanning](#ble-scanning-mac-adresse-ermitteln)).
2. **BlueSecur-Schlüssel** mit dem PC-Skript extrahieren:

   ```bash
   python3 tools/bluesecur_key.py fetch --email DEINE_MAIL --yaml
   ```

   Das Skript gibt ein YAML-Snippet für die `secrets.yaml` aus.

### Schritt 2: Firmware-Dateien in den ESPHome-Ordner legen

Verwende den **ESPHome-Konfigurationsordner**:

- **ESPHome-Add-on in Home Assistant:** `/config/esphome/`
- **Standalone ESPHome:** dein eigener Projektordner (z. B. `~/esphome/`)

Dorthin kopieren:

```text
<esphome-konfigurationsordner>/
├── components/
│   └── bluesecur/          ← aus diesem Projekt kopieren
│       ├── bluesecur.cpp
│       ├── bluesecur.h
│       └── __init__.py
├── garagegate.yaml         ← aus diesem Projekt kopieren und anpassen
└── secrets.yaml            ← neu anlegen (siehe Schritt 3)
```

> Die Dateien `ble_scan.yaml` und der Ordner `tools/` werden für den normalen
> Betrieb **nicht** auf dem ESP32 benötigt. `ble_scan.yaml` ist nur ein
> temporäres Hilfsprojekt zum Ermitteln der MAC-Adresse.

### Schritt 3: `secrets.yaml` anlegen

Im ESPHome-Konfigurationsordner eine `secrets.yaml` anlegen (Vorlage:
`secrets.yaml.example`):

```yaml
wifi_ssid: "DEIN_WLAN"
wifi_password: "DEIN_WLAN_PASSWORT"

bluesecur_mac: "AA:BB:CC:DD:EE:FF"                  # aus Schritt 1
bluesecur_key: "0123456789ABCDEFFEDCBA9876543210"   # 32 Byte / 64 Hex-Zeichen
bluesecur_root_id: "1"
bluesecur_key_type: "root"                          # root, user oder otk
bluesecur_user_id: "0"                              # nur user/otk
bluesecur_valid_from: "0"                           # nur user/otk
bluesecur_valid_until: "0"                          # nur user/otk
bluesecur_otk_id: "0"                               # nur otk
```

### Schritt 4: Firmware auf den ESP32 flashen

Die Datei `garagegate.yaml` beschreibt das ESP32-Gerät. Flashen:

- **ESPHome-Add-on:** Gerät in ESPHome auswählen → „Install“ → „Plug into this
  computer“ (USB) oder „Wirelessly“ (OTA).
- **Standalone:**

  ```bash
  esphome run garagegate.yaml
  ```

Nach dem Flashen verbindet sich der ESP32 mit dem WLAN.

### Schritt 5: Gerät in Home Assistant einbinden

1. Home Assistant meldet das ESPHome-Gerät normalerweise automatisch
   („Neues Gerät entdeckt“). Andernfalls:
   **Einstellungen → Geräte & Dienste → Integration hinzufügen → ESPHome**.
2. Die bereitgestellten Entitäten (Buttons für die Kanäle, Sensoren für
   Torstatus/-position) erscheinen automatisch.
3. Optional im Dashboard eine Karte bzw. einen Bereich anlegen.

> **Es wird keine Datei aus diesem Projekt in das Home-Assistant-Verzeichnis
> kopiert.** Die Anbindung erfolgt vollständig über die ESPHome-Integration.

## BLE-Scanning (MAC-Adresse ermitteln)

Zum Ermitteln der MAC-Adresse des Antriebs:

1. Die Datei `ble_scan.yaml` verwenden (temporäres Hilfsprojekt):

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

2. Flashen und die Logs beobachten. Der Antrieb erscheint als:
   `BlueSecur gefunden: XX:XX:XX:XX:XX:XX, Adresstyp 1 (random), RSSI -xx dBm`

3. Die MAC-Adresse als `bluesecur_mac` in die `secrets.yaml` übernehmen.

> Hinweis: `ble_scan.yaml` ist nur zum Ermitteln der MAC gedacht. Für den
> späteren Betrieb wird die Firmware aus `garagegate.yaml` geflasht.

## Kanalbefehle

Die Komponente unterstützt 6 Kanäle. Die genaue Belegung entnimm der
Hörmann-App für deinen Antrieb:

| Kanal | Typische Funktion (SupraMatic 4) |
|-------|-----------------------------------|
| 1     | Impuls (Trigger)                  |
| 2     | Licht                             |
| 3     | Teil-Auf (teilweise öffnen)       |
| 4     | Auf (öffnen)                      |
| 5     | Zu (schließen)                    |
| 6     | Lüftungsposition                  |

Beispiel für einen Button in der ESPHome-Konfiguration (`garagegate.yaml`); der
Button erscheint anschließend automatisch in Home Assistant:

```yaml
button:
  - platform: template
    name: "Kanal 1 – Impuls"
    on_press:
      - lambda: 'id(bluesecur_drive).send_channel(1);'
```

## Konfigurationsoptionen

| Option | Beschreibung | Erforderlich |
|--------|--------------|--------------|
| `key` | 32-Byte-Schlüssel (64 Hex-Zeichen) | Ja |
| `key_type` | „root“, „user“ oder „otk“ (Standard: „root“) | Nein |
| `root_id` | Root-ID (uint16), erforderlich für Root-Key | Ja (bei root) |
| `user_id` | User-ID (uint8), erforderlich für User-Key | Nein (Standard: 0) |
| `valid_from` | Gültig ab (Unix-Zeitstempel), für user/otk | Nein (Standard: 0) |
| `valid_until` | Gültig bis (Unix-Zeitstempel), für user/otk | Nein (Standard: 0) |
| `otk_id` | One-Time-Key-ID (uint16), für otk | Nein (Standard: 0) |
| `address_type` | BLE-Adresstyp: „public“, „random“, „rpa_public“, „rpa_random“ (Standard: „random“) | Nein |
| `ble_client_id` | ID der `ble_client`-Komponente | Ja |
| `status_text_sensor` | Optionaler Text-Sensor für Statusmeldungen | Nein |
| `last_state_sensor` | Optionaler Sensor für den Roh-Torstatus | Nein |
| `gate_state_text_sensor` | Optionaler Text-Sensor für den Torstatus | Nein |
| `gate_position_sensor` | Optionaler Sensor für den Öffnungsfortschritt (%) | Nein |

## Protokoll-Übersicht

Das BlueSecur-/BlueConnect-Protokoll über BLE:

1. **Erkennung**: Werbedaten mit Company-ID 0x07B4 (oder Legacy 0x0059)
   enthalten Herstellerdaten, die auf Werbepaket und Scan-Response aufgeteilt
   sind.

2. **Verbindung**: Der GATT-Client verbindet sich mit:
   - Service-UUID: `669a9001-0008-968f-e311-6050405558b3`
   - RX-Charakteristik: `669a900a-0008-968f-e311-6050405558b3` (Notify)
   - TX-Charakteristik: `669a900c-0008-968f-e311-6050405558b3` (Write)

3. **Authentifizierung**:
   - Der Antrieb sendet beim Verbindungsaufbau eine Challenge (8 Byte).
   - Befehle bestehen aus: IO-ID (0x01), Root-ID, Command, Payload und einer
     HMAC-SHA256-Signatur.
   - Der Schlüssel wird zur HMAC-Berechnung über Signed-Payload + Challenge
     verwendet.

4. **Befehlsformat** (pro Kanal):
   ```
   01                          # IO-ID (BlueConnect)
   uint16 LE                   # Gesamtlänge ab IO-ID (3 + signed_frame)
   uint16 LE                   # Root-ID
   uint16 LE                   # Command (0x0011..0x0016, +0x0100 für user/otk)
   uint16 LE                   # Länge von signed_frame (6 + Payload + 32)
   payload                     # je nach Schlüsseltyp (Zeit/user_id/Gültigkeit/otk_id)
   HMAC-SHA256(key, signed_payload || challenge)  # 32 Byte
   ```

5. **Notifications**: Nach dem Befehl auf Torstatus-Notifications (Typ 0x0001)
   auf der RX-Charakteristik warten.

## Fehlerbehebung

- **Verbindung schlägt fehl mit GATT 133 / HCI 0x3E**: `address_type` von
  „random“ auf „public“ ändern (Standard ist „random“, da Antriebe meist eine
  zufällige statische Adresse verwenden).

- **Antrieb lehnt Befehl mit IMPULS_INVALID_CLOCK ab**: Sicherstellen, dass der
  ESP32 eine gültige Zeit hat (per SNTP oder Home-Assistant-Zeitsynchronisation).

- **Keine Torstatus-Daten**: Prüfen, ob der Antrieb wirbt und die MAC-Adresse
  korrekt ist. Manche Antriebe teilen die 23-Byte-Nutzlast auf Werbepaket und
  Scan-Response auf.

- **Schlüssel ungültig**: Der Schlüssel muss exakt 32 Byte (64 Hex-Zeichen)
  lang sein. Bei Bedarf mit `tools/bluesecur_key.py` aus Cloud-Backup oder
  SQLite-Datenbank extrahieren.

## Externe Komponente

Dieses Projekt verwendet die externe Komponente `bluesecur` im Ordner
`components/`. Sie wird lokal geladen und benötigt außer der einmaligen
Schlüssel-Extraktion (offizielle BlueSecur-Cloud-API oder lokale
SQLite-Datenbank) keine Online-Dienste.

## Screenshot

Unten sehen Sie einen Screenshot der Home-Assistant-Benutzeroberfläche, der die
BlueSecur-Steuerungen und -Sensoren zeigt, nachdem der ESP32 installiert und mit
Home Assistant verbunden wurde.

![BlueSecur Home Assistant Screenshot](ha-view.png)

*Das Bild wurde vom Projektmaintainer hochgeladen und zeigt typische
Konfigurationen mit Template-Buttons für die Kanäle sowie Sensoren für
Torstatus, -position und BLE-Verbindungsstatus.*

## Haftungsausschluss

Die Nutzung dieser Software erfolgt auf eigene Gefahr.

Dieses Projekt ist ein inoffizielles, privates Open-Source-Projekt. Es steht in
keiner Verbindung zur Hörmann GmbH oder deren Rechtsnachfolgern und wird von
diesen weder unterstützt noch autorisiert.

Die Software wird ohne jegliche Gewährleistung bereitgestellt, weder
ausdrücklich noch stillschweigend. Dies umfasst insbesondere keine Zusicherung
der Funktionsfähigkeit, der Eignung für einen bestimmten Zweck oder der
Fehlerfreiheit.

Die Autoren und Mitwirkenden übernehmen keine Haftung für Schäden, die direkt
oder indirekt aus der Nutzung dieser Software entstehen. Dies umfasst unter
anderem:

- Schäden an der Hardware
- Verlust von Gewährleistungs- oder Garantieansprüchen gegenüber dem Hersteller
  oder Installateur
- Verlust von Erträgen oder sonstige Folgeschäden
