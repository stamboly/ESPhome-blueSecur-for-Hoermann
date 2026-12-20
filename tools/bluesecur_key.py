#!/usr/bin/env python3
"""BlueSecur-Schlüssel exportieren.

Das Skript liest den BlueSecur-Schlüssel aus

* dem verschlüsselten Cloud-Backup der App (Standardweg), oder
* der lokalen SQLite-Datenbank ``hoermann-ble.sqlite3`` (nur mit Root).

Der Cloud-Weg ist der bequemste: Die App lädt ein mit einem festen
AES-128-ECB-Schlüssel verschlüsseltes JSON-Backup hoch.  Dieses Skript
meldet sich mit den normalen BlueSecur-Zugangsdaten an, lädt das Backup
herunter und entschlüsselt es lokal.

Die Zugangsdaten werden nur an den offiziellen BlueSecur-Server geschickt,
nicht gespeichert und nicht geloggt.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import getpass
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

API_DEFAULT = "https://bluesecur.app"
SERVICE_DEFAULT = "BlueSecur"
BACKUP_AES_KEY = b"3E6fFVmjtN31hYcf"
UINT64_MAX = 2**64 - 1
DOTNET_TICKS_AT_UNIX_EPOCH = 621355968000000000

KEY_TYPE_NAMES = {
    0: "root",
    1: "user",
    2: "otk",
    3: "register",
    4: "access-code",
    5: "root-access",
    6: "public-registration",
}


class BlueSecurError(RuntimeError):
    pass


@dataclass
class KeyRecord:
    serial: str = ""
    device_id: str = ""
    device_name: str = ""
    key_type: int = 0
    key_data: bytes = b""
    root_id: int = 0
    user_id: int = 0
    valid_from: int = 0
    valid_until: int = 0
    otk_id: int = 0
    key_state: int = 0
    key_id: str = ""

    @property
    def type_name(self) -> str:
        return KEY_TYPE_NAMES.get(self.key_type, f"type-{self.key_type}")

    @property
    def yaml_key_type(self) -> str:
        if self.key_type == 0:
            return "root"
        if self.key_type == 1:
            return "user"
        if self.key_type == 2:
            return "otk"
        return self.type_name

    def problems(self) -> list[str]:
        problems: list[str] = []
        if len(self.key_data) != 32:
            problems.append(f"KeyData ist {len(self.key_data)} Byte lang (erwartet 32)")
        if self.key_state & 0x01:
            problems.append("KeyState: vom Administrator blockiert")
        if self.key_state & 0x08:
            problems.append("KeyState: auf dem Antrieb blockiert")
        if self.key_state & 0x40:
            problems.append("KeyState: Signatur ungültig")
        if self.key_type not in (0, 1, 2):
            problems.append(
                "Dieser Schlüsseltyp wird von der ESPHome-Komponente nicht unterstützt "
                "(nur root, user, otk)."
            )
        if self.key_type in (1, 2) and self.valid_until != UINT64_MAX:
            # 0 is a valid "epoch" sentinel only for malformed data; warn for
            # obviously nonsensical values.
            now = int(dt.datetime.now(dt.timezone.utc).timestamp())
            if self.valid_until and self.valid_until < now:
                problems.append("Schlüssel ist abgelaufen")
        return problems


# ---------------------------------------------------------------------------
# Backup-Entschlüsselung


def _aes_128_ecb_decrypt(data: bytes, key: bytes) -> bytes:
    if len(data) % 16 != 0:
        raise BlueSecurError("Verschlüsselte Backup-Daten sind kein Vielfaches von 16 Byte.")
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
        return decryptor.update(data) + decryptor.finalize()
    except ImportError:
        pass

    openssl = shutil.which("openssl")
    if not openssl:
        raise BlueSecurError(
            "Weder das Python-Modul 'cryptography' noch 'openssl' wurde gefunden. "
            "Installiere eines davon (z. B. 'pip install cryptography')."
        )
    result = subprocess.run(
        [openssl, "enc", "-d", "-aes-128-ecb", "-K", key.hex(), "-nosalt", "-nopad"],
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        raise BlueSecurError(
            "OpenSSL konnte das Backup nicht entschlüsseln: "
            + result.stderr.decode("utf-8", "replace").strip()
        )
    return result.stdout


def decrypt_backup_blob(blob: bytes) -> str:
    plain = _aes_128_ecb_decrypt(blob, BACKUP_AES_KEY)
    plain = plain.rstrip(b"\x00")
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BlueSecurError("Entschlüsselte Backup-Daten sind kein UTF-8/JSON.") from exc


# ---------------------------------------------------------------------------
# JSON-Hilfen


def _ci_get(mapping: Any, *names: str, default: Any = None) -> Any:
    if not isinstance(mapping, dict):
        return default
    lowered = {str(k).lower(): v for k, v in mapping.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value is not None:
            return value
    return default


def _maybe_json(value: Any) -> Any:
    """Handle strings that themselves contain JSON (backup 'keys' entries)."""
    for _ in range(3):
        if not isinstance(value, str):
            return value
        text = value.strip()
        if not text or text[0] not in "[{":
            return value
        try:
            value = json.loads(text)
        except json.JSONDecodeError:
            return value
    return value


def _key_type_int(value: Any) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    text = str(value).strip().lower()
    for number, name in KEY_TYPE_NAMES.items():
        if text == name:
            return number
    try:
        return int(text)
    except ValueError:
        return -1


def _to_bytes(value: Any) -> bytes:
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, list):
        try:
            return bytes(int(v) & 0xFF for v in value)
        except (TypeError, ValueError):
            return b""
    if isinstance(value, str):
        text = value.strip()
        # System.Text.Json serializes byte[] as Base64.
        try:
            return base64.b64decode(text, validate=False)
        except Exception:
            return b""
    return b""


def _as_datetime(value: Any, naive_tz: dt.tzinfo | None = None) -> dt.datetime | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        if number > 1e14:  # .NET DateTime ticks
            seconds = (number - DOTNET_TICKS_AT_UNIX_EPOCH) / 10_000_000
            return dt.datetime.fromtimestamp(seconds, tz=dt.timezone.utc)
        if number > 1e11:  # milliseconds
            return dt.datetime.fromtimestamp(number / 1000, tz=dt.timezone.utc)
        return dt.datetime.fromtimestamp(number, tz=dt.timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    if text.startswith("0001-01-01"):
        return dt.datetime.min.replace(tzinfo=dt.timezone.utc)
    if text.startswith("9999-12-31"):
        return dt.datetime.max.replace(tzinfo=dt.timezone.utc)
    if re.fullmatch(r"\d+(\.\d+)?", text):
        try:
            return _as_datetime(float(text))
        except ValueError:
            return None
    try:
        parsed = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        # System.Text.Json writes DateTime values with Kind=Unspecified
        # without an offset.  The BlueSecur app later interprets them with
        # DateTime.ToUniversalTime(), i.e. in the phone's local timezone.
        parsed = parsed.replace(tzinfo=naive_tz or dt.timezone.utc)
    return parsed


def _unix_for_key(
    value: Any,
    *,
    key_type: int,
    is_valid_until: bool,
    naive_tz: dt.tzinfo | None = None,
) -> int:
    parsed = _as_datetime(value, naive_tz=naive_tz)
    if parsed is None:
        return 0
    if parsed <= dt.datetime.min.replace(tzinfo=dt.timezone.utc):
        # The app writes 0x00.. for ValidFrom=MinValue.  For the end of an
        # OTK, the app's switch writes 0xFF.. even when ValidUntil=MinValue.
        if is_valid_until and key_type == 2:
            return UINT64_MAX
        return 0
    if parsed >= dt.datetime.max.replace(tzinfo=dt.timezone.utc):
        return UINT64_MAX
    return max(0, int(parsed.timestamp()))


def _resolve_timezone(name: str | None) -> dt.tzinfo:
    """Return the timezone for offset-less timestamps in the cloud backup."""
    if name:
        try:
            from zoneinfo import ZoneInfo

            return ZoneInfo(name)
        except Exception as exc:  # zoneinfo.ZoneInfoNotFoundError, ValueError
            raise BlueSecurError(
                f"Unbekannte Zeitzone '{name}'. Beispiel: --timezone Europe/Berlin"
            ) from exc
    env_name = os.environ.get("TZ")
    if env_name:
        try:
            from zoneinfo import ZoneInfo

            return ZoneInfo(env_name)
        except Exception:
            pass
    try:
        from zoneinfo import ZoneInfo

        # macOS: /etc/localtime is a symlink into .../zoneinfo/Europe/Berlin.
        localtime = Path("/etc/localtime").resolve()
        marker = "/zoneinfo/"
        if marker in str(localtime):
            return ZoneInfo(str(localtime).split(marker, 1)[1])
        # Linux: /etc/timezone contains the IANA name.
        timezone_file = Path("/etc/timezone")
        if timezone_file.is_file():
            return ZoneInfo(timezone_file.read_text(encoding="utf-8").strip())
    except Exception:
        pass
    local = dt.datetime.now().astimezone().tzinfo
    return local or dt.timezone.utc


def _record_from_key_dict(
    key: dict[str, Any],
    device: dict[str, Any],
    name: str,
    naive_tz: dt.tzinfo | None = None,
) -> KeyRecord:
    key_type = _key_type_int(_ci_get(key, "KeyType", default=0))
    data = _to_bytes(_ci_get(key, "KeyData"))
    root_id = int(_ci_get(key, "RootId", "RootID", default=0) or 0)
    user_id = int(_ci_get(key, "UserId", "UserID", default=0) or 0)
    otk_id = int(_ci_get(key, "OTKId", "OtkId", "OTKID", default=0) or 0)
    key_id = str(_ci_get(key, "KeyId", "KeyID", default="") or "")
    derived = _ids_from_key_id(key_type, key_id)
    if derived is not None:
        d_root, d_user, d_otk = derived
        if not root_id:
            root_id = d_root
        if key_type == 1 and not user_id:
            user_id = d_user
        if key_type == 2 and not otk_id:
            user_id = d_user
            otk_id = d_otk
    return KeyRecord(
        serial=str(_ci_get(device, "DeviceSerialNo", "SerialNumber", default="") or ""),
        device_id=str(_ci_get(device, "DeviceId", "DeviceID", default="") or ""),
        device_name=name or str(_ci_get(device, "DeviceName", default="") or ""),
        key_type=key_type,
        key_data=data,
        root_id=root_id,
        user_id=user_id,
        valid_from=_unix_for_key(
            _ci_get(key, "ValidFrom"),
            key_type=key_type,
            is_valid_until=False,
            naive_tz=naive_tz,
        ),
        valid_until=_unix_for_key(
            _ci_get(key, "ValidUntil"),
            key_type=key_type,
            is_valid_until=True,
            naive_tz=naive_tz,
        ),
        otk_id=otk_id,
        key_state=int(_ci_get(key, "KeyState", default=0) or 0),
        key_id=key_id,
    )


def extract_keys_from_backup(
    backup: dict[str, Any], naive_tz: dt.tzinfo | None = None
) -> list[KeyRecord]:
    names: dict[str, str] = {}
    for appliance in backup.get("appliances") or []:
        if not isinstance(appliance, dict):
            continue
        device_id = str(_ci_get(appliance, "DeviceId", "DeviceID", default="") or "").lower()
        name = _ci_get(appliance, "Name")
        if isinstance(name, dict):
            name = _ci_get(name, "Name", "Value", default="")
        if device_id and name:
            names[device_id] = str(name)

    records: list[KeyRecord] = []
    key_entries = backup.get("keys") or []
    if not isinstance(key_entries, list):
        key_entries = [key_entries]

    for entry in key_entries:
        entry = _maybe_json(entry)
        if not isinstance(entry, dict):
            continue

        devices = _ci_get(entry, "Devices")
        if devices is None and _ci_get(entry, "Keys") is not None:
            devices = [entry]
        if not isinstance(devices, list):
            continue

        for device in devices:
            device = _maybe_json(device)
            if not isinstance(device, dict):
                continue
            device_id = str(_ci_get(device, "DeviceId", "DeviceID", default="") or "")
            name = names.get(device_id.lower(), str(_ci_get(device, "DeviceName", default="") or ""))
            keys = _ci_get(device, "Keys") or []
            if not isinstance(keys, list):
                keys = [keys]
            for key in keys:
                key = _maybe_json(key)
                if isinstance(key, dict):
                    records.append(
                        _record_from_key_dict(key, device, name, naive_tz=naive_tz)
                    )

    records.sort(key=lambda r: (r.device_name.lower(), r.serial, r.key_type, r.key_id))
    return records


# ---------------------------------------------------------------------------
# SQLite-Weg


def _ids_from_key_id(key_type: int, key_id: str) -> tuple[int, int, int] | None:
    """Leitet Root-/User-/OTK-ID aus der .NET-GUID ab.

    Die App legt die IDs in den letzten Bytes der KeyID ab (siehe
    OneTimeKey.SetIDs/UserKey.SetRootAndUserID/RootKey).  Python's
    uuid.bytes_le entspricht Guid.ToByteArray().
    """
    try:
        raw = uuid.UUID(str(key_id)).bytes_le
    except (ValueError, AttributeError, TypeError):
        return None
    if key_type == 0:
        return int.from_bytes(raw[14:16], "little"), 0, 0
    if key_type == 1:
        return int.from_bytes(raw[13:15], "little"), raw[15], 0
    if key_type == 2:
        return (
            int.from_bytes(raw[11:13], "little"),
            raw[13],
            int.from_bytes(raw[14:16], "little"),
        )
    return None


def _row_value(row: sqlite3.Row, name: str, default: Any = None) -> Any:
    """Read a column if it exists (sqlite3.Row raises IndexError otherwise)."""
    try:
        return row[name]
    except (IndexError, KeyError):
        return default


def extract_keys_from_sqlite(path: Path) -> list[KeyRecord]:
    if not path.is_file():
        raise BlueSecurError(f"Datenbank nicht gefunden: {path}")
    uri = f"file:{path}?mode=ro"
    try:
        con = sqlite3.connect(uri, uri=True)
    except sqlite3.Error as exc:
        raise BlueSecurError(f"SQLite-Datenbank konnte nicht geöffnet werden: {exc}") from exc
    con.row_factory = sqlite3.Row
    try:
        tables = {
            row[0]
            for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        if "KEY" not in tables:
            raise BlueSecurError(
                "Tabelle KEY nicht gefunden. Ist das wirklich hoermann-ble.sqlite3?"
            )
        names: dict[str, str] = {}
        # The app's DEV table primarily stores the serial number; older or newer
        # versions may or may not have a human-readable Name column.
        if "DEV" in tables:
            dev_columns = {
                str(row[1]).lower()
                for row in con.execute('PRAGMA table_info("DEV")')
            }
            if {"deviceid", "name"}.issubset(dev_columns):
                for row in con.execute('SELECT * FROM "DEV"'):
                    names[str(_row_value(row, "DeviceID", "")).lower()] = str(
                        _row_value(row, "Name", "") or ""
                    )
        rows = list(con.execute('SELECT * FROM "KEY"'))
    except sqlite3.Error as exc:
        raise BlueSecurError(f"Fehler beim Lesen der Datenbank: {exc}") from exc
    finally:
        con.close()

    records: list[KeyRecord] = []
    for row in rows:
        device_id = str(_row_value(row, "DeviceID", "") or "")
        key_type = int(_row_value(row, "KeyType", 0) or 0)
        root_id = int(_row_value(row, "RootID", 0) or 0)
        user_id = int(_row_value(row, "UserID", 0) or 0)
        otk_id = 0
        # The KEY table does not store the OTK ID.  The app reconstructs all
        # IDs from the key GUID when loading the database, so do the same.
        derived = _ids_from_key_id(key_type, str(_row_value(row, "KeyID", "") or ""))
        if derived is not None:
            root_id, user_id, otk_id = derived
        records.append(
            KeyRecord(
                serial=str(_row_value(row, "DeviceSerialNo", "") or ""),
                device_id=device_id,
                device_name=names.get(device_id.lower(), ""),
                key_type=key_type,
                key_data=bytes(_row_value(row, "KeyData", b"") or b""),
                root_id=root_id,
                user_id=user_id,
                valid_from=_unix_for_key(_row_value(row, "ValidFrom"), key_type=key_type, is_valid_until=False),
                valid_until=_unix_for_key(_row_value(row, "ValidUntil"), key_type=key_type, is_valid_until=True),
                otk_id=otk_id,
                key_state=int(_row_value(row, "KeyState", 0) or 0),
                key_id=str(_row_value(row, "KeyID", "") or ""),
            )
        )
    records.sort(key=lambda r: (r.device_name.lower(), r.serial, r.key_type, r.key_id))
    return records


# ---------------------------------------------------------------------------
# HTTP/API


def _hash_password(password: str) -> str:
    """Passwortformat der App: SHA-256 als Großbuchstaben-Hex."""
    return hashlib.sha256(password.encode("utf-8")).hexdigest().upper()


def _http_json(url: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    data = None
    headers = {
        "Accept": "application/json",
        "User-Agent": "BlueSecur-Key-Export/1.0",
    }
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read()
    except urllib.error.HTTPError as exc:
        body = exc.read()
    except urllib.error.URLError as exc:
        raise BlueSecurError(f"Netzwerkfehler: {exc}") from exc

    try:
        decoded = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BlueSecurError(f"Server antwortete nicht mit JSON: {body[:300]!r}") from exc

    error = decoded.get("error")
    if error:
        code = error.get("code", "?")
        message = error.get("message", "Unbekannter Fehler")
        raise BlueSecurError(f"BlueSecur-API-Fehler {code}: {message}")
    return decoded


def fetch_backup(
    api: str, email: str, password: str, service: str
) -> tuple[bytes, dict[str, Any]]:
    base = api.rstrip("/")
    # The app never sends the plaintext password.  AuthenticationService
    # computes SHA256(UTF-8(password)) and sends it as uppercase hex.
    login = _http_json(
        f"{base}/login",
        {
            "email": email,
            "password": _hash_password(password),
            "service": service,
        },
    )
    try:
        token = login["success"]["data"]
    except (KeyError, TypeError) as exc:
        raise BlueSecurError("Login-Antwort ohne Access-Token.") from exc
    if not token:
        raise BlueSecurError("Login lieferte ein leeres Access-Token.")

    check = _http_json(f"{base}/checkBackup/{urllib.parse.quote(str(token), safe='')}")
    try:
        device_id = check["success"]["deviceId"]
    except (KeyError, TypeError) as exc:
        raise BlueSecurError(
            "Kein Cloud-Backup gefunden. Öffne die BlueSecur-App, logge dich ein "
            "und lasse ein Backup erstellen."
        ) from exc

    load = _http_json(
        f"{base}/loadBackup",
        {"deviceId": device_id, "token": token},
    )
    try:
        encoded = load["success"]["data"]
    except (KeyError, TypeError) as exc:
        raise BlueSecurError("Backup-Antwort ohne Daten.") from exc
    blob = _to_bytes(encoded)
    if not blob:
        raise BlueSecurError("Backup ist leer.")
    return blob, load


# ---------------------------------------------------------------------------
# Ausgabe


def print_records(records: Iterable[KeyRecord]) -> None:
    records = list(records)
    if not records:
        print("Keine Schlüssel gefunden.", file=sys.stderr)
        return
    print("Gefundene Schlüssel:", file=sys.stderr)
    for index, rec in enumerate(records):
        print(
            f"  [{index}] {rec.device_name or '(ohne Namen)'} | "
            f"SN {rec.serial or '?'} | Typ {rec.type_name} | "
            f"RootID {rec.root_id} | UserID {rec.user_id} | "
            f"gültig {rec.valid_from}..{rec.valid_until} | "
            f"KeyState 0x{rec.key_state:X}",
            file=sys.stderr,
        )
        for problem in rec.problems():
            print(f"       WARNUNG: {problem}", file=sys.stderr)


def yaml_snippet(rec: KeyRecord, indent: str = "") -> str:
    lines = [
        f"{indent}# Gerät: {rec.device_name or '(ohne Namen)'} / Seriennr. {rec.serial or '?'}",
        f"{indent}# Die MAC-Adresse steht nicht im Backup und muss separat ermittelt werden.",
        f'{indent}bluesecur_mac: "AA:BB:CC:DD:EE:FF"  # TODO',
        f'{indent}bluesecur_root_id: "{rec.root_id}"',
        f'{indent}bluesecur_key: "{rec.key_data.hex()}"',
        f'{indent}bluesecur_key_type: "{rec.yaml_key_type}"',
    ]
    if rec.key_type == 1:
        lines += [
            f'{indent}bluesecur_user_id: "{rec.user_id}"',
            f'{indent}bluesecur_valid_from: "{rec.valid_from}"',
            f'{indent}bluesecur_valid_until: "{rec.valid_until}"',
        ]
    elif rec.key_type == 2:
        lines += [
            f'{indent}bluesecur_user_id: "{rec.user_id}"',
            f'{indent}bluesecur_valid_from: "{rec.valid_from}"',
            f'{indent}bluesecur_valid_until: "{rec.valid_until}"',
            f'{indent}bluesecur_otk_id: "{rec.otk_id}"',
        ]
    return "\n".join(lines) + "\n"


def emit_records(
    records: list[KeyRecord],
    select: int | None,
    print_yaml: bool,
    json_out: Path | None,
) -> None:
    print_records(records)
    if not records:
        return

    if json_out is not None:
        payload = []
        for rec in records:
            item = rec.__dict__.copy()
            item["key_data"] = rec.key_data.hex()
            item["key_type_name"] = rec.type_name
            payload.append(item)
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        try:
            json_out.chmod(0o600)
        except OSError:
            pass
        print(f"\nJSON mit Schlüsselmaterial geschrieben: {json_out}", file=sys.stderr)

    if select is not None:
        if select < 0 or select >= len(records):
            raise BlueSecurError(f"--select {select} ist außerhalb von 0..{len(records) - 1}.")
        chosen = records[select]
    elif len(records) == 1:
        chosen = records[0]
    else:
        chosen = None

    if print_yaml:
        if chosen is None:
            print(
                "\nMehrere Schlüssel gefunden. Wähle einen mit --select N.",
                file=sys.stderr,
            )
            return
        if chosen.key_type not in (0, 1, 2):
            raise BlueSecurError(
                f"Schlüsseltyp '{chosen.type_name}' wird von der ESPHome-Komponente "
                "nicht unterstützt. Unterstützt werden root, user und otk."
            )
        print("\n# Für secrets.yaml (MAC-Adresse noch ersetzen):")
        print(yaml_snippet(chosen), end="")


# ---------------------------------------------------------------------------
# CLI


def cmd_fetch(args: argparse.Namespace) -> int:
    email = (args.email or os.environ.get("BLUESECUR_EMAIL") or "").strip()
    password = args.password or os.environ.get("BLUESECUR_PASSWORD") or ""
    if not email:
        email = input("BlueSecur-E-Mail: ").strip()
    if not password:
        password = getpass.getpass("BlueSecur-Passwort: ")
    if not email or not password:
        raise BlueSecurError("E-Mail und Passwort sind erforderlich.")

    blob, _ = fetch_backup(args.api, email, password, args.service)
    if args.save_encrypted:
        args.save_encrypted.parent.mkdir(parents=True, exist_ok=True)
        args.save_encrypted.write_bytes(blob)
        try:
            args.save_encrypted.chmod(0o600)
        except OSError:
            pass
        print(f"Verschlüsseltes Backup gespeichert: {args.save_encrypted}", file=sys.stderr)

    text = decrypt_backup_blob(blob)
    if args.save_json:
        args.save_json.parent.mkdir(parents=True, exist_ok=True)
        args.save_json.write_text(text, encoding="utf-8")
        try:
            args.save_json.chmod(0o600)
        except OSError:
            pass
        print(f"Entschlüsseltes Backup-JSON gespeichert: {args.save_json}", file=sys.stderr)

    try:
        backup = json.loads(text)
    except json.JSONDecodeError as exc:
        raise BlueSecurError("Entschlüsseltes Backup ist kein gültiges JSON.") from exc
    records = extract_keys_from_backup(
        backup, naive_tz=_resolve_timezone(args.timezone)
    )
    emit_records(records, args.select, args.yaml, args.json_out)
    return 0


def cmd_decrypt(args: argparse.Namespace) -> int:
    blob = args.input.read_bytes()
    text = decrypt_backup_blob(blob)
    if args.output:
        args.output.write_text(text, encoding="utf-8")
        try:
            args.output.chmod(0o600)
        except OSError:
            pass
    try:
        backup = json.loads(text)
    except json.JSONDecodeError as exc:
        raise BlueSecurError("Entschlüsselte Datei ist kein gültiges JSON.") from exc
    records = extract_keys_from_backup(
        backup, naive_tz=_resolve_timezone(args.timezone)
    )
    emit_records(records, args.select, args.yaml, args.json_out)
    return 0


def cmd_sqlite(args: argparse.Namespace) -> int:
    records = extract_keys_from_sqlite(args.db)
    emit_records(records, args.select, args.yaml, args.json_out)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="BlueSecur-Schlüssel aus Cloud-Backup oder lokaler SQLite-Datenbank exportieren.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Beispiele:\n"
            "  python3 bluesecur_key.py fetch --email ich@example.de --yaml\n"
            "  python3 bluesecur_key.py fetch --email ich@example.de --select 0 --yaml\n"
            "  python3 bluesecur_key.py decrypt --input backup.bin --yaml\n"
            "  python3 bluesecur_key.py sqlite --db hoermann-ble.sqlite3 --yaml\n"
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    fetch = sub.add_parser("fetch", help="Cloud-Backup über die BlueSecur-API laden")
    fetch.add_argument("--email", help="BlueSecur-E-Mail (oder BLUESECUR_EMAIL)")
    fetch.add_argument("--password", help="Passwort (besser: weglassen und interaktiv eingeben)")
    fetch.add_argument("--service", default=SERVICE_DEFAULT, help="API-Service (Standard: BlueSecur)")
    fetch.add_argument("--api", default=API_DEFAULT, help=f"API-Basis-URL (Standard: {API_DEFAULT})")
    fetch.add_argument("--select", type=int, help="Index des Schlüssels aus der Liste")
    fetch.add_argument("--yaml", action="store_true", help="YAML-Snippet für secrets.yaml ausgeben")
    fetch.add_argument("--json-out", type=Path, help="Alle Schlüssel als JSON schreiben")
    fetch.add_argument(
        "--timezone",
        help="IANA-Zeitzone für zeitlose Backup-Zeitstempel (Standard: lokale Zeitzone)",
    )
    fetch.add_argument("--save-json", type=Path, help="Entschlüsseltes Backup-JSON speichern")
    fetch.add_argument("--save-encrypted", type=Path, help="Verschlüsseltes Backup speichern")
    fetch.set_defaults(func=cmd_fetch)

    decrypt = sub.add_parser("decrypt", help="bereits geladenes verschlüsseltes Backup entschlüsseln")
    decrypt.add_argument("--input", type=Path, required=True, help="verschlüsselte Backup-Datei")
    decrypt.add_argument("--output", type=Path, help="entschlüsseltes JSON speichern")
    decrypt.add_argument("--select", type=int, help="Index des Schlüssels aus der Liste")
    decrypt.add_argument("--yaml", action="store_true", help="YAML-Snippet für secrets.yaml ausgeben")
    decrypt.add_argument("--json-out", type=Path, help="Alle Schlüssel als JSON schreiben")
    decrypt.add_argument(
        "--timezone",
        help="IANA-Zeitzone für zeitlose Backup-Zeitstempel (Standard: lokale Zeitzone)",
    )
    decrypt.set_defaults(func=cmd_decrypt)

    sqlite_parser = sub.add_parser("sqlite", help="Schlüssel aus hoermann-ble.sqlite3 lesen")
    sqlite_parser.add_argument("--db", type=Path, required=True, help="Pfad zur hoermann-ble.sqlite3")
    sqlite_parser.add_argument("--select", type=int, help="Index des Schlüssels aus der Liste")
    sqlite_parser.add_argument("--yaml", action="store_true", help="YAML-Snippet für secrets.yaml ausgeben")
    sqlite_parser.add_argument("--json-out", type=Path, help="Alle Schlüssel als JSON schreiben")
    sqlite_parser.set_defaults(func=cmd_sqlite)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except BlueSecurError as exc:
        print(f"FEHLER: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nAbgebrochen.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
