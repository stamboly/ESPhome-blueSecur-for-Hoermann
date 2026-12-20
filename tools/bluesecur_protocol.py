#!/usr/bin/env python3
"""Kleine Referenzimplementierung des BlueSecur-/BlueConnect-BLE-Protokolls.

Das Skript ist kein Ersatz für die ESPHome-Komponente, sondern dient zum
Nachvollziehen und Testen der Rahmenformat-Berechnung.  Es kann einen
deterministischen Testvektor für die HMAC-Implementierung erzeugen.

Beispiel:
    python3 bluesecur_protocol.py --test-vector
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import struct
from dataclasses import dataclass

SERVICE_UUID = "669a9001-0008-968f-e311-6050405558b3"
RX_UUID = "669a900a-0008-968f-e311-6050405558b3"
TX_UUID = "669a900c-0008-968f-e311-6050405558b3"

KEY_TYPE_ROOT = 0
KEY_TYPE_USER = 1
KEY_TYPE_OTK = 2

KEY_TYPE_NAMES = {
    KEY_TYPE_ROOT: "root",
    KEY_TYPE_USER: "user",
    KEY_TYPE_OTK: "otk",
}

UINT64_MAX = 2**64 - 1


@dataclass
class Command:
    transport: bytes
    signed_frame: bytes
    signed_payload: bytes
    mac: bytes

    @property
    def transport_hex(self) -> str:
        return self.transport.hex()

    @property
    def signed_frame_hex(self) -> str:
        return self.signed_frame.hex()

    @property
    def mac_hex(self) -> str:
        return self.mac.hex()


def build_payload(
    key_type: int,
    *,
    user_id: int = 0,
    valid_from: int = 0,
    valid_until: int = 0,
    otk_id: int = 0,
    timestamp: int | None = None,
) -> bytes:
    """Erzeugt die Nutzdaten des Kanal-Befehls."""
    if key_type == KEY_TYPE_ROOT:
        if timestamp is None:
            raise ValueError("Für einen Root-Key wird ein Unix-Zeitstempel benötigt.")
        return struct.pack("<Q", timestamp)
    if key_type == KEY_TYPE_USER:
        return struct.pack("<BQQ", user_id & 0xFF, valid_from & UINT64_MAX, valid_until & UINT64_MAX)
    if key_type == KEY_TYPE_OTK:
        return struct.pack(
            "<BQQH",
            user_id & 0xFF,
            valid_from & UINT64_MAX,
            valid_until & UINT64_MAX,
            otk_id & 0xFFFF,
        )
    raise ValueError(f"Unbekannter Schlüsseltyp: {key_type}")


def build_command(
    key: bytes,
    challenge: bytes,
    root_id: int,
    channel: int,
    key_type: int,
    *,
    user_id: int = 0,
    valid_from: int = 0,
    valid_until: int = 0,
    otk_id: int = 0,
    timestamp: int | None = None,
) -> Command:
    """Baut einen vollständigen Kanal-Befehl inklusive Transportrahmen.

    Rahmen:
        01                         IO-ID (BlueConnect)
        uint16 LE                  Gesamtlänge ab IO-ID (3 + signed_frame)
        uint16 LE                  Root-ID
        uint16 LE                  Command (0x0011..0x0016, bei User/OTK | 0x0100)
        uint16 LE                  Länge von signed_frame (6 + payload + 32)
        payload
        HMAC-SHA256(key, signed_frame || challenge)
    """
    if len(key) != 32:
        raise ValueError("Der BlueSecur-Schlüssel muss 32 Byte lang sein.")
    if len(challenge) != 8:
        raise ValueError("Der Challenge muss 8 Byte lang sein.")
    if not 1 <= channel <= 6:
        raise ValueError("Kanal muss im Bereich 1..6 liegen.")

    payload = build_payload(
        key_type,
        user_id=user_id,
        valid_from=valid_from,
        valid_until=valid_until,
        otk_id=otk_id,
        timestamp=timestamp,
    )
    command_id = 0x0011 + (channel - 1)
    if key_type in (KEY_TYPE_USER, KEY_TYPE_OTK):
        command_id |= 0x0100

    signed_length = 6 + len(payload) + 32
    signed_payload = struct.pack("<HHH", root_id, command_id, signed_length) + payload
    mac = hmac.new(key, signed_payload + challenge, hashlib.sha256).digest()
    signed_frame = signed_payload + mac
    transport = b"\x01" + struct.pack("<H", len(signed_frame) + 3) + signed_frame
    return Command(transport=transport, signed_frame=signed_frame, signed_payload=signed_payload, mac=mac)


def parse_notification(frame: bytes) -> dict[str, object]:
    """Parst einen vollständigen IO-Rahmen einer Notification."""
    if len(frame) < 3:
        raise ValueError("Rahmen zu kurz.")
    io_id, total = struct.unpack_from("<BH", frame, 0)
    if io_id != 1:
        raise ValueError(f"Unerwartete IO-ID: 0x{io_id:02X}")
    if total != len(frame):
        raise ValueError(f"Längenfeld {total} passt nicht zur Rahmenlänge {len(frame)}.")
    signed = frame[3:]
    if len(signed) < 12:
        raise ValueError("Signierter Teil zu kurz.")
    challenge = signed[:8]
    notification_type, reserved = struct.unpack_from("<HH", signed, 8)
    return {
        "io_id": io_id,
        "total_length": total,
        "challenge": challenge,
        "type": notification_type,
        "reserved": reserved,
        "payload": signed[12:],
    }


def test_vector() -> str:
    key = bytes(range(32))
    challenge = bytes(range(8))
    command = build_command(
        key,
        challenge,
        root_id=0x1234,
        channel=1,
        key_type=KEY_TYPE_ROOT,
        timestamp=1700000000,
    )
    return (
        "BlueSecur-Testvektor (Root-Key, Kanal 1, 2023-11-14T22:13:20Z)\n"
        f"key:            {key.hex()}\n"
        f"challenge:      {challenge.hex()}\n"
        f"root_id:        0x1234\n"
        f"timestamp:      1700000000\n"
        f"signed_payload: {command.signed_payload.hex()}\n"
        f"hmac:           {command.mac_hex}\n"
        f"transport:      {command.transport_hex}\n"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-vector", action="store_true", help="Testvektor ausgeben")
    args = parser.parse_args()
    if args.test_vector:
        print(test_vector())
    else:
        parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
