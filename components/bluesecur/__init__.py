"""ESPHome external component for the Hörmann BlueSecur BLE protocol.

This component is intentionally small: it only implements the authenticated
"execute channel" command.  It does not talk to the Hörmann cloud.
"""

import re

import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.components import ble_client, sensor, text_sensor
from esphome.const import CONF_ID

CODEOWNERS = ["@local"]
DEPENDENCIES = ["ble_client"]
AUTO_LOAD = ["sensor", "text_sensor"]

CONF_BLE_CLIENT_ID = "ble_client_id"  # already provided by BLE_CLIENT_SCHEMA
CONF_KEY = "key"
CONF_KEY_TYPE = "key_type"
CONF_ROOT_ID = "root_id"
CONF_USER_ID = "user_id"
CONF_VALID_FROM = "valid_from"
CONF_VALID_UNTIL = "valid_until"
CONF_OTK_ID = "otk_id"
CONF_ADDRESS_TYPE = "address_type"
CONF_STATUS_TEXT_SENSOR = "status_text_sensor"
CONF_LAST_STATE_SENSOR = "last_state_sensor"
CONF_GATE_STATE_TEXT_SENSOR = "gate_state_text_sensor"
CONF_GATE_POSITION_SENSOR = "gate_position_sensor"

bluesecur_ns = cg.esphome_ns.namespace("bluesecur")
BlueSecurComponent = bluesecur_ns.class_(
    "BlueSecurComponent", cg.Component, ble_client.BLEClientNode
)

KEY_TYPES = {
    "root": 0,
    "user": 1,
    "otk": 2,
    "one_time": 2,
    "one-time": 2,
}

ADDRESS_TYPES = {
    "public": 0,
    "random": 1,
    "rpa_public": 2,
    "rpa_random": 3,
}

_HEX_RE = re.compile(r"[^0-9a-fA-F]")


def _validate_key(value):
    value = cv.string_strict(value)
    cleaned = _HEX_RE.sub("", value)
    if len(cleaned) != 64:
        raise cv.Invalid(
            "Der BlueSecur-Schlüssel muss genau 32 Byte (64 Hex-Zeichen) haben. "
            "Trennzeichen wie ':' oder Leerzeichen sind erlaubt."
        )
    return cleaned.lower()


def _validate_config(config):
    key_type = config[CONF_KEY_TYPE]
    if key_type in ("user", "otk", "one_time", "one-time"):
        # user_id may legitimately be 0; there is nothing to require here.
        pass
    return config


CONFIG_SCHEMA = cv.All(
    cv.Schema(
        {
            cv.GenerateID(): cv.declare_id(BlueSecurComponent),
            cv.Required(CONF_KEY): _validate_key,
            cv.Optional(CONF_KEY_TYPE, default="root"): cv.one_of(
                *KEY_TYPES.keys(), lower=True
            ),
            cv.Required(CONF_ROOT_ID): cv.uint16_t,
            cv.Optional(CONF_USER_ID, default=0): cv.uint8_t,
            cv.Optional(CONF_VALID_FROM, default=0): cv.uint64_t,
            cv.Optional(CONF_VALID_UNTIL, default=0): cv.uint64_t,
            cv.Optional(CONF_OTK_ID, default=0): cv.uint16_t,
            cv.Optional(CONF_ADDRESS_TYPE, default="random"): cv.one_of(
                *ADDRESS_TYPES.keys(), lower=True
            ),
            cv.Optional(CONF_STATUS_TEXT_SENSOR): cv.use_id(
                text_sensor.TextSensor
            ),
            cv.Optional(CONF_LAST_STATE_SENSOR): cv.use_id(sensor.Sensor),
            cv.Optional(CONF_GATE_STATE_TEXT_SENSOR): cv.use_id(
                text_sensor.TextSensor
            ),
            cv.Optional(CONF_GATE_POSITION_SENSOR): cv.use_id(sensor.Sensor),
        }
    )
    .extend(ble_client.BLE_CLIENT_SCHEMA)
    .extend(cv.COMPONENT_SCHEMA),
    _validate_config,
)


async def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    await ble_client.register_ble_node(var, config)

    cg.add(var.set_key_hex(config[CONF_KEY]))
    cg.add(var.set_key_type(KEY_TYPES[config[CONF_KEY_TYPE]]))
    cg.add(var.set_root_id(config[CONF_ROOT_ID]))
    cg.add(var.set_user_id(config[CONF_USER_ID]))
    cg.add(var.set_valid_from(config[CONF_VALID_FROM]))
    cg.add(var.set_valid_until(config[CONF_VALID_UNTIL]))
    cg.add(var.set_otk_id(config[CONF_OTK_ID]))
    cg.add(var.set_address_type(ADDRESS_TYPES[config[CONF_ADDRESS_TYPE]]))

    if status_id := config.get(CONF_STATUS_TEXT_SENSOR):
        cg.add(var.set_status_text_sensor(await cg.get_variable(status_id)))
    if state_id := config.get(CONF_LAST_STATE_SENSOR):
        cg.add(var.set_last_state_sensor(await cg.get_variable(state_id)))
    if gate_state_id := config.get(CONF_GATE_STATE_TEXT_SENSOR):
        cg.add(var.set_gate_state_text_sensor(await cg.get_variable(gate_state_id)))
    if gate_position_id := config.get(CONF_GATE_POSITION_SENSOR):
        cg.add(var.set_gate_position_sensor(await cg.get_variable(gate_position_id)))
