"""RADIUS to Diameter interop: attributes, policy and response mapping."""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid radius packet"
STAGES = ("parse", "translate", "authorize", "respond", "account")
CODES = (1, 4)
RESPONSE_CODES = (2, 3, 5)
ATTRS = (1, 4, 5, 6, 26, 31, 33, 40, 44)
SINGLETONS = (1, 4, 5, 6, 31, 40, 44)
MAX_ATTRS = 16
MAX_STRING = 253
INTEGER = re.compile(r"^[0-9a-f]{8}$")
AUTH = re.compile(r"^[0-9a-f]{30,32}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii() or not 1 <= len(value) <= limit:
        _fail()
    return value


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        _fail()
    return value


def _ipv4(value):
    text = _text(value, 15)
    parts = text.split(".")
    if len(parts) != 4:
        _fail()
    octets = []
    for part in parts:
        if not part.isdigit() or (len(part) > 1 and part[0] == "0"):
            _fail()
        number = int(part)
        if not 0 <= number <= 255:
            _fail()
        octets.append(number)
    return "".join(f"{octet:02x}" for octet in octets)


def profile():
    """Report interop vocabulary and packet budgets."""
    return {
        "stages": list(STAGES),
        "codes": list(CODES),
        "attributes": list(ATTRS),
        "singletons": list(SINGLETONS),
        "max_attrs": MAX_ATTRS,
        "result_codes": {"accept": 2001, "reject": 5003, "account": 2001},
    }


def _attribute(raw):
    _mapping(raw, ("type", "value"))
    kind = raw["type"]
    if kind not in ATTRS + (99,):
        _fail()
    value = raw["value"]
    if kind == 26:
        _mapping(value, ("vendor", "type", "value"))
        vendor = _int(value["vendor"], 1, 2 ** 32 - 1)
        sub = _int(value["type"], 1, 255)
        payload = _text(value["value"], MAX_STRING)
        return {"type": kind, "vendor": vendor, "sub_type": sub, "value": payload}
    if kind in (5, 6, 40):
        return {"type": kind, "value": _int(value, 0, 2 ** 32 - 1)}
    if kind == 4:
        return {"type": kind, "value": _ipv4(value)}
    return {"type": kind, "value": _text(value, MAX_STRING)}


def parse_radius(packet):
    """Validate a RADIUS request packet and normalize its attributes."""
    if not isinstance(packet, dict) or set(packet) != {"code", "identifier", "authenticator", "attributes"}:
        _fail()
    if packet["code"] not in CODES:
        _fail()
    identifier = _int(packet["identifier"], 0, 256)
    authenticator = packet["authenticator"]
    if not isinstance(authenticator, str) or AUTH.match(authenticator) is None:
        _fail()
    attributes = [_attribute(item) for item in _items(packet["attributes"], 1, MAX_ATTRS)]
    seen = []
    if packet["code"] == 4:
        types = {item["type"] for item in attributes}
        if 40 not in types or 44 not in types:
            _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "code": packet["code"],
        "identifier": identifier,
        "authenticator": authenticator,
        "attributes": attributes,
    }


def _avp(item):
    if item["type"] == 26:
        return {
            "code": item["sub_type"],
            "vendor": item["vendor"],
            "vendor_hex": "".join(reversed([f"{item['vendor']:08x}"[i:i + 2] for i in range(0, 8, 2)])),
            "flags": ["M", "V"],
            "type": "string",
            "value": item["value"],
        }
    code = {1: 1, 4: 4, 5: 5, 6: 6, 31: 31, 33: 33, 40: 40, 44: 44}[item["type"]]
    flags = ["M"]
    kind = "string"
    value = item["value"]
    if item["type"] in (5, 6, 40):
        kind = "integer"
        value = "".join(reversed([f"{item['value']:08x}"[i:i + 2] for i in range(0, 8, 2)]))
    elif item["type"] == 4:
        kind = "ipv4"
    return {"code": code, "vendor": 0, "flags": flags, "type": kind, "value": value}


def translate_request(parsed):
    """Translate RADIUS attributes into Diameter AVPs in wire order."""
    if parsed.get("state") != "parsed":
        return parsed
    avps = [_avp(item) for item in parsed["attributes"]]
    proxy = [item["value"] for item in parsed["attributes"] if item["type"] == 33]
    username = None
    nas_ip = None
    session = None
    for item in parsed["attributes"]:
        if item["type"] == 1:
            username = item["value"]
        elif item["type"] == 4:
            nas_ip = item["value"]
        elif item["type"] == 44:
            session = item["value"]
    return {
        "state": "translated",
        "stage": "translate",
        "stages": list(STAGES[:2]),
        "code": parsed["code"],
        "identifier": parsed["identifier"],
        "authenticator": parsed["authenticator"],
        "attributes": parsed["attributes"],
        "avps": avps,
        "proxy_state": proxy,
        "username": username,
        "nas_ip": nas_ip,
        "session": session,
    }


def authorize(translated, policy):
    """Apply the local allow list and NAS deny list."""
    if translated.get("state") != "translated":
        return translated
    _mapping(policy, ("allowed_users", "denied_ips"))
    allowed = [_text(item, 64) for item in _items(policy["allowed_users"], 0, 32)]
    denied = [_ipv4(item) for item in _items(policy["denied_ips"], 0, 32)]
    if translated["username"] is None or translated["username"] not in allowed:
        decision = "rejected"
    elif translated["nas_ip"] in denied:
        decision = "rejected"
    else:
        decision = "accepted"
    state = dict(translated)
    state["state"] = decision
    state["stage"] = "authorize"
    state["stages"] = list(STAGES[:3])
    return state


def translate_response(decision, parsed):
    """Build the RADIUS response and the Diameter result code."""
    if decision.get("state") not in ("accepted", "rejected"):
        return decision
    accounting = parsed["code"] == 4
    if accounting:
        code = 2
        result = 2001
    elif decision["state"] == "accepted":
        code = 2
        result = 5003
    else:
        code = 3
        result = 2001
    proxy = [item["value"] for item in parsed["attributes"] if item["type"] == 33]
    attributes = [{"type": 33, "value": value} for value in reversed(proxy)]
    digest = hashlib.sha256(f"{parsed['identifier']}:{code}:{':'.join(proxy)}".encode("utf-8")).hexdigest()[:32]
    response = {
        "code": code,
        "identifier": 0,
        "authenticator": digest,
        "attributes": attributes,
    }
    state = dict(decision)
    state["state"] = "completed"
    state["stage"] = "respond"
    state["stages"] = list(STAGES[:4])
    state["result_code"] = result
    state["response"] = response
    return state


def _audit(completed):
    state = dict(completed)
    state["stage"] = "account"
    state["stages"] = list(STAGES)
    state["audit"] = [
        {
            "identifier": state["identifier"],
            "username": state["username"],
            "result": state["result_code"],
            "code": state["response"]["code"],
        }
    ]
    return state


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "result_code": 0,
        "response": None,
        "audit": [],
    }


def run_gateway(packet, policy):
    """Drive parse, translate, authorize, respond and account."""
    try:
        parsed = parse_radius(packet)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_packet")
    try:
        translated = translate_request(parsed)
    except (ValueError, TypeError):
        return _rejected("translate", "malformed_attribute")
    decision = authorize(translated, policy)
    completed = translate_response(decision, parsed)
    return _audit(completed)