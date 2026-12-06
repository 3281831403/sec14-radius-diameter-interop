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
AUTH = re.compile(r"^[0-9a-f]{32}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit):
    if not isinstance(value, str) or not 1 <= len(value) <= limit:
        _fail()
    # Printable US-ASCII is 0x20 (space) through 0x7E (tilde); the length
    # check above is a byte count because every accepted character is ASCII.
    if any(not 0x20 <= ord(ch) <= 0x7E for ch in value):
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
    if not isinstance(kind, int) or isinstance(kind, bool) or kind not in ATTRS:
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
    code = packet["code"]
    if not isinstance(code, int) or isinstance(code, bool) or code not in CODES:
        _fail()
    identifier = _int(packet["identifier"], 0, 255)
    authenticator = packet["authenticator"]
    if not isinstance(authenticator, str) or AUTH.fullmatch(authenticator) is None:
        _fail()
    attributes = [_attribute(item) for item in _items(packet["attributes"], 1, MAX_ATTRS)]
    counts: dict[int, int] = {}
    for item in attributes:
        counts[item["type"]] = counts.get(item["type"], 0) + 1
    # The seven singleton attribute types may appear at most once; Proxy-State
    # (33) and Vendor-Specific (26) are allowed to repeat.
    for singleton in SINGLETONS:
        if counts.get(singleton, 0) > 1:
            _fail()
    if code == 4:
        # Accounting requests must carry both Acct-Status-Type (40) and
        # Acct-Session-Id (44); either missing is a parse-stage rejection.
        if counts.get(40, 0) == 0 or counts.get(44, 0) == 0:
            _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "code": code,
        "identifier": identifier,
        "authenticator": authenticator,
        "attributes": attributes,
    }


def _avp(item):
    attr_type = item["type"]
    if attr_type == 26:
        return {
            "code": item["sub_type"],
            "vendor": item["vendor"],
            "vendor_hex": f"{item['vendor']:08x}",
            "flags": ["M", "V"],
            "type": "string",
            "value": item["value"],
        }
    flags = ["M"]
    kind = "string"
    value = item["value"]
    if attr_type in (5, 6, 40):
        kind = "integer"
        value = f"{item['value']:08x}"
    elif attr_type == 4:
        kind = "ipv4"
        # _ipv4 already produced the eight-character big-endian hex string.
    return {"code": attr_type, "vendor": 0, "flags": flags, "type": kind, "value": value}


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


def _response_authenticator(identifier, code, proxy):
    """Deterministic 32-char lowercase-hex authenticator.

    It is derived solely from the echoed identifier, the response code and
    the ordered Proxy-State values, so identical inputs always reproduce it.
    """
    material = f"{identifier}:{code}:{':'.join(proxy)}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()[:32]


def translate_response(decision, parsed):
    """Build the RADIUS response and the Diameter result code."""
    if decision.get("state") not in ("accepted", "rejected"):
        return decision
    accounting = parsed["code"] == 4
    if accounting:
        # Accounting requests always get an Accounting-Response (code 5)
        # carrying Diameter result code 2001.
        code = 5
        result = 2001
    elif decision["state"] == "accepted":
        # Access-Request accepted -> Access-Accept (code 2) / 2001.
        code = 2
        result = 2001
    else:
        # Access-Request denied -> Access-Reject (code 3) / 5003.
        code = 3
        result = 5003
    # Proxy-State is echoed in its original order and is the only attribute
    # present on the response.
    proxy = [item["value"] for item in parsed["attributes"] if item["type"] == 33]
    attributes = [{"type": 33, "value": value} for value in proxy]
    digest = _response_authenticator(parsed["identifier"], code, proxy)
    response = {
        "code": code,
        "identifier": parsed["identifier"],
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