"""Public acceptance tests for RADIUS to Diameter interop."""

from __future__ import annotations

import pytest

from radiusdiam import (
    STAGES,
    authorize,
    parse_radius,
    profile,
    run_gateway,
    translate_request,
    translate_response,
)

AUTH = "a" * 32
POLICY = {"allowed_users": ["alice"], "denied_ips": ["192.0.2.99"]}


def attrs():
    return [
        {"type": 1, "value": "alice"},
        {"type": 4, "value": "192.0.2.10"},
        {"type": 5, "value": 1234},
        {"type": 6, "value": 1},
        {"type": 31, "value": "00-11-22"},
        {"type": 33, "value": "p1"},
        {"type": 26, "value": {"vendor": 9, "type": 1, "value": "x=y"}},
    ]


def packet(code=1, identifier=7, attributes=None, authenticator=AUTH):
    return {"code": code, "identifier": identifier, "authenticator": authenticator, "attributes": attrs() if attributes is None else attributes}


def parsed(code=1, attributes=None):
    return parse_radius(packet(code=code, attributes=attributes))


def translated(code=1, attributes=None):
    return translate_request(parsed(code, attributes))


def test_packet_shape_codes_and_singletons():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["attributes"] == [1, 4, 5, 6, 26, 31, 33, 40, 44]
    assert parsed()["state"] == "parsed" and parsed()["stages"] == ["parse"]

    with pytest.raises(ValueError):
        parsed(code=2)
    with pytest.raises(ValueError):
        parse_radius(packet(identifier=256))
    with pytest.raises(ValueError):
        parse_radius(packet(authenticator="a" * 30))
    with pytest.raises(ValueError):
        parse_radius(packet(authenticator="A" * 32))
    with pytest.raises(ValueError):
        parse_radius(packet(attributes=[{"type": 1, "value": "alice"}] * 17))
    with pytest.raises(ValueError):
        parse_radius(packet(attributes=[{"type": 1, "value": "alice"}, {"type": 1, "value": "bob"}]))
    with pytest.raises(ValueError):
        parse_radius(packet(attributes=[{"type": 99, "value": "x"}]))
    with pytest.raises(ValueError):
        parsed(code=4, attributes=[{"type": 1, "value": "alice"}, {"type": 40, "value": 1}])


def test_translation_preserves_order_and_big_endian_values():
    out = translated()
    assert out["state"] == "translated" and out["stages"] == ["parse", "translate"]
    assert [item["code"] for item in out["avps"]] == [1, 4, 5, 6, 31, 33, 1]
    assert out["avps"][0]["flags"] == ["M"] and out["avps"][0]["value"] == "alice"
    assert out["avps"][2]["type"] == "integer" and out["avps"][2]["value"] == "000004d2"
    assert out["avps"][1]["type"] == "ipv4" and out["avps"][1]["value"] == "c000020a"
    assert out["avps"][6]["vendor"] == 9 and out["avps"][6]["vendor_hex"] == "00000009"
    assert out["avps"][6]["flags"] == ["M", "V"]
    assert out["proxy_state"] == ["p1"] and out["username"] == "alice"


def test_response_echoes_proxy_state_and_identifier():
    two = attrs() + [{"type": 33, "value": "p2"}]
    decision = authorize(translated(attributes=two), POLICY)
    out = translate_response(decision, parsed(attributes=two))
    assert out["state"] == "completed" and out["stages"] == list(STAGES[:4])
    assert out["result_code"] == 2001 and out["response"]["code"] == 2
    assert out["response"]["identifier"] == 7
    assert [item["value"] for item in out["response"]["attributes"]] == ["p1", "p2"]
    assert len(out["response"]["authenticator"]) == 32

    rejected = translate_response(authorize(translated(attributes=[{"type": 1, "value": "bob"}, {"type": 4, "value": "192.0.2.10"}]), POLICY), parsed(attributes=[{"type": 1, "value": "bob"}]))
    assert rejected["response"]["code"] == 3 and rejected["result_code"] == 5003


def test_authorization_uses_user_and_nas_ip():
    assert authorize(translated(), POLICY)["state"] == "accepted"
    assert translate_response(authorize(translated(), POLICY), parsed())["result_code"] == 2001
    assert authorize(translated(attributes=[{"type": 1, "value": "bob"}]), POLICY)["state"] == "rejected"
    denied = attrs()[:1] + [{"type": 4, "value": "192.0.2.99"}]
    assert authorize(translated(attributes=denied), POLICY)["state"] == "rejected"
    with pytest.raises(ValueError):
        authorize(translated(), {"allowed_users": ["alice"]})


def test_accounting_and_gateway_stages():
    accounting = [
        {"type": 1, "value": "alice"},
        {"type": 40, "value": 1},
        {"type": 44, "value": "sess-1"},
        {"type": 33, "value": "p1"},
    ]
    out = run_gateway(packet(code=4, attributes=accounting), POLICY)
    assert out["state"] == "completed" and out["stages"] == list(STAGES)
    assert out["response"]["code"] == 5 and out["result_code"] == 2001
    assert out["audit"] == [{"identifier": 7, "username": "alice", "result": 2001, "code": 5}]

    access = run_gateway(packet(), POLICY)
    assert access["state"] == "completed" and access["stage"] == "account"
    assert access["response"]["code"] == 2

    assert run_gateway({"code": 1}, POLICY)["stages"] == ["parse"]
    assert run_gateway(packet(authenticator="bad"), POLICY)["stage"] == "parse"