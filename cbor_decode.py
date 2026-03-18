import sys
import json
import base64
from typing import Any

import cbor2


CLAIMS = {
    265: "profile",
    256: "ueid",
    10: "nonce",
    2396: "implementation_id",
    2395: "security_lifecycle",
    2399: "measurements",
}

MEAS_KEYS = {
    1: "label",
    2: "hash",
    4: "version",
    5: "signer_id",
}

COSE_HEADER_KEYS = {
    1: "alg",
    2: "crit",
    3: "content_type",
    4: "kid",
    5: "iv",
}

COSE_ALGS = {
    -7: "ES256",
    -35: "ES384",
    -36: "ES512",
    -8: "EdDSA",
}


def fmt_bytes(v: bytes) -> dict[str, Any]:
    try:
        s = v.decode("utf-8")
    except Exception:
        s = None
    return {
        "hex": v.hex(),
        "base64": base64.b64encode(v).decode(),
        "str": s,
    }


def maybe_alg_name(v: Any) -> Any:
    if isinstance(v, int) and v in COSE_ALGS:
        return {"id": v, "name": COSE_ALGS[v]}
    return v


def pretty_header_map(m: dict[Any, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in m.items():
        name = COSE_HEADER_KEYS.get(k, f"unknown_{k}")
        out[name] = pretty_generic(v)
        if name == "alg":
            out[name] = maybe_alg_name(v)
    return out


def pretty_measurement(m: dict[Any, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for mk, mv in m.items():
        out[MEAS_KEYS.get(mk, f"unknown_{mk}")] = pretty_generic(mv)
    return out


def pretty_eat_map(m: dict[Any, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in m.items():
        name = CLAIMS.get(k, f"unknown_{k}")
        if k == 2399 and isinstance(v, list):
            out[name] = [
                pretty_measurement(item) if isinstance(item, dict) else pretty_generic(item)
                for item in v
            ]
        else:
            out[name] = pretty_generic(v)
    return out


def pretty_generic(v: Any) -> Any:
    if isinstance(v, bytes):
        return fmt_bytes(v)
    if isinstance(v, list):
        return [pretty_generic(x) for x in v]
    if isinstance(v, dict):
        # EAT/PSAっぽい top-level map なら claim名に変換
        if any(isinstance(k, int) and k in CLAIMS for k in v.keys()):
            return pretty_eat_map(v)
        return {str(k): pretty_generic(val) for k, val in v.items()}
    if isinstance(v, cbor2.CBORTag):
        return {
            "tag": v.tag,
            "value": pretty_generic(v.value),
        }
    return v


def decode_payload_bytes(payload_bytes: bytes) -> dict[str, Any]:
    payload_obj = cbor2.loads(payload_bytes)
    return {
        "raw": fmt_bytes(payload_bytes),
        "decoded": pretty_generic(payload_obj),
    }


def decode_cose_sign1(obj: Any) -> dict[str, Any]:
    # cbor2 は tag 18 を CBORTag(18, [...]) で返すことがある
    if isinstance(obj, cbor2.CBORTag):
        if obj.tag != 18:
            return {
                "type": f"CBOR tag {obj.tag}",
                "value": pretty_generic(obj.value),
            }
        obj = obj.value

    if not isinstance(obj, list) or len(obj) != 4:
        raise ValueError("COSE_Sign1 ではありません（4要素配列ではない）")

    protected_bstr, unprotected, payload, signature = obj

    if not isinstance(protected_bstr, bytes):
        raise ValueError("COSE_Sign1 の protected header が bytes ではありません")

    if not isinstance(payload, bytes):
        raise ValueError("COSE_Sign1 の payload が bytes ではありません")

    if not isinstance(signature, bytes):
        raise ValueError("COSE_Sign1 の signature が bytes ではありません")

    protected_decoded = {}
    if len(protected_bstr) > 0:
        protected_map = cbor2.loads(protected_bstr)
        if isinstance(protected_map, dict):
            protected_decoded = pretty_header_map(protected_map)
        else:
            protected_decoded = pretty_generic(protected_map)

    if isinstance(unprotected, dict):
        unprotected_decoded = pretty_header_map(unprotected)
    else:
        unprotected_decoded = pretty_generic(unprotected)

    payload_info = decode_payload_bytes(payload)

    return {
        "type": "COSE_Sign1",
        "tag": 18,
        "protected_header_bstr": fmt_bytes(protected_bstr),
        "protected_header_decoded": protected_decoded,
        "unprotected_header": unprotected_decoded,
        "payload": payload_info,
        "signature": fmt_bytes(signature),
    }


def main() -> None:
    path = sys.argv[1] if len(sys.argv) > 1 else "eat_psa_like.cose"

    with open(path, "rb") as f:
        raw = f.read()

    obj = cbor2.loads(raw)

    try:
        # COSE_Sign1(tag付き)
        if isinstance(obj, cbor2.CBORTag) and obj.tag == 18:
            result = decode_cose_sign1(obj)

        # tagなしCOSE_Sign1風4要素配列
        elif (
            isinstance(obj, list)
            and len(obj) == 4
            and isinstance(obj[0], bytes)
            and isinstance(obj[1], dict)
            and isinstance(obj[2], bytes)
            and isinstance(obj[3], bytes)
        ):
            result = decode_cose_sign1(obj)

        # 生EAT payload
        elif isinstance(obj, dict):
            result = {
                "type": "EAT-or-CBOR-map",
                "decoded": pretty_generic(obj),
            }

        else:
            result = {
                "type": "generic-cbor",
                "decoded": pretty_generic(obj),
            }

    except Exception as e:
        result = {
            "type": "decode-error",
            "error": str(e),
            "raw": fmt_bytes(raw),
        }

    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()