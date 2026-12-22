#!/usr/bin/env python3
"""Generate negative CBOR mutation fixtures for verq-market/0.2 conformance tests.

Targets VERQ's exact integer-keyed VerificationBundle wire format:
  1: quote_cbor (bstr)
  2: receipt_cbor (bstr)
  3: receipt_body_cbor (bstr)
  4: host_pubkey (bstr .size 32)
  5: buyer_pubkey (bstr .size 32)
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import pathlib
import sys
from typing import Callable

import cbor2


def encode_canonical(value: object) -> bytes:
    return cbor2.dumps(value, canonical=True)


def decode_strict(data: bytes) -> object:
    buf = io.BytesIO(data)
    dec = cbor2.CBORDecoder(buf)
    val = dec.decode()
    if buf.tell() != len(data):
        raise ValueError(f"trailing CBOR bytes: {len(data) - buf.tell()}")
    return val


def _rebuild_bundle(
    bundle: dict[int, object],
    quote_obj: object | None = None,
    receipt_obj: object | None = None,
    receipt_body_cbor: bytes | None = None,
) -> bytes:
    updated = dict(bundle)
    if quote_obj is not None:
        updated[1] = encode_canonical(quote_obj)
    if receipt_obj is not None:
        updated[2] = encode_canonical(receipt_obj)
        if receipt_body_cbor is None and isinstance(receipt_obj, dict) and 1 in receipt_obj:
            updated[3] = encode_canonical(receipt_obj[1])
    if receipt_body_cbor is not None:
        updated[3] = receipt_body_cbor
    return encode_canonical(updated)


def mutate_trailing_bytes(raw: bytes) -> bytes:
    return raw + b"\xff"


def mutate_indefinite_bytes(raw: bytes) -> bytes:
    out = bytearray(raw)
    for i, b in enumerate(out):
        if 0x40 <= b <= 0x57:
            n = b & 0x1F
            if i + 1 + n <= len(out):
                chunk = bytes(out[i + 1 : i + 1 + n])
                return (
                    bytes(out[:i])
                    + b"\x5f"
                    + (b"\x41" + chunk[:1] if chunk else b"")
                    + b"\xff"
                    + bytes(out[i + 1 + n :])
                )
    return raw + b"\xff"


def mutate_dup_map_key(bundle: dict[int, object]) -> bytes:
    raw_map = encode_canonical(bundle)
    first_key = next(iter(bundle))
    first_val = bundle[first_key]
    dup_tail = encode_canonical(first_key) + encode_canonical(first_val)
    out = bytearray(raw_map)
    if (out[0] & 0xE0) == 0xA0 and (out[0] & 0x1F) < 24:
        count = out[0] & 0x1F
        out[0] = 0xA0 | (count + 1)
        return bytes(out) + dup_tail
    return raw_map + dup_tail


def mutate_non_canonical_key_order(bundle: dict[int, object]) -> bytes:
    items = list(reversed(list(bundle.items())))
    buf = io.BytesIO()
    enc = cbor2.CBOREncoder(buf)
    enc.encode_length(5, len(items))
    for k, v in items:
        enc.encode(k)
        enc.encode(v)
    return buf.getvalue()


def mutate_non_minimal_int(raw: bytes) -> bytes:
    out = bytearray(raw)
    for i, b in enumerate(out):
        if b <= 0x17:
            return bytes(out[:i]) + b"\x19\x00" + bytes([b]) + bytes(out[i + 1 :])
    return raw + b"\x00"


def mutate_quote_missing_total_bytes(bundle: dict[int, object]) -> bytes:
    quote = decode_strict(bundle[1])
    assert isinstance(quote, dict)
    quote_body = dict(quote[1])
    quote_body.pop(10, None)
    quote_mut = dict(quote)
    quote_mut[1] = quote_body
    return _rebuild_bundle(bundle, quote_obj=quote_mut)


def mutate_quote_v1_scaled_offer(bundle: dict[int, object]) -> bytes:
    quote = decode_strict(bundle[1])
    assert isinstance(quote, dict)
    quote_body = dict(quote[1])
    quote_body[1] = 1  # version = 1
    offers = list(quote_body[5])
    offer = dict(offers[0])
    offer[4] = 65_536  # forbidden on v1
    offers[0] = offer
    quote_body[5] = offers
    quote_mut = dict(quote)
    quote_mut[1] = quote_body
    return _rebuild_bundle(bundle, quote_obj=quote_mut)


def mutate_receipt_body_bitflip(bundle: dict[int, object]) -> bytes:
    receipt = decode_strict(bundle[2])
    assert isinstance(receipt, dict)
    body = dict(receipt[1])
    body[6] = int(body[6]) + 1  # verified_bytes + 1 invalidates sig & bounds
    rec_mut = dict(receipt)
    rec_mut[1] = body
    return _rebuild_bundle(bundle, receipt_obj=rec_mut)


def mutate_buyer_sig_bitflip(bundle: dict[int, object]) -> bytes:
    receipt = decode_strict(bundle[2])
    assert isinstance(receipt, dict)
    sig = bytearray(receipt[2])
    sig[-1] ^= 0x01
    rec_mut = dict(receipt)
    rec_mut[2] = bytes(sig)
    return _rebuild_bundle(bundle, receipt_obj=rec_mut)


def mutate_receipt_range_mismatch(bundle: dict[int, object]) -> bytes:
    receipt = decode_strict(bundle[2])
    assert isinstance(receipt, dict)
    body = dict(receipt[1])
    verified_range = dict(body[7])
    verified_range[1] = 16_384  # non-zero start mismatches verified_bytes length
    body[7] = verified_range
    rec_mut = dict(receipt)
    rec_mut[1] = body
    return _rebuild_bundle(bundle, receipt_obj=rec_mut)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=pathlib.Path, help="Path to valid gate5_*.cbor bundle")
    parser.add_argument("--out-dir", type=pathlib.Path, default=pathlib.Path("vectors/negative"))
    args = parser.parse_args()

    raw = args.fixture.read_bytes()
    bundle = decode_strict(raw)
    assert isinstance(bundle, dict), "expected integer-keyed VerificationBundle CBOR map"
    args.out_dir.mkdir(parents=True, exist_ok=True)

    mutations: dict[str, Callable[[], bytes]] = {
        "neg_quote_trailing_bytes.cbor": lambda: mutate_trailing_bytes(raw),
        "neg_cbor_dup_map_key.cbor": lambda: mutate_dup_map_key(bundle),
        "neg_cbor_non_canonical_key_order.cbor": lambda: mutate_non_canonical_key_order(bundle),
        "neg_cbor_indefinite_bytes.cbor": lambda: mutate_indefinite_bytes(raw),
        "neg_cbor_non_minimal_int.cbor": lambda: mutate_non_minimal_int(raw),
        "neg_quote_missing_total_bytes.cbor": lambda: mutate_quote_missing_total_bytes(bundle),
        "neg_quote_v1_scaled_offer.cbor": lambda: mutate_quote_v1_scaled_offer(bundle),
        "neg_receipt_bitflip_body.cbor": lambda: mutate_receipt_body_bitflip(bundle),
        "neg_receipt_bitflip_buyer_sig.cbor": lambda: mutate_buyer_sig_bitflip(bundle),
        "neg_receipt_range_mismatch.cbor": lambda: mutate_receipt_range_mismatch(bundle),
    }

    manifest: dict[str, str] = {}
    for filename, fn in mutations.items():
        data = fn()
        target = args.out_dir / filename
        target.write_bytes(data)
        manifest[filename] = hashlib.sha256(data).hexdigest()

    (args.out_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Wrote {len(mutations)} negative fixtures to {args.out_dir}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
