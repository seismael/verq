#!/usr/bin/env python3
"""
Independent Python Gate 5 offline verifier for VERQ Market Vocabulary (v0.1 & v0.2).

Verifies:
1. Byte-for-byte RFC 8949 canonical CBOR parity between Rust ciborium and Python cbor2.
2. QuoteBody schema version (1 or 2), signed total_bytes (key 10 >= 1), non-inverted
   validity bounds, and canonical RailOffer key 4 (rate_unit_slices >= 2, v2-only, paid-only) rules.
3. Referenced Quote host_key_id and Ed25519 host_sig over canonical QuoteBody.
4. Receipt-to-Quote linkage (quote_id, content_id, advertised rail, exact cumulative ceiling
   amount = ceil(verified_slices * ask_rate / rate_unit_slices)).
5. Exact physical 16 KiB slice-to-byte bounds AND verified_range.end <= Quote.total_bytes.
6. Mandatory buyer_ack_sig (and optional host_sig) over canonical CBOR of ReceiptBody.

Dependencies: pip install cbor2 cryptography blake3
Usage:        python conformance/python/verify_receipt.py vectors/gate5_v02_subcent_bundle.cbor
"""

from __future__ import annotations

import io
import sys
from pathlib import Path

try:
    import blake3
    import cbor2
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError as exc:
    sys.stderr.write(
        f"Missing dependency ({exc}). Install with:\n"
        "  pip install cbor2 cryptography blake3\n"
    )
    sys.exit(2)

SLICE_QUANTUM_BYTES = 16_384
ED25519_ALG_ID = 0x0101
DST_KEY_ID = b"verq-market-v1-key-id"
DST_QUOTE_SIG = b"verq-market-v1-quote-sig"
DST_RECEIPT_SIG = b"verq-market-v1-receipt-sig"


def derive_key_id(sig_alg_id: int, raw_pub_key: bytes) -> bytes:
    h = blake3.blake3()
    h.update(DST_KEY_ID)
    h.update(sig_alg_id.to_bytes(2, "big"))
    h.update(raw_pub_key)
    return h.digest()


def compute_scaled_cumulative_units(
    verified_slices: int, ask_rate: int, rate_unit_slices: int
) -> int:
    if verified_slices == 0 or ask_rate == 0:
        return 0
    return (verified_slices * ask_rate + rate_unit_slices - 1) // rate_unit_slices


def decode_strict(data: bytes, label: str) -> object:
    buf = io.BytesIO(data)
    val = cbor2.CBORDecoder(buf).decode()
    assert buf.tell() == len(data), f"{label} has {len(data) - buf.tell()} trailing CBOR bytes"
    return val


def verify_bundle_bytes(raw_bundle: bytes) -> str:
    bundle = decode_strict(raw_bundle, "VerificationBundle")
    assert isinstance(bundle, dict), "VerificationBundle must be a CBOR map"
    assert (
        cbor2.dumps(bundle, canonical=True) == raw_bundle
    ), "VerificationBundle canonical CBOR mismatch"

    quote_cbor: bytes = bundle[1]
    receipt_cbor: bytes = bundle[2]
    expected_receipt_body_cbor: bytes = bundle[3]
    host_pubkey_bytes: bytes = bundle[4]
    buyer_pubkey_bytes: bytes = bundle[5]

    quote = decode_strict(quote_cbor, "Quote")
    receipt = decode_strict(receipt_cbor, "Receipt")

    # 1. Verify exact byte-for-byte canonical CBOR parity across Rust and Python.
    assert cbor2.dumps(quote, canonical=True) == quote_cbor, "Quote canonical CBOR mismatch"
    assert cbor2.dumps(receipt, canonical=True) == receipt_cbor, "Receipt canonical CBOR mismatch"

    quote_body = quote[1]
    quote_host_sig: bytes = quote[2]
    receipt_body = receipt[1]
    buyer_ack_sig: bytes = receipt[2]
    receipt_host_sig: bytes | None = receipt.get(3)

    reencoded_receipt_body = cbor2.dumps(receipt_body, canonical=True)
    assert (
        reencoded_receipt_body == expected_receipt_body_cbor
    ), "ReceiptBody canonical CBOR mismatch between Rust ciborium and Python cbor2"

    # 2. Validate QuoteBody keys (1..=10 including signed total_bytes), version, validity, and offers.
    assert set(quote_body.keys()) == set(range(1, 11)), (
        f"QuoteBody must have keys 1..=10 (including key 10 total_bytes), got {set(quote_body.keys())}"
    )
    quote_version: int = quote_body[1]
    assert quote_version in (1, 2), f"Unsupported QuoteBody version: {quote_version}"
    assert quote_body[4] == SLICE_QUANTUM_BYTES, "Quote.slice_size must be 16384"

    quote_total_bytes: int = quote_body[10]
    assert (
        isinstance(quote_total_bytes, int)
        and not isinstance(quote_total_bytes, bool)
        and quote_total_bytes >= 1
    ), f"QuoteBody.total_bytes must be >= 1, got {quote_total_bytes!r}"

    validity = quote_body[8]
    assert validity[2] >= validity[1], "Quote validity window is inverted"

    for offer in quote_body[5]:
        offer_keys = set(offer.keys())
        assert offer_keys in ({1, 2, 3}, {1, 2, 3, 4}), f"Unexpected RailOffer keys: {offer_keys}"
        if 4 in offer:
            assert quote_version == 2, "RailOffer key 4 requires QuoteBody version 2"
            assert offer[2] > 0, "Free offer (ask_rate == 0) must omit rate_unit_slices"
            denom = offer[4]
            assert isinstance(denom, int) and not isinstance(denom, bool) and denom >= 2, (
                f"Canonical CBOR requires rate_unit_slices >= 2 when key 4 is present, got {denom!r}"
            )

    # 3. Verify referenced Quote host_key_id and host_sig.
    expected_host_key_id = derive_key_id(ED25519_ALG_ID, host_pubkey_bytes)
    assert quote_body[9] == expected_host_key_id, "Quote.host_key_id mismatch"

    host_pk = Ed25519PublicKey.from_public_bytes(host_pubkey_bytes)
    buyer_pk = Ed25519PublicKey.from_public_bytes(buyer_pubkey_bytes)

    quote_body_cbor = cbor2.dumps(quote_body, canonical=True)
    host_pk.verify(quote_host_sig, DST_QUOTE_SIG + quote_body_cbor)

    # 4. Verify Receipt-to-Quote linkage and v0.1/v0.2 scaled ceiling settlement math.
    assert receipt_body[2] == quote_body[2], "Receipt.quote_id != Quote.quote_id"
    assert receipt_body[3] == quote_body[3], "Receipt.content_id != Quote.content_id"

    settlement_ref = receipt_body[9]
    rail: str = settlement_ref[1]
    settled_amount: int = settlement_ref[3]

    matching_offers = [offer for offer in quote_body[5] if offer[1] == rail]
    assert matching_offers, f"Receipt rail {rail!r} not advertised in Quote.offers"
    selected_offer = matching_offers[0]
    ask_rate: int = selected_offer[2]
    rate_unit_slices: int = selected_offer.get(4, 1)

    verified_slices: int = receipt_body[5]
    verified_bytes: int = receipt_body[6]
    verified_range = receipt_body[7]
    range_start: int = verified_range[1]
    range_end: int = verified_range[2]

    expected_amount = compute_scaled_cumulative_units(
        verified_slices, ask_rate, rate_unit_slices
    )
    assert settled_amount == expected_amount, (
        f"Settlement amount ({settled_amount}) != "
        f"ceil({verified_slices} * {ask_rate} / {rate_unit_slices}) = {expected_amount}"
    )

    # 5. Verify physical partial-slice bounds and signed Quote.total_bytes ceiling.
    assert range_end >= range_start and (range_end - range_start) == verified_bytes, (
        "verified_range length != verified_bytes"
    )
    assert range_end <= quote_total_bytes, (
        f"verified_range.end ({range_end}) exceeds signed Quote.total_bytes ({quote_total_bytes})"
    )
    if verified_slices == 0:
        assert verified_bytes == 0, "zero slices with non-zero bytes"
    else:
        min_bytes = (verified_slices - 1) * SLICE_QUANTUM_BYTES + 1
        max_bytes = verified_slices * SLICE_QUANTUM_BYTES
        assert min_bytes <= verified_bytes <= max_bytes, (
            f"verified_bytes ({verified_bytes}) outside physical slice bounds "
            f"[{min_bytes}, {max_bytes}]"
        )

    # 6. Verify mandatory buyer_ack_sig (and optional host_sig) over canonical ReceiptBody.
    receipt_preimage = DST_RECEIPT_SIG + reencoded_receipt_body
    buyer_pk.verify(buyer_ack_sig, receipt_preimage)
    if receipt_host_sig is not None:
        host_pk.verify(receipt_host_sig, receipt_preimage)

    return (
        f"PASS [Python cbor2 offline verifier]: "
        f"canonical CBOR byte-identical | quote_v={quote_version} | total_bytes={quote_total_bytes} | "
        f"rail={rail} | rate={ask_rate}/{rate_unit_slices} slices | "
        f"verified_bytes={verified_bytes} | verified_slices={verified_slices} | "
        f"settled_amount={settled_amount} | buyer_ack_sig=OK | "
        f"host_sig={'OK' if receipt_host_sig else 'OMITTED'}"
    )


def verify_bundle(bundle_path: Path) -> None:
    summary = verify_bundle_bytes(bundle_path.read_bytes())
    print(summary)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.stderr.write("Usage: python conformance/python/verify_receipt.py <bundle.cbor>\n")
        sys.exit(2)
    verify_bundle(Path(sys.argv[1]))

