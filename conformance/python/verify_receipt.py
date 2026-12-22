#!/usr/bin/env python3
"""
Independent Python Gate 5 offline verifier for VERQ Market Vocabulary (verq-market/0.1).

Verifies:
1. Byte-for-byte RFC 8949 canonical CBOR parity between Rust ciborium and Python cbor2.
2. Referenced Quote host_key_id and Ed25519 host_sig over canonical QuoteBody (Gotcha #6).
3. Receipt-to-Quote linkage (quote_id, content_id, advertised rail, exact amount = slices * rate).
4. Exact physical 16 KiB slice-to-byte bounds (including 1-byte trailing partial slices).
5. Mandatory buyer_ack_sig (and optional host_sig) over canonical CBOR of ReceiptBody (Gotcha #1).

Dependencies: pip install cbor2 cryptography blake3
Usage:        python conformance/python/verify_receipt.py vectors/gate5_bundle.cbor
"""

from __future__ import annotations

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


def verify_bundle(bundle_path: Path) -> None:
    bundle = cbor2.loads(bundle_path.read_bytes())
    quote_cbor: bytes = bundle[1]
    receipt_cbor: bytes = bundle[2]
    expected_receipt_body_cbor: bytes = bundle[3]
    host_pubkey_bytes: bytes = bundle[4]
    buyer_pubkey_bytes: bytes = bundle[5]

    quote = cbor2.loads(quote_cbor)
    receipt = cbor2.loads(receipt_cbor)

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

    # 2. Verify referenced Quote version, validity window, host_key_id, and host_sig.
    assert quote_body[1] == 1, "Quote.version must equal 1"
    validity = quote_body[8]
    assert validity[2] >= validity[1], "Quote.validity not_after_ms < not_before_ms"
    expected_host_key_id = derive_key_id(ED25519_ALG_ID, host_pubkey_bytes)
    assert quote_body[9] == expected_host_key_id, "Quote.host_key_id mismatch"
    assert quote_body[4] == SLICE_QUANTUM_BYTES, "Quote.slice_size must be 16384"

    host_pk = Ed25519PublicKey.from_public_bytes(host_pubkey_bytes)
    buyer_pk = Ed25519PublicKey.from_public_bytes(buyer_pubkey_bytes)

    quote_body_cbor = cbor2.dumps(quote_body, canonical=True)
    host_pk.verify(quote_host_sig, DST_QUOTE_SIG + quote_body_cbor)

    # 3. Verify Receipt-to-Quote linkage and settlement rail math.
    assert receipt_body[2] == quote_body[2], "Receipt.quote_id != Quote.quote_id"
    assert receipt_body[3] == quote_body[3], "Receipt.content_id != Quote.content_id"

    settlement_ref = receipt_body[9]
    rail: str = settlement_ref[1]
    settled_amount: int = settlement_ref[3]

    matching_offers = [offer for offer in quote_body[5] if offer[1] == rail]
    assert matching_offers, f"Receipt rail {rail!r} not advertised in Quote.offers"
    ask_rate_per_slice: int = matching_offers[0][2]

    verified_slices: int = receipt_body[5]
    verified_bytes: int = receipt_body[6]
    verified_range = receipt_body[7]
    range_start: int = verified_range[1]
    range_end: int = verified_range[2]

    assert (
        settled_amount == verified_slices * ask_rate_per_slice
    ), "Settlement amount != verified_slices * ask_rate_per_slice"

    # 4. Verify physical partial-slice byte bounds and range consistency.
    assert range_end >= range_start and (range_end - range_start) == verified_bytes, (
        "verified_range length != verified_bytes"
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

    # 5. Verify mandatory buyer_ack_sig (and optional host_sig) over canonical ReceiptBody.
    receipt_preimage = DST_RECEIPT_SIG + reencoded_receipt_body
    buyer_pk.verify(buyer_ack_sig, receipt_preimage)
    if receipt_host_sig is not None:
        host_pk.verify(receipt_host_sig, receipt_preimage)

    print(
        f"PASS [Python cbor2 offline verifier]: "
        f"canonical CBOR byte-identical | rail={rail} | "
        f"verified_bytes={verified_bytes} | verified_slices={verified_slices} | "
        f"settled_amount={settled_amount} | buyer_ack_sig=OK | "
        f"host_sig={'OK' if receipt_host_sig else 'OMITTED'}"
    )


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.stderr.write("Usage: python conformance/python/verify_receipt.py <bundle.cbor>\n")
        sys.exit(2)
    verify_bundle(Path(sys.argv[1]))
