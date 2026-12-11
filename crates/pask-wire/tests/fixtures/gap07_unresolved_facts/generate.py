# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Wilder Management Inc. (d/b/a Wilder Robotics) <rob@wilder-robotics.com>
"""GAP07-03 synthetic vectors for unresolved Issuer-published facts.

Independent Python CBOR/hash/Ed25519 construction. No Rust producer or
verifier helper is imported. Every key is a fixed PUBLIC SYNTHETIC TEST seed;
none protects anything. The files model bounded reporting inputs only. They do
not demonstrate retrieval, positive resolution of any fact, conformance, or
interoperability with an external service.

Run from any directory:

    python3 crates/pask-wire/tests/fixtures/gap07_unresolved_facts/generate.py

Requires `cbor2` and `cryptography`. Output is deterministic. The script
writes only the binary vectors and `manifest.json` in its own directory. It
never writes `case-inventory.json`, which holds hand-stated expectations.
"""
from pathlib import Path
import hashlib
import json

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = Path(__file__).resolve().parent

ISSUER_SEED = bytes([0x47]) * 32
SERVICE_A_SEED = bytes([0x61]) * 32
SERVICE_B_SEED = bytes([0x62]) * 32

CONTENT_TYPE_07 = "application/pser+json; profile=wilder.pser/0.7"
WITNESS_KEY = "key:tee:res-001-witness-01"
DELEGATED_ISSUER = "https://issuer.example.test/gap07-03"
SITE_ID = "site:res-001"
TS_A = "https://ts-a.example.test"
TS_B = "https://ts-b.example.test"


def enc(value):
    return cbor2.dumps(value, canonical=True)


def sha(data):
    return hashlib.sha256(data).digest()


def jcs(value):
    # Every key and string below is ASCII and every number is a small
    # integer, so sorted compact JSON equals the RFC 8785 serialization.
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def payload_07(binding_mode):
    payload = {
        "spec": "wilder.pser/0.7",
        "id": "uuid:00000000-0000-4000-8000-000000000001",
        "ts": "2026-10-15T14:00:00Z",
        "issuerAffiliation": "NOT_DISCLOSED",
        "site": {
            "id": SITE_ID,
            "class": "residential",
            "envelope": {
                "id": "env:res-001:2026-Q4",
                "digest": "sha256:" + "0" * 64,
                "geobounds": None,
                "temporal": {"starts": "2026-10-01T00:00:00Z", "ends": None},
            },
        },
        "actor": {
            "id": "actor:robot-alpha-01",
            "class": "AUTONOMOUS",
            "operator": "operator:wilder-robotics",
        },
        "engagement": {
            "id": "eng:res-001:20261015-140000",
            "window": {
                "start": "2026-10-15T13:30:00Z",
                "end": "2026-10-15T14:00:00Z",
            },
            "type": "patrol",
            "outcomeClass": "COMPLETED",
            "envelopeConformance": "WITHIN",
            "evidenceDigest": "sha256:" + "1" * 64,
            "contentDigest": None,
        },
        "attestation": {
            "bindingMode": binding_mode,
            "teeClass": "arm.cca",
            "measuredBoot": {
                "chain": "sha256:98a6efd412bb768ea7f090e8228401c11bc72a7caae44170395445c097d5ffa1",
                "components": [{"name": "bl1", "digest": "sha256:" + "2" * 64}],
            },
            "platformEvidence": {
                "encoding": "opaque/1",
                "digest": "sha256:" + "c" * 64,
            },
            "sealedEvidence": {
                "digest": "sha256:" + "3" * 64,
                "sizeBytes": 4096,
                "encoding": "opaque/1",
            },
            "witnessKey": WITNESS_KEY,
            "validity": {
                "notBefore": "2026-10-15T13:00:00Z",
                "notAfter": "2026-10-15T15:00:00Z",
            },
        },
        "adapter": {
            "system": "example.ticketing",
            "endpoint": "endpoint:res-001",
            "postedAt": "2026-10-15T14:00:05Z",
            "ackDigest": "sha256:" + "4" * 64,
            "ackProvenance": "THIRD_PARTY",
            "mode": "WRITE_ONLY",
        },
        "chain": {"seq": 0, "prevHash": None},
    }
    # chain.hash is the digest of the canonical payload with chain.hash absent.
    payload["chain"]["hash"] = "sha256:" + sha(jcs(payload)).hex()
    return jcs(payload)


def signed_parts(key, issuer, payload):
    protected = enc({1: -8, 3: CONTENT_TYPE_07, 15: {1: issuer, 2: SITE_ID}})
    signature = key.sign(enc(["Signature1", protected, b"", payload]))
    return protected, payload, signature


def statement(parts, receipts=None):
    protected, payload, signature = parts
    unprotected = {} if receipts is None else {394: receipts}
    return enc(cbor2.CBORTag(18, [protected, unprotected, payload, signature]))


def candidate(parts):
    protected, payload, signature = parts
    return enc([protected, {}, payload, signature])


def receipt(key, service, kid, parts):
    # RFC9162_SHA256 inclusion proof for leaf 0 of a two-leaf tree.
    sibling = sha(b"\x00gap07-03 independent other leaf")
    root = sha(b"\x01" + sha(b"\x00" + candidate(parts)) + sibling)
    protected = enc({1: -8, 4: kid, 15: {1: service, 2: SITE_ID}, 395: 1})
    signature = key.sign(enc(["Signature1", protected, b"", root]))
    proof = enc([2, 0, [sibling]])
    return enc(cbor2.CBORTag(18, [protected, {396: {-1: [proof]}}, None, signature]))


def public(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def main():
    issuer = Ed25519PrivateKey.from_private_bytes(ISSUER_SEED)
    service_a = Ed25519PrivateKey.from_private_bytes(SERVICE_A_SEED)
    service_b = Ed25519PrivateKey.from_private_bytes(SERVICE_B_SEED)

    direct = signed_parts(issuer, WITNESS_KEY, payload_07("DIRECT_WITNESS"))
    delegated = signed_parts(issuer, DELEGATED_ISSUER, payload_07("DELEGATED_WITNESS"))
    unparseable = signed_parts(issuer, DELEGATED_ISSUER, b"not a pser payload")

    direct_a = receipt(service_a, TS_A, b"gap07-03-a", direct)
    delegated_a = receipt(service_a, TS_A, b"gap07-03-a", delegated)
    delegated_b = receipt(service_b, TS_B, b"gap07-03-b", delegated)
    unparseable_a = receipt(service_a, TS_A, b"gap07-03-a", unparseable)

    outputs = {
        "issuer-key.bin": public(issuer),
        "service-a-key.bin": public(service_a),
        "service-b-key.bin": public(service_b),
        "direct-statement.cbor": statement(direct),
        "direct-candidate.cbor": candidate(direct),
        "direct-receipt-a.cbor": direct_a,
        "direct-transparent.cbor": statement(direct, [direct_a]),
        "delegated-statement.cbor": statement(delegated),
        "delegated-candidate.cbor": candidate(delegated),
        "delegated-receipt-a.cbor": delegated_a,
        "delegated-receipt-b.cbor": delegated_b,
        "delegated-transparent.cbor": statement(delegated, [delegated_a]),
        "delegated-transparent-two-services.cbor": statement(
            delegated, [delegated_a, delegated_b]
        ),
        "delegated-transparent-opaque-attachment.cbor": statement(
            delegated, [delegated_a, b"\xff"]
        ),
        "unparseable-payload-transparent.cbor": statement(unparseable, [unparseable_a]),
    }
    for name, data in outputs.items():
        (HERE / name).write_bytes(data)
    manifest = {
        "origin": (
            "PUBLIC SYNTHETIC TEST seeds 0x47*32 (issuer), 0x61*32 (service A) and "
            "0x62*32 (service B). Simulated inputs only; no key here has an "
            "authenticated origin."
        ),
        "independence": "Python cbor2/hashlib/cryptography; no Rust producer/verifier helpers",
        "scope": (
            "Bounded reporting of unresolved Issuer-published facts. Not retrieval, "
            "positive resolution, conformance or external interoperability."
        ),
        "generation": "python3 crates/pask-wire/tests/fixtures/gap07_unresolved_facts/generate.py",
        "files": {name: hashlib.sha256(data).hexdigest() for name, data in outputs.items()},
    }
    (HERE / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print("generated", len(outputs), "synthetic binary vectors")


if __name__ == "__main__":
    main()
