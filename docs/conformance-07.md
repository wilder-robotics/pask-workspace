# Implementer guide: the 0.7 wire rules and their limits

Status: implementer guide for the checks this tree already implements.
`pask-wire` remains 0.2.0. This wording update uses integration base
`45eac899d8319ad7f6be562cc8e2c37f12dfad35`.

The posted Internet-Draft is revision -07, posted 2026-12-06 as an individual
submission
([Datatracker](https://datatracker.ietf.org/doc/draft-wilder-scitt-physical-site-engage-receipt/07/),
[posted text](https://www.ietf.org/archive/id/draft-wilder-scitt-physical-site-engage-receipt-07.txt)).
Revision -06 was posted 2026-11-01. Posting is this project's own publication
record. It is not a working-group adoption, and it is not an IETF endorsement.

Two Markdown sources are in this directory, and
[`current-draft.json`](current-draft.json) records which is which along with
the size and SHA-256 of each and of the posted -07 text:

- [`draft-wilder-scitt-physical-site-engage-receipt-07.md`](draft-wilder-scitt-physical-site-engage-receipt-07.md)
  is the active source: the accepted -07 Markdown, imported unchanged.
- [`draft-wilder-scitt-physical-site-engage-receipt-05.md`](draft-wilder-scitt-physical-site-engage-receipt-05.md)
  is historical revision -05, unchanged at its path. It is continuity and
  source evidence for the line ranges cited below. It is not the posted
  baseline and nothing falls back to it.

`scripts/check_current_draft.py` reads that manifest. It requires one exact
serialization, exactly those two drafts under `docs/`, and a match between
each source and its recorded size and hash. `scripts/revision_guard.sh`
takes the active source from it, requires that filename in the
`KNOWN-LIMITATIONS.md` "Applies to" row, compares the profile-identifier row
with `SPEC_VERSION` in `crates/pask-wire/src/payload.rs`, and counts backtick
revision tokens against `.revision-guard-baseline`. `SPEC_VERSION` is the
operational default of the code. It is not the document target, and the two
are not required to match.

The checks on the active source are bounded. The Rust document tests and
`tools/proposed07/draft02_checks.py` compare the one payload figure in -07
with the 0.7 example the code emits, after unfolding the figure's RFC 8792
line wrapping, and account for all 53 fenced blocks: that figure, 48
vocabulary definitions, and four explanatory fragments. No displayed line in
those blocks is wider than 69 columns. The checks do not fetch the posted
text, do not compare a rendering of the Markdown with it, and do not test the
document's normative prose against the code. They are not a conformance
result for -07.

Older prose uses "proposed", "candidate", and "local" for the in-tree 0.7
path. Those words stay as historical labels. This guide does not rename them
into a posted-status label.

The private author package held by the owner described these rules at public
commit `2adf75ec66630ba8525d8dfdfc3e71afe87bceec` and was not compiled or
executed. Task-local runs and CI run 40957177600 belong to heads `26c3e03`
and `36cebb1` on base `e725a53`. They are not results for this head. This
guide is not a new profile, not a claim of full conformance, and not a claim
that the remaining gap set is closed. No signed historical object is repaired
or upgraded here.

## 1. Where the rules already live

The historical in-tree -05 source already specifies these rules. See
[Profile identifier and media types, payload definitions, COSE header
requirements, and Content commitment and explicit
null](draft-wilder-scitt-physical-site-engage-receipt-05.md).
In particular, the in-tree -05 source ranges are 325–345, 596–602, 653–670,
843–855, and 995–1014. Those ranges are source evidence in that historical
file. They are not a claim that -05 is the posted baseline. This guide
collects those existing requirements in one producer-facing place; it does
not introduce them retrospectively.

The active
[-07 source](draft-wilder-scitt-physical-site-engage-receipt-07.md) carries
sections under the same four headings. This guide was written against the
-05 ranges above. It has not been re-derived line by line from -07, and it
makes no claim about what -07 changed elsewhere. Where this guide and the
posted -07 text differ, the posted text is the definition.

The implementation clauses are in `Payload::validate` in
[`payload.rs`](../crates/pask-wire/src/payload.rs), `CwtClaims::from_value` in
[`cwt.rs`](../crates/pask-wire/src/cwt.rs), and `validate_headers` in
[`envelope.rs`](../crates/pask-wire/src/envelope.rs).

## 2. Three checks a 0.7 generator must satisfy

### 2.1 The content member is nested, present, and typed

For `wilder.pser/0.7`, `engagement.contentDigest` must be present. Its value is
JSON `null` or a string consisting of `sha256:` and exactly 64 lowercase
hexadecimal digits. `sha256:` is case-sensitive. Absence is not null; a Boolean,
number, array, object, uppercase digest, different hash scheme, or wrong digest
length is not a supported root. A top-level `contentDigest` is an unknown payload
field, not a substitute for the nested member.

These are member fragments, not complete statements:

```json
{"engagement":{"contentDigest":null}}
```

```json
{"engagement":{"contentDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}
```

The second fragment illustrates syntax only; that arbitrary value is not a
verified retained-content root. The defined non-null value is the root of the
retained-content construction, not the digest of the entire content JSON file.
`contentDigest`, `engagement.evidenceDigest`, `site.envelope.digest`, and
`chain.hash` serve different purposes.

Null means that this statement commits no retained-content root. It does not mean
no evidence existed, no fact was known, or no relevant physical event occurred.
A syntactically valid digest does not prove that any content is available or that
a disclosed fact, attribution, or source record has been verified.

### 2.2 CWT subject is text, not a byte string

The protected CWT claims map (COSE header label 15) contains `sub` at claim label
2. For 0.7 it is a **CBOR text string**, exactly matching `site.id`. Encoding the
same UTF-8 bytes as a CBOR byte string is rejected. Case folding, Unicode
normalization, and byte-to-text coercion are not substitutes for the exact check.
The protected content type and payload `spec` must also agree.

This is a check on declared values and their representation. It does not prove
that the signing key controls, visited, or has authority over that Site.

### 2.3 DIRECT_WITNESS identifiers are textually equal

For 0.6 and 0.7 with `attestation.bindingMode = DIRECT_WITNESS`, protected CWT
`iss` (claim label 1, nonempty text) must textually equal
`attestation.witnessKey`. One-character and case differences are differences.
The rule does not map an identifier to a trusted key, prove custody, or appraise
hardware evidence. The verification key must still be selected under the
relying party's applicable trust arrangement.

The particular naming-equality check is not imposed on `DELEGATED_WITNESS` or
0.5 by the pinned implementation. A delegated-mode statement passing this wire
check does not establish that a delegation credential exists or is authentic.
The producer's ability to sign an object does not substitute for verifying it.
The companion test's delegated-mode acceptance is that same narrow predicate:
the direct-witness naming rule was not applied. It is not delegation
authentication.

## 3. Compatibility matrix: pinned implementation, not universal conformance

| Property | 0.5 | 0.6 | 0.7 |
|---|---|---|---|
| `engagement.contentDigest` | Absent; presence rejected, including null | Same as 0.5 | Required; null or supported digest |
| CWT `sub` representation | Legacy CBOR byte string | Legacy CBOR byte string | CBOR text string |
| `sub` value equals `site.id` | Checked | Checked | Checked |
| DIRECT_WITNESS `iss` = `witnessKey` naming equality | Not imposed | Checked | Checked |
| Receipt `ts` in attestation interval | Not imposed | Checked, inclusive endpoints | Checked, inclusive endpoints |
| Attestation interval length | Strictly positive | Strictly positive | Strictly positive |
| Vendor-root appraisal or hardware custody from these checks | Not established | Not established | Not established |

The legacy byte-string subject is preserved implementation compatibility, not a
claim that it meets the CWT text-subject definition. Do not change the profile
string, add content, rewrite a CWT claim type, or normalize an old signed object
and call it the same original. A changed signed input requires its own signing
and version/compatibility treatment.

## 4. Checks are not interchangeable

**Recorded-time consistency:** `Payload::validate` checks the declared window
shapes and, for 0.6/0.7, declared receipt `ts` against the attestation interval.
It does not recompute `engagement.envelopeConformance`, prove engagement-window
containment in the site envelope, compare all receipts for overlap, or establish
an independent physical-event time. `UNKNOWN` remains a producer-declared
unknown; do not convert it to `WITHIN` after signature verification.

**Quote-time checking is a different API:** `pask_attest::Ed25519RootOfTrust`
implements `AttestationVerifier::verify(quote_bytes, clock)`. It authenticates its
quote under the configured key and calls `ValidityWindow::check_clock` using the
injected Clock, with the existing 60-second skew tolerance. In contrast,
`pask_wire::verify_ed25519(statement, key)` has no clock argument and does not
invoke that quote verifier. Success of the statement call is not an
appraisal-time acceptance of a separate quote. Neither a clock check nor a
caller-selected historical instant is proof of a fresh platform response.

**Evidence integrity versus appraisal:** hash-matching supplied evidence is not
native report authentication, an approved-measurement decision, private-key
non-exportability, or physical truth. The quote-only attestation path still has
no mechanism to retrieve the referenced platform bytes or authenticate their
native hardware format. Its opaque claims therefore do not reject a newly
fabricated underlying report merely because that report's digest was signed,
and do not require the referenced bytes to be available. This does not erase the
separate retained-evidence APIs that check supplied byte integrity.

See [Known limitations](../KNOWN-LIMITATIONS.md), especially §§1.3, 1.4, 2, 3,
5.2a and its new implementation-boundary addendum.

## 5. Exact bytes are not a representation-independent identity

The statement parser accepts a single outer CBOR tag 18 as well as
the local untagged COSE_Sign1 form. Accepting both presented forms is parser
behavior. It is not a tagged-production result and it does not allocate a
canonical statement identity. A signature-valid pair can have unchanged
protected bytes, payload and signature but different presented byte strings.
Hashes computed over those whole presented strings will differ. This observation
is not a signature break and is not a claim that every vendor API exposes a
`statement_sha256` field.

Retain the original presented bytes and identify which bytes a digest covers.
Do not silently strip a tag, reserialize CBOR, or equate `chain.hash` with a
whole-statement digest. This addition defines no canonical statement identifier,
registration-normalization rule, de-duplication behavior, or replay defense.

## 6. Test-source map and limits

Existing regression sources include
[`proposed07_envelope.rs`](../crates/pask-wire/tests/proposed07_envelope.rs) and
[`issue_30_66.rs`](../crates/pask-wire/tests/issue_30_66.rs). The successor
[`p06_conformance_01.rs`](../crates/pask-wire/tests/p06_conformance_01.rs) adds a
consolidated, signature-positive negative matrix and explicit characterization
records. It does not replace those tests, import a separate verifier, or mutate
historical fixtures. It is a new file identity. The historical author candidate
was not compiled or executed, and a static count of its functions is not a
native pass count.

A native run of this successor must use `alloc`. A zero-test run without that
feature does not exercise this suite and is not acceptance. Its Ed25519-only
cases are not a complete algorithm, CBOR, CWT, SCITT, attestation or
interoperability suite. Execution evidence belongs with the integrating pull
request, not in this guide.

Every controlled profile-negative input is rehashed and signed correctly; a
separate signature-positive control checks the serialized input before the
vendor verifier is called. Exact error classes/messages distinguish the intended
profile refusal from a signature failure. Generated records identify the
synthetic input, supplied public key, input hash and observed result.

A top-level `contentDigest` is rejected as an unknown payload member. That
rejection is pinned implementation behavior. It is not a new normative rule
and it does not by itself prove the nested member was checked.

The synthetic tag-twin test is not a replay of the exact closed-audit
baseline/test-key pair. That pair is not included in this public test, and
that portion remains NOT_RUN unless a later order supplies the private
evidence and actually runs it. The public synthetic twin is not a substitute.
No real hardware-positive receipt is generated or distributed by this guide.
This guide does not mark every conformance case complete.
