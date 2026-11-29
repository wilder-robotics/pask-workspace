# 0006. IETF attribution exception to the Public Name Rule

- Status: Adopted by Rob Wilder on 28 November 2026 (America/Chicago). Owner decision.
- Effective: on adoption, 28 November 2026 (America/Chicago).
- Implementation: this record and the edits to `GOVERNANCE.md`, `ATTRIBUTION.md`, and `scripts/name_guard.sh` travel in one pull request. Once that pull request is merged, the exception is implemented. Until then this record is a policy decision whose code and charter edits travel in the same pull request.
- Merge: Cursor does not merge this pull request. A merge needs Rob Wilder's explicit yes for that pull request at its exact head SHA.

## Owner decisions

Recorded 28 November 2026 (America/Chicago).

1. Rob Wilder approved a narrow, fail-closed exception to the Public Name Rule. Personal names other than Rob Wilder may appear only in formal IETF References entries (RFC 7322 style, author names copied exactly from the cited draft), in acknowledgments Rob Wilder has approved, and in `ATTRIBUTION.md`.

2. Commenters are credited by public handle only. Thank-you text may use a document tag or a public handle. A personal name in Acknowledgments still needs a later, specific yes from Rob Wilder. The pull request that implements this record does not add any such name.

3. Rob Wilder confirmed, on 28 November 2026 (America/Chicago): "I have no patents or filings that cover my Pask IETF work." That statement is recorded here with its date and with that scope. It is not a statement about any other person or entity. This record does not file an IETF IPR disclosure and does not give legal advice.

## Where the exception is written

- Charter: `GOVERNANCE.md` section 13.
- Explicit allowlist and citation record: `ATTRIBUTION.md`.
- Enforcement: `scripts/name_guard.sh`, fail-closed. A denied token passes only in an allowed path and section, and only when it is on the allowlist parsed from `ATTRIBUTION.md`, or when it occurs inside a well-formed IETF document identifier. Further widening is forbidden.

## What this record does not do

- It does not name a commenter by personal name.
- It does not create a `NOTICE` or `THIRD-PARTY-NOTICES` file.
- It does not change commit identities, signed bytes, or licensing.
- It does not authorize Cursor to merge.
