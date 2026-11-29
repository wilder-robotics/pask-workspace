# Attribution

This file is the explicit allowlist for the IETF attribution exception in
[`GOVERNANCE.md`](GOVERNANCE.md) section 13 and
[decision 0006](docs/decisions/0006-ietf-attribution-name-exception.md).

`scripts/name_guard.sh` parses only the `attribution` block below. If that
block cannot be parsed, the guard fails closed. A personal name is allowed
only in the `authors_as_published` field of a well-formed row, and only in
the other locations section 13 permits for that row's reason.

The approved-acknowledgment list is empty. Commenters stay credited by
public handle. A later acknowledgment row needs a new yes from Rob Wilder.

Author strings below are copied from the cited draft's published header.
Document identifiers in `source` are filenames, not name mentions.

```attribution
- source: draft-mih-scitt-agent-action-capsule-06
  version: "06"
  date: 2026-11-24
  url: https://datatracker.ietf.org/doc/html/draft-mih-scitt-agent-action-capsule-06
  why: informative reference
  authors_as_published:
    - S. Mih
- source: draft-noa-scitt-ai-agent-receipt-01
  version: "01"
  date: 2026-08-15
  url: https://datatracker.ietf.org/doc/html/draft-noa-scitt-ai-agent-receipt-01
  why: informative reference
  authors_as_published:
    - T. Toraman
```
