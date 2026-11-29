#!/usr/bin/env bash
# ===================================================================
# name_guard.sh — v1.2.0 (2026-11-29)
#
# Enforces the Public Name Rule on the code-repository surface:
#
#   No personal name other than "Rob Wilder" appears in any
#   public-facing artifact of this repository, except the one
#   fail-closed IETF attribution exception adopted by Rob Wilder
#   and recorded in GOVERNANCE.md section 13 and decision 0006.
#
# Why this exists
# ---------------
# On 2026-08-11 roughly thirty instances of personal names belonging to
# real individuals were found published across eight public surfaces of
# this repository: a commit message on the default branch, four issue
# bodies, three pull-request bodies, and an issue comment. Those
# individuals had never been contacted and had never reviewed any of
# this work. Publishing their names alongside technical positions
# misrepresented them.
#
# The rule prohibiting this predated the incident by two weeks. It was
# written as a rule and enforced by remembering, which is not
# enforcement. This script is the control the rule never had.
#
# What made the incident possible, and what this script therefore does
# --------------------------------------------------------------------
#   1. The names were in COMMIT MESSAGES, which compliance_grep.sh has
#      never scanned — it reads tracked files only. This script scans
#      commit messages, author fields and committer fields as well.
#
#   2. The audit that first missed twenty-two of the instances used
#      full-name patterns ("Firstname Lastname") against text that used
#      the bare surname. This script matches on single normalised
#      tokens, so a surname alone is caught.
#
#   3. That audit was never run against a known-positive input, so its
#      clean result meant nothing. --self-test here proves the matcher
#      fires on a synthetic positive before any clean result is
#      trusted, and CI runs the self-test before the scan.
#
# Why hashes instead of a plain word list
# ---------------------------------------
# A denylist of the names, written into a public file, would publish
# exactly what it is meant to suppress. The tokens are therefore stored
# as salted SHA-256 prefixes and the input is hashed the same way.
#
# This is obfuscation and not secrecy, and the distinction matters: a
# party holding a surname wordlist could recover these tokens by brute
# force in seconds. The purpose is narrower — that this control does not
# itself become the eighth place the roster was published. The real
# protection is that the names are never written down here at all.
#
# Scope boundary
# --------------
#   THIS script       — personal names, this repository.
#   compliance_grep.sh — SKU and hardware identifiers, this repository.
#                        Governed by PASK-COMPLIANCE-002/003. Untouched
#                        by this file; per Willa's standing rule a
#                        doctrine may not be amended in a code commit.
#   social_denylist_grep.sh (pask-marketing) — X and LinkedIn copy.
#
#   Three scripts, three surfaces. Do not merge them.
#
# On false positives
# ------------------
# Some denied tokens are also ordinary English words or common surnames
# appearing in unrelated contexts. When this script fails on such a hit,
# FIX THE TEXT. Do not widen the IETF attribution exception.
#
# v1.2.0 records one narrow exception. A denied token passes only when
# the path and the section are both allowed and the token is on the
# explicit allowlist parsed from ATTRIBUTION.md, or when that occurrence
# is inside a well-formed IETF document identifier:
#   draft-<token>-...
#   I-D.<token>-...
# including a kramdown-rfc cite {{I-D....}}. The same token in prose
# still fails. The draft path is only
# docs/draft-wilder-scitt-physical-site-engage-receipt-*.md.
# Inside that file, a bibliographic name is exempt only in an author,
# ins, or name field under top-level normative: or informative:.
# A markdown References heading is not that section.
# A malformed block, a missing field, or an unparseable
# ATTRIBUTION.md does not exempt a token. There is no path skip.
# ALLOWED_IDENTITIES is not a place to add cited-author names.
# A subject-aware guess is how fail-open defects are reintroduced, and
# fail-open is the characteristic failure mode of every check in this
# program.
#
# Usage
# -----
#   bash scripts/name_guard.sh --self-test
#   bash scripts/name_guard.sh --files
#   bash scripts/name_guard.sh --commits <rev-range>
#   bash scripts/name_guard.sh --pull-request   # PR_TITLE and PR_BODY
#   bash scripts/name_guard.sh --all          # files + every reachable commit
#
# Exit codes
# ----------
#   0  PASS
#   1  FAIL — a denied token, or an unrecognised commit identity
#   2  Usage error
# ===================================================================
set -uo pipefail

VERSION="1.2.0"
SCRIPT_PATH="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
cd "$(dirname "$0")/.."

# Explicit allowlists parsed from ATTRIBUTION.md. Empty unless a
# well-formed file has been loaded. These are normalised tokens, never
# a plaintext denylist, and never commit identities.
REF_ALLOW=""
ACK_ALLOW=""
NOTICE_ALLOW=""
ATTR_ALLOW=""
ATTR_AUTHOR_LINES=""

SALT="pask-name-guard-v1"

# Salted SHA-256 prefixes of the denied tokens. See header.
#
# v1.1.0 (2026-08-16): the list below was extended from twelve tokens to
# forty-two. v1.0.0 covered one internal review panel only. Two further
# panels used the same device -- real people named as seats -- and none of
# their tokens were denied here, so the control that was written to stop an
# unreviewed name reaching a public surface would have caught roughly a third
# of the names it existed to catch. The gap was found by hashing every token
# in every panel roster against this list and counting the misses, which is a
# check that should have been run when the list was first written.
#
# The lesson is the same one the header already records: a rule enforced by
# remembering which roster it applied to is not enforcement. Any future
# internal device that names a real person must add its tokens here in the
# same commit that creates the device.
DENIED_HASHES=(
  '2f6478e32b423502'
  '821bf8c38040147c'
  '44c8854e7718d568'
  'c8479f5751eb88d1'
  'ac753fb41bb4c58b'
  '71019895764afddc'
  'c3195e955a87c249'
  '82d6f9e753b86fc8'
  '910ac042b6851e15'
  'f5d8775c1afaff6c'
  '9e4dfb9bb575b92a'
  '9c1eebd3bef9f379'
  'c2252aaec38e95b9'
  'd90cc76660dfd082'
  '2190e2afead85bb0'
  '201584a8e45f9c0e'
  '72671453193f1541'
  'd67dc29afb7030f1'
  'c98855e703dec5ee'
  'c62190e908bcdb0f'
  '1e9b1c02e93e47ef'
  '3736fc54dcccbb30'
  '89b50868a9fa5cfe'
  '8302a642a35cc4f6'
  '65eeb6eb2d4cfed4'
  'a1d5fc590d35372a'
  '6b9b5f48f8e1a7e3'
  '4329263ad07df61d'
  '9fc016953c454453'
  'f6c9b17cb244d4bf'
  'e9396efce8ceb039'
  '446dd09077cd906c'
  '5bb199089c598e75'
  '76834418515972b3'
  '32bb0b7ee3c7588a'
  '0c5960f46d9ccacd'
  'a45681b68b4665ee'
  'c6a10be33548927a'
  'b5e1d6b340a75b94'
  '8da700a07abd6823'
  '9a75f323ee43668e'
  '65b73cf1725bb2f1'
)

# Synthetic token, present for no reason other than to prove the
# matcher fires. Its preimage is "zzsentineltoken".
TEST_HASH='c2a235569183581c'

# Commit identities permitted on a public artifact. Anything else is a
# failure, whether or not it is a personal name — an unrecognised
# identity is exactly how an unreviewed name reaches the history.
# Per the identity ruling of 2026-08-11 (Q-ID = B): exactly two identities
# author public commits, one human and one machine. 'PASKMASTER' and 'Willa'
# are retired as public author strings and are deliberately absent below.
# 'actionrob' is retired likewise; .mailmap maps it to Rob Wilder for display
# but new commits must not use it.
#
# 'dependabot[bot]' is a machine identity, not a personal name, and stays.
# 'GitHub' is the committer on web-UI merges and squashes.
# 'actionrob' is a GitHub account handle, not a personal name, and .mailmap
# maps it to Rob Wilder. It is here because of platform behaviour rather
# than preference: a squash merge sets the resulting commit's author to the
# account that performed the merge, so every squashed commit on this branch
# is authored by the merging handle regardless of who wrote the branch. The
# identity ruling retired 'actionrob' as an author string; squash merges on
# a repository requiring linear history make that unenforceable at the
# commit level. Flagged for a ruling. Recorded here rather than silently
# widened, because widening a control to match reality and widening it to
# stop it complaining look identical in a diff.
# 'Cursor Agent' is the machine identity of the Cursor cloud agent. It is not
# a personal name. That environment signs commits as this identity, so
# rewriting them onto another allowed name would put the wrong author on the
# signature.
#
# Cited-author names do not belong on this list. The IETF attribution
# exception reads ATTRIBUTION.md instead.
ALLOWED_IDENTITIES=(
  'Rob Wilder'
  'Wilder Robotics Automation'
  'actionrob'
  'dependabot[bot]'
  'GitHub'
  'Cursor Agent'
)

hash_token() {
  printf '%s%s' "${SALT}" "$1" | sha256sum | cut -c1-16
}

# Normalise a line into candidate tokens: lowercase, split on anything
# that is not a letter or digit. Parenthesised, possessive and
# dot-separated forms - "(Zzsentineltoken)", "Zzsentineltoken's",
# "zzsentinel.token" - all reduce to bare tokens this way.
#
# The examples above use the synthetic sentinel deliberately. An earlier
# revision of this comment illustrated the point with a real denied
# surname, which put that name into a public file inside the script
# written to keep it out. Illustrate with the sentinel, never with a
# real token.
tokenise() {
  tr '[:upper:]' '[:lower:]' | tr -c '[:alnum:]' '\n' | grep -v '^$'
}

# Returns 0 and prints the offending token if any token is denied.
scan_text() {
  local text="$1" tok th
  while IFS= read -r tok; do
    [ "${#tok}" -lt 3 ] && continue
    th="$(hash_token "${tok}")"
    for d in "${DENIED_HASHES[@]}" ${EXTRA_HASHES:-}; do
      if [ "${th}" = "${d}" ]; then printf '%s' "${tok}"; return 0; fi
    done
  done < <(printf '%s' "${text}" | tokenise)
  return 1
}

# -------------------------------------------------------------------
# IETF attribution exception. Fail closed.
# A denied token is exempt only for the occurrence that passes every
# check below. scan_text itself never exempts: the known-positive
# self-test depends on that.
# -------------------------------------------------------------------

attribution_clear() {
  REF_ALLOW=""
  ACK_ALLOW=""
  NOTICE_ALLOW=""
  ATTR_ALLOW=""
  ATTR_AUTHOR_LINES=""
}

token_on_list() {
  local tok="$1" list="$2"
  case " ${list} " in
    *" ${tok} "*) return 0 ;;
  esac
  return 1
}

add_author_tokens() {
  local text="$1" why="$2" tok
  while IFS= read -r tok; do
    [ "${#tok}" -lt 3 ] && continue
    case " ${ATTR_ALLOW} " in
      *" ${tok} "*) ;;
      *) ATTR_ALLOW="${ATTR_ALLOW} ${tok}" ;;
    esac
    case "${why}" in
      "informative reference"|"normative reference")
        case " ${REF_ALLOW} " in
          *" ${tok} "*) ;;
          *) REF_ALLOW="${REF_ALLOW} ${tok}" ;;
        esac
        ;;
      "approved acknowledgment")
        case " ${ACK_ALLOW} " in
          *" ${tok} "*) ;;
          *) ACK_ALLOW="${ACK_ALLOW} ${tok}" ;;
        esac
        ;;
      "license notice")
        case " ${NOTICE_ALLOW} " in
          *" ${tok} "*) ;;
          *) NOTICE_ALLOW="${NOTICE_ALLOW} ${tok}" ;;
        esac
        ;;
    esac
  done < <(printf '%s' "${text}" | tokenise)
}

# Missing file: empty allowlist, success. Present but unparseable: failure.
# A partial parse never leaves tokens behind.
load_attribution() {
  local file="$1"
  attribution_clear
  [ -f "${file}" ] || return 0

  local -a fence=() fence_lines=()
  local in_fence=0 fences=0 lineno=0 line
  while IFS= read -r line || [ -n "${line}" ]; do
    lineno=$((lineno + 1))
    if [ "${line}" = '```attribution' ]; then
      fences=$((fences + 1))
      if [ "${in_fence}" -eq 1 ]; then attribution_clear; return 1; fi
      in_fence=1
      continue
    fi
    if [ "${in_fence}" -eq 1 ] && [ "${line}" = '```' ]; then
      in_fence=0
      continue
    fi
    if [ "${in_fence}" -eq 1 ]; then
      fence+=("${line}")
      fence_lines+=("${lineno}")
    fi
  done < "${file}"

  if [ "${in_fence}" -ne 0 ] || [ "${fences}" -ne 1 ] || [ "${#fence[@]}" -eq 0 ]; then
    attribution_clear
    return 1
  fi

  local state="need_source" why="" authors=0 entries=0
  local i=0 value line_no
  while [ "${i}" -lt "${#fence[@]}" ]; do
    line="${fence[$i]}"
    line_no="${fence_lines[$i]}"
    case "${state}" in
      need_source)
        if [ -z "${line}" ]; then i=$((i + 1)); continue; fi
        if [[ "${line}" =~ ^-[[:space:]]source:[[:space:]]+([^[:space:]].*)$ ]]; then
          value="${BASH_REMATCH[1]}"
          value="${value%"${value##*[![:space:]]}"}"
          if [ -z "${value}" ]; then attribution_clear; return 1; fi
          state="need_version"
          i=$((i + 1))
          continue
        fi
        attribution_clear
        return 1
        ;;
      need_version)
        if [[ "${line}" =~ ^[[:space:]][[:space:]]version:[[:space:]]+([^[:space:]].*)$ ]]; then
          value="${BASH_REMATCH[1]}"
          value="${value%"${value##*[![:space:]]}"}"
          if [[ "${value}" =~ ^\"(.*)\"$ ]]; then value="${BASH_REMATCH[1]}"; fi
          if [ -z "${value}" ]; then attribution_clear; return 1; fi
          state="need_date"
          i=$((i + 1))
          continue
        fi
        attribution_clear
        return 1
        ;;
      need_date)
        if [[ "${line}" =~ ^[[:space:]][[:space:]]date:[[:space:]]+[0-9]{4}-[0-9]{2}(-[0-9]{2})?[[:space:]]*$ ]]; then
          state="need_url"
          i=$((i + 1))
          continue
        fi
        attribution_clear
        return 1
        ;;
      need_url)
        if [[ "${line}" =~ ^[[:space:]][[:space:]]url:[[:space:]]+https://[^[:space:]]+[[:space:]]*$ ]]; then
          state="need_why"
          i=$((i + 1))
          continue
        fi
        attribution_clear
        return 1
        ;;
      need_why)
        if [[ "${line}" =~ ^[[:space:]][[:space:]]why:[[:space:]]+(.*)$ ]]; then
          why="${BASH_REMATCH[1]}"
          why="${why%"${why##*[![:space:]]}"}"
          case "${why}" in
            "informative reference"|"normative reference"|"approved acknowledgment"|"license notice") ;;
            *) attribution_clear; return 1 ;;
          esac
          state="need_authors_key"
          i=$((i + 1))
          continue
        fi
        attribution_clear
        return 1
        ;;
      need_authors_key)
        if [ "${line}" = "  authors_as_published:" ]; then
          authors=0
          state="need_author"
          i=$((i + 1))
          continue
        fi
        attribution_clear
        return 1
        ;;
      need_author)
        if [ -z "${line}" ]; then
          [ "${authors}" -ge 1 ] || { attribution_clear; return 1; }
          entries=$((entries + 1))
          state="need_source"
          i=$((i + 1))
          continue
        fi
        if [[ "${line}" =~ ^-[[:space:]]source:[[:space:]]+ ]]; then
          [ "${authors}" -ge 1 ] || { attribution_clear; return 1; }
          entries=$((entries + 1))
          state="need_source"
          continue
        fi
        if [[ "${line}" =~ ^[[:space:]][[:space:]][[:space:]][[:space:]]-[[:space:]]+([^[:space:]].*)$ ]]; then
          value="${BASH_REMATCH[1]}"
          value="${value%"${value##*[![:space:]]}"}"
          if [[ "${value}" =~ ^\"(.*)\"$ ]]; then value="${BASH_REMATCH[1]}"; fi
          if [ -z "${value}" ]; then attribution_clear; return 1; fi
          add_author_tokens "${value}" "${why}"
          ATTR_AUTHOR_LINES="${ATTR_AUTHOR_LINES} ${line_no}"
          authors=$((authors + 1))
          i=$((i + 1))
          continue
        fi
        attribution_clear
        return 1
        ;;
    esac
  done

  if [ "${state}" = "need_author" ] && [ "${authors}" -ge 1 ]; then
    entries=$((entries + 1))
    state="need_source"
  fi
  if [ "${state}" != "need_source" ] || [ "${entries}" -lt 1 ]; then
    attribution_clear
    return 1
  fi
  return 0
}

is_draft_path() {
  local base dir
  base="$(basename "$1")"
  dir="$(basename "$(dirname "$1")")"
  # The basename in any other directory is not the in-tree draft.
  [[ "${dir}" == "docs" && "${base}" == draft-wilder-scitt-physical-site-engage-receipt-*.md ]]
}

is_attribution_path() {
  [ "$1" = "ATTRIBUTION.md" ]
}

is_notice_path() {
  local base
  base="$(basename "$1")"
  case "${base}" in
    NOTICE|NOTICE.txt|NOTICE.md|THIRD-PARTY-NOTICES|THIRD-PARTY-NOTICES.txt|THIRD-PARTY-NOTICES.md)
      return 0 ;;
  esac
  return 1
}

is_fm_boundary() {
  [[ "$1" =~ ^---([[:space:]]|$) ]]
}

line_is_biblio_author() {
  [[ "$1" =~ ^[[:space:]]+[-[:space:]]*(author|ins|name):[[:space:]]+[^[:space:]].*$ ]]
}

is_copyright_line() {
  printf '%s' "$1" | grep -qiE 'copyright|\(c\)|©'
}

is_author_lineno() {
  case " ${ATTR_AUTHOR_LINES} " in
    *" $1 "*) return 0 ;;
  esac
  return 1
}

# Returns 0 when this one occurrence is exempt.
occurrence_exempt() {
  local prefix="$1" suffix="$2" class="$3" tok="$4"
  if [[ "${suffix}" =~ ^-[[:alnum:]] ]]; then
    if [[ "${prefix}" =~ (^|[^[:alnum:]])draft-$ ]]; then
      return 0
    fi
    if [[ "${prefix}" =~ (^|[^[:alnum:]])i-d\.$ ]]; then
      return 0
    fi
  fi
  case "${class}" in
    biblio) token_on_list "${tok}" "${REF_ALLOW}"; return $? ;;
    acks) token_on_list "${tok}" "${ACK_ALLOW}"; return $? ;;
    attr) token_on_list "${tok}" "${ATTR_ALLOW}"; return $? ;;
    notice) token_on_list "${tok}" "${NOTICE_ALLOW}"; return $? ;;
  esac
  return 1
}

# Returns 0 when every whole-token occurrence is exempt.
# Returns 1 when any occurrence is not exempt, or when none was found.
token_occurrences_exempt() {
  local line="$1" tok="$2" class="$3"
  local lower prefix suffix prev next
  local pos=0 found=0 n tlen end bounded
  lower="$(printf '%s' "${line}" | tr '[:upper:]' '[:lower:]')"
  n=${#lower}
  tlen=${#tok}
  [ "${n}" -ge "${tlen}" ] || return 1
  while [ "${pos}" -le $((n - tlen)) ]; do
    if [ "${lower:pos:tlen}" = "${tok}" ]; then
      prev=""
      next=""
      if [ "${pos}" -gt 0 ]; then prev="${lower:pos-1:1}"; fi
      end=$((pos + tlen))
      if [ "${end}" -lt "${n}" ]; then next="${lower:end:1}"; fi
      bounded=1
      if [ -n "${prev}" ] && [[ "${prev}" =~ [[:alnum:]] ]]; then bounded=0; fi
      if [ -n "${next}" ] && [[ "${next}" =~ [[:alnum:]] ]]; then bounded=0; fi
      if [ "${bounded}" -eq 1 ]; then
        found=$((found + 1))
        prefix="${lower:0:pos}"
        suffix="${lower:end}"
        if ! occurrence_exempt "${prefix}" "${suffix}" "${class}" "${tok}"; then
          return 1
        fi
      fi
    fi
    pos=$((pos + 1))
  done
  [ "${found}" -ge 1 ]
}

# Prints the first non-exempt denied token and returns 0 when one exists.
# Returns 1 when the line is clean. Does not apply exemptions inside
# scan_text; callers that want the raw matcher keep using scan_text.
line_violation() {
  local line="$1" class="$2" tok th denied seen h
  local -a hits=()
  while IFS= read -r tok; do
    [ "${#tok}" -lt 3 ] && continue
    th="$(hash_token "${tok}")"
    denied=1
    for d in "${DENIED_HASHES[@]}" ${EXTRA_HASHES:-}; do
      if [ "${th}" = "${d}" ]; then denied=0; break; fi
    done
    [ "${denied}" -eq 0 ] || continue
    seen=1
    if [ "${#hits[@]}" -gt 0 ]; then
      for h in "${hits[@]}"; do
        [ "${h}" = "${tok}" ] && seen=0
      done
    fi
    [ "${seen}" -eq 1 ] && hits+=("${tok}")
  done < <(printf '%s' "${line}" | tokenise)

  [ "${#hits[@]}" -gt 0 ] || return 1
  for tok in "${hits[@]}"; do
    if ! token_occurrences_exempt "${line}" "${tok}" "${class}"; then
      printf '%s' "${tok}"
      return 0
    fi
  done
  return 1
}

heading_title() {
  local title="$1"
  title="${title%%\{*}"
  title="${title%"${title##*[![:space:]]}"}"
  printf '%s' "${title}"
}

heading_mode() {
  local title="$1"
  # A References heading is not a bibliographic author field. Names in a
  # draft pass only in author, ins, or name fields under top-level YAML
  # normative: or informative:. A generated References section, if one is
  # ever recognized, may be recognized only after a "--- back" divider,
  # and the test for that recognition must say so.
  case "${title}" in
    "Acknowledgments"|"Acknowledgements"|"Contributors")
      printf '%s' "acks" ;;
    *) printf '%s' "" ;;
  esac
}

# Scan one file that is not a draft, attribution list, or notice.
scan_plain_file() {
  local file="$1" violations=0 lineno=0 line hit
  while IFS= read -r line || [ -n "${line}" ]; do
    lineno=$((lineno + 1))
    if hit="$(line_violation "${line}" "plain")"; then
      echo "DENIED  ${file}:${lineno}: token '${hit}'"
      violations=$((violations + 1))
    fi
  done < "${file}"
  [ "${violations}" -eq 0 ]
}

scan_draft_file() {
  local file="$1" violations=0 lineno=0 line hit
  local fm_end=0 n=0 section="" mode="" mode_level=0
  local class hashes title level hmode first
  first=""
  IFS= read -r first < "${file}" || true
  if is_fm_boundary "${first}"; then
    n=0
    while IFS= read -r line || [ -n "${line}" ]; do
      n=$((n + 1))
      if [ "${n}" -gt 1 ] && is_fm_boundary "${line}"; then
        fm_end=${n}
        break
      fi
    done < "${file}"
  fi

  lineno=0
  while IFS= read -r line || [ -n "${line}" ]; do
    lineno=$((lineno + 1))
    class="plain"
    if [ "${fm_end}" -gt 1 ] && [ "${lineno}" -gt 1 ] && [ "${lineno}" -lt "${fm_end}" ]; then
      if [[ "${line}" =~ ^([A-Za-z_][A-Za-z0-9_]*): ]]; then
        section="${BASH_REMATCH[1]}"
      fi
      if [ "${section}" = "normative" ] || [ "${section}" = "informative" ]; then
        if line_is_biblio_author "${line}"; then
          class="biblio"
        fi
      fi
    else
      if [[ "${line}" =~ ^(#{1,6})[[:space:]]+(.*)$ ]]; then
        hashes="${BASH_REMATCH[1]}"
        title="$(heading_title "${BASH_REMATCH[2]}")"
        level=${#hashes}
        hmode="$(heading_mode "${title}")"
        if [ -n "${hmode}" ]; then
          mode="${hmode}"
          mode_level=${level}
        elif [ -n "${mode}" ] && [ "${level}" -le "${mode_level}" ]; then
          mode=""
        fi
      fi
      if [ "${mode}" = "acks" ]; then
        class="acks"
      fi
    fi
    if hit="$(line_violation "${line}" "${class}")"; then
      echo "DENIED  ${file}:${lineno}: token '${hit}'"
      violations=$((violations + 1))
    fi
  done < "${file}"
  [ "${violations}" -eq 0 ]
}

scan_attribution_lines() {
  local file="$1" violations=0 lineno=0 line hit class
  while IFS= read -r line || [ -n "${line}" ]; do
    lineno=$((lineno + 1))
    class="plain"
    if is_author_lineno "${lineno}"; then
      class="attr"
    fi
    if hit="$(line_violation "${line}" "${class}")"; then
      echo "DENIED  ${file}:${lineno}: token '${hit}'"
      violations=$((violations + 1))
    fi
  done < "${file}"
  [ "${violations}" -eq 0 ]
}

scan_notice_file() {
  local file="$1" violations=0 lineno=0 line hit class
  while IFS= read -r line || [ -n "${line}" ]; do
    lineno=$((lineno + 1))
    class="plain"
    if is_copyright_line "${line}"; then
      class="notice"
    fi
    if hit="$(line_violation "${line}" "${class}")"; then
      echo "DENIED  ${file}:${lineno}: token '${hit}'"
      violations=$((violations + 1))
    fi
  done < "${file}"
  [ "${violations}" -eq 0 ]
}

scan_one() {
  local file="$1"
  if is_draft_path "${file}"; then
    scan_draft_file "${file}"
    return $?
  fi
  if is_attribution_path "${file}"; then
    scan_attribution_lines "${file}"
    return $?
  fi
  if is_notice_path "${file}"; then
    scan_notice_file "${file}"
    return $?
  fi
  scan_plain_file "${file}"
}

# Title and body. An empty body is not an error. Only document-identifier
# occurrences are exempt; an allowlisted personal name still fails here.
scan_pr_text() {
  local title="$1" body="$2" violations=0 hit line
  if hit="$(line_violation "${title}" "plain")"; then
    echo "DENIED  pull-request title: token '${hit}'"
    violations=$((violations + 1))
  fi
  while IFS= read -r line || [ -n "${line}" ]; do
    if hit="$(line_violation "${line}" "plain")"; then
      echo "DENIED  pull-request body: token '${hit}'"
      violations=$((violations + 1))
    fi
  done <<< "${body}"
  if [ -z "${title}" ] && [ -z "${body}" ]; then
    echo "Scanned pull-request text (empty title and body)."
  else
    echo "Scanned pull-request title and body."
  fi
  [ "${violations}" -eq 0 ]
}

# -------------------------------------------------------------------
# Self-test — runs before any scan in CI.
# -------------------------------------------------------------------
write_test_attr() {
  local dest="$1" why="$2" author="$3"
  local source="${4:-draft-example-document-00}"
  local url="${5:-https://example.com/draft-example-document-00}"
  {
    printf '%s\n' "# Attribution" ""
    printf '%s\n' '```attribution'
    printf '%s\n' "- source: ${source}"
    printf '%s\n' '  version: "00"'
    printf '%s\n' "  date: 2026-01-01"
    printf '%s\n' "  url: ${url}"
    printf '%s\n' "  why: ${why}"
    printf '%s\n' "  authors_as_published:"
    printf '%s\n' "    - ${author}"
    printf '%s\n' '```'
  } > "${dest}"
}

self_test() {
  local failures=0 got

  # 1. A known-positive MUST match. This is the check whose absence let
  #    a broken audit report a clean result.
  EXTRA_HASHES="${TEST_HASH}"
  if ! got="$(scan_text 'a line mentioning zzSentinelToken in passing')"; then
    echo "SELF-TEST FAIL: known-positive token was not caught"
    failures=$((failures + 1))
  elif [ "${got}" != "zzsentineltoken" ]; then
    echo "SELF-TEST FAIL: caught '${got}', expected 'zzsentineltoken'"
    failures=$((failures + 1))
  fi

  # 2. Punctuation and possessives must not hide a token.
  for variant in '(zzSentinelToken)' "zzSentinelToken's" 'zzsentineltoken.ai' '[zzSentinelToken],'; do
    if ! scan_text "reviewed by ${variant} on Tuesday" >/dev/null; then
      echo "SELF-TEST FAIL: variant '${variant}' evaded the matcher"
      failures=$((failures + 1))
    fi
  done
  EXTRA_HASHES=""

  # 3. A known-clean line must NOT match, or the guard is useless noise.
  if got="$(scan_text 'Rob Wilder wrote the engagement receipt profile')"; then
    echo "SELF-TEST FAIL: clean line matched on '${got}'"
    failures=$((failures + 1))
  fi

  # 4. An empty commit range must FAIL, not pass vacuously.
  if scan_commits 'refs/__nonexistent__' >/dev/null 2>&1; then
    echo "SELF-TEST FAIL: an empty commit range reported success"
    failures=$((failures + 1))
  fi

  # 5. The denied list must be non-empty and free of collisions.
  if [ "${#DENIED_HASHES[@]}" -eq 0 ]; then
    echo "SELF-TEST FAIL: denied list is empty"
    failures=$((failures + 1))
  fi
  if [ "$(printf '%s\n' "${DENIED_HASHES[@]}" | sort -u | wc -l)" -ne "${#DENIED_HASHES[@]}" ]; then
    echo "SELF-TEST FAIL: duplicate entries in the denied list"
    failures=$((failures + 1))
  fi

  # P4. Exemptions must not weaken the raw matcher.
  EXTRA_HASHES="${TEST_HASH}"
  REF_ALLOW="zzsentineltoken"
  if ! scan_text 'zzSentinelToken' >/dev/null; then
    echo "SELF-TEST FAIL: P4 scan_text ignored a known-positive while an allowlist was set"
    failures=$((failures + 1))
  fi
  attribution_clear

  local tmp draft attr grepo flag n9
  tmp="$(mktemp -d)"
  mkdir -p "${tmp}/docs"
  draft="${tmp}/docs/draft-wilder-scitt-physical-site-engage-receipt-99.md"
  attr="${tmp}/ATTRIBUTION.md"

  # P1. Sentinel only in authors-as-published.
  write_test_attr "${attr}" "informative reference" "zzSentinelToken"
  if ! load_attribution "${attr}"; then
    echo "SELF-TEST FAIL: P1 attribution did not parse"
    failures=$((failures + 1))
  elif ! scan_attribution_lines "${attr}" >/dev/null; then
    echo "SELF-TEST FAIL: P1 authors-as-published field was denied"
    failures=$((failures + 1))
  fi

  # P2. Bibliographic ins/name field, token on the allowlist.
  cat > "${draft}" << 'EOF'
---
title: Temporary
informative:
  I-D.example:
    title: Temporary title
    author:
      - ins: zzSentinelToken
        org: Example Org
    date: 2026-01-01
---

# Introduction

Clean line.
EOF
  if ! load_attribution "${attr}"; then
    echo "SELF-TEST FAIL: P2 attribution did not parse"
    failures=$((failures + 1))
  elif ! is_draft_path "${draft}"; then
    echo "SELF-TEST FAIL: P2 draft path was not recognised"
    failures=$((failures + 1))
  elif ! scan_draft_file "${draft}" >/dev/null; then
    echo "SELF-TEST FAIL: P2 bibliographic author field was denied"
    failures=$((failures + 1))
  fi

  # P3. Document identifiers in draft body, with an empty allowlist.
  cat > "${draft}" << 'EOF'
---
title: Temporary
informative:
  I-D.example:
    title: Temporary title
---

# Introduction

See {{I-D.zzsentineltoken-scitt-example}} and draft-zzsentineltoken-example-00.
EOF
  attribution_clear
  if ! scan_draft_file "${draft}" >/dev/null; then
    echo "SELF-TEST FAIL: P3 document identifier was denied"
    failures=$((failures + 1))
  fi

  # N1. Code and comments.
  printf '%s\n' "// reviewed by zzSentinelToken" > "${tmp}/n1.rs"
  printf '%s\n' "# reviewed by zzSentinelToken" > "${tmp}/n1.sh"
  if scan_plain_file "${tmp}/n1.rs" >/dev/null; then
    echo "SELF-TEST FAIL: N1 rust file was not denied"
    failures=$((failures + 1))
  fi
  if scan_plain_file "${tmp}/n1.sh" >/dev/null; then
    echo "SELF-TEST FAIL: N1 shell file was not denied"
    failures=$((failures + 1))
  fi

  # N2. Commit message, in a temporary repository. P3 form passes.
  grepo="$(mktemp -d)"
  git -C "${grepo}" init -q
  printf '%s\n' "clean" > "${grepo}/README"
  git -C "${grepo}" add README
  if ! git -C "${grepo}" -c user.name='Cursor Agent' -c user.email='cursoragent@cursor.com' -c commit.gpgsign=false commit -q -m "reviewed by zzSentinelToken"; then
    echo "SELF-TEST FAIL: N2 could not create a temporary commit"
    failures=$((failures + 1))
  else
    SCAN_GIT_DIR="${grepo}"
    if scan_commits HEAD >/dev/null 2>&1; then
      echo "SELF-TEST FAIL: N2 commit message was not denied"
      failures=$((failures + 1))
    fi
    unset SCAN_GIT_DIR
  fi
  rm -rf "${grepo}"

  grepo="$(mktemp -d)"
  git -C "${grepo}" init -q
  printf '%s\n' "clean" > "${grepo}/README"
  git -C "${grepo}" add README
  if ! git -C "${grepo}" -c user.name='Cursor Agent' -c user.email='cursoragent@cursor.com' -c commit.gpgsign=false commit -q -m "cite draft-zzsentineltoken-example-00"; then
    echo "SELF-TEST FAIL: P3 could not create a temporary commit"
    failures=$((failures + 1))
  else
    SCAN_GIT_DIR="${grepo}"
    if ! scan_commits HEAD >/dev/null 2>&1; then
      echo "SELF-TEST FAIL: P3 commit-message document identifier was denied"
      failures=$((failures + 1))
    fi
    unset SCAN_GIT_DIR
  fi
  rm -rf "${grepo}"

  # N3. Pull-request title and body. Empty body is not an error.
  if scan_pr_text "reviewed by zzSentinelToken" "body" >/dev/null; then
    echo "SELF-TEST FAIL: N3 pull-request title was not denied"
    failures=$((failures + 1))
  fi
  if scan_pr_text "docs: narrow the exception" "reviewed by zzSentinelToken" >/dev/null; then
    echo "SELF-TEST FAIL: N3 pull-request body was not denied"
    failures=$((failures + 1))
  fi
  if ! scan_pr_text "docs: narrow the exception" "" >/dev/null; then
    echo "SELF-TEST FAIL: N3 empty pull-request body was an error"
    failures=$((failures + 1))
  fi
  if ! scan_pr_text "cite {{I-D.zzsentineltoken-scitt-example}}" "" >/dev/null; then
    echo "SELF-TEST FAIL: P3 pull-request document identifier was denied"
    failures=$((failures + 1))
  fi

  # N4. Draft prose, including prose beside an identifier.
  cat > "${draft}" << 'EOF'
---
title: Temporary
informative:
  I-D.example:
    title: Temporary title
---

# Introduction

reviewed by zzSentinelToken
EOF
  write_test_attr "${attr}" "informative reference" "zzSentinelToken"
  if ! load_attribution "${attr}"; then
    echo "SELF-TEST FAIL: N4 attribution did not parse"
    failures=$((failures + 1))
  elif scan_draft_file "${draft}" >/dev/null; then
    echo "SELF-TEST FAIL: N4 draft prose was not denied"
    failures=$((failures + 1))
  fi
  printf '%s\n' "reviewed by zzSentinelToken via draft-zzsentineltoken-example-00" > "${tmp}/mixed.txt"
  if scan_plain_file "${tmp}/mixed.txt" >/dev/null; then
    echo "SELF-TEST FAIL: N4 prose beside a document identifier was not denied"
    failures=$((failures + 1))
  fi

  # N5. Acknowledgments without an approved-acknowledgment row.
  cat > "${draft}" << 'EOF'
---
title: Temporary
informative:
  I-D.example:
    title: Temporary title
---

# Acknowledgments

Thanks zzSentinelToken for the review.
EOF
  if scan_draft_file "${draft}" >/dev/null; then
    echo "SELF-TEST FAIL: N5 acknowledgment without an approved row was not denied"
    failures=$((failures + 1))
  fi
  write_test_attr "${attr}" "approved acknowledgment" "zzSentinelToken"
  if ! load_attribution "${attr}"; then
    echo "SELF-TEST FAIL: approved-acknowledgment fixture did not parse"
    failures=$((failures + 1))
  elif ! scan_draft_file "${draft}" >/dev/null; then
    echo "SELF-TEST FAIL: approved-acknowledgment row did not allow the Acknowledgments section"
    failures=$((failures + 1))
  fi

  # N6. YAML fields that are not bibliographic author fields.
  write_test_attr "${attr}" "informative reference" "zzSentinelToken"
  if ! load_attribution "${attr}"; then
    echo "SELF-TEST FAIL: N6 attribution did not parse"
    failures=$((failures + 1))
  fi
  cat > "${draft}" << 'EOF'
---
title: Temporary
informative:
  I-D.example:
    title: zzSentinelToken
---
EOF
  if scan_draft_file "${draft}" >/dev/null; then
    echo "SELF-TEST FAIL: N6 title field was not denied"
    failures=$((failures + 1))
  fi
  cat > "${draft}" << 'EOF'
---
author:
  - name: zzSentinelToken
informative:
  I-D.example:
    title: Temporary title
---
EOF
  if scan_draft_file "${draft}" >/dev/null; then
    echo "SELF-TEST FAIL: N6 top-level author block was not denied"
    failures=$((failures + 1))
  fi
  cat > "${draft}" << 'EOF'
---
informative:
  I-D.example:
    author:
      - org: zzSentinelToken
---
EOF
  if scan_draft_file "${draft}" >/dev/null; then
    echo "SELF-TEST FAIL: N6 org field was not denied"
    failures=$((failures + 1))
  fi

  # N7. Allowed section, token not on the allowlist.
  write_test_attr "${attr}" "informative reference" "Example Person"
  if ! load_attribution "${attr}"; then
    echo "SELF-TEST FAIL: N7 attribution did not parse"
    failures=$((failures + 1))
  fi
  cat > "${draft}" << 'EOF'
---
informative:
  I-D.example:
    author:
      - name: zzSentinelToken
---
EOF
  if scan_draft_file "${draft}" >/dev/null; then
    echo "SELF-TEST FAIL: N7 bibliographic field off the allowlist was not denied"
    failures=$((failures + 1))
  fi
  write_test_attr "${attr}" "informative reference" "Example Person" "draft-example-document-00" "https://example.com/zzSentinelToken"
  if ! load_attribution "${attr}"; then
    echo "SELF-TEST FAIL: N7 attribution url fixture did not parse"
    failures=$((failures + 1))
  elif scan_attribution_lines "${attr}" >/dev/null; then
    echo "SELF-TEST FAIL: N7 token outside authors-as-published was not denied"
    failures=$((failures + 1))
  fi
  printf '%s\n' "Copyright (c) zzSentinelToken" > "${tmp}/NOTICE"
  if scan_one "${tmp}/NOTICE" >/dev/null; then
    echo "SELF-TEST FAIL: N7 notice line was allowed without a license-notice row"
    failures=$((failures + 1))
  fi
  write_test_attr "${attr}" "license notice" "zzSentinelToken"
  if ! load_attribution "${attr}"; then
    echo "SELF-TEST FAIL: license-notice fixture did not parse"
    failures=$((failures + 1))
  elif ! scan_one "${tmp}/NOTICE" >/dev/null; then
    echo "SELF-TEST FAIL: license-notice row did not allow a copyright line"
    failures=$((failures + 1))
  fi
  # A References heading is not an exempt section, even when the token
  # is on the informative-reference allowlist. This used to expect a pass
  # and that expectation was the spoof.
  write_test_attr "${attr}" "informative reference" "zzSentinelToken"
  if ! load_attribution "${attr}"; then
    echo "SELF-TEST FAIL: References heading fixture did not parse"
    failures=$((failures + 1))
  fi
  cat > "${draft}" << 'EOF'
---
title: Temporary
---

# References

reviewed by zzSentinelToken
EOF
  if scan_draft_file "${draft}" >/dev/null; then
    echo "SELF-TEST FAIL: References heading exempted prose"
    failures=$((failures + 1))
  fi
  local spoof
  spoof="${tmp}/crates/pask-wire/draft-wilder-scitt-physical-site-engage-receipt-00.md"
  mkdir -p "$(dirname "${spoof}")"
  cat > "${spoof}" << 'EOF'
---
informative:
  I-D.example:
    author:
      - ins: zzSentinelToken
---
EOF
  if is_draft_path "${spoof}"; then
    echo "SELF-TEST FAIL: draft basename outside docs/ was recognised"
    failures=$((failures + 1))
  elif scan_one "${spoof}" >/dev/null; then
    echo "SELF-TEST FAIL: bibliographic ins field outside docs/ was not denied"
    failures=$((failures + 1))
  fi
  mkdir -p "${tmp}/nested"
  write_test_attr "${tmp}/nested/ATTRIBUTION.md" "informative reference" "zzSentinelToken"
  if ! load_attribution "${tmp}/nested/ATTRIBUTION.md"; then
    echo "SELF-TEST FAIL: nested attribution fixture did not parse"
    failures=$((failures + 1))
  elif scan_one "${tmp}/nested/ATTRIBUTION.md" >/dev/null; then
    echo "SELF-TEST FAIL: N7 a nested attribution path was exempted"
    failures=$((failures + 1))
  fi
  if is_attribution_path "docs/ATTRIBUTION.md"; then
    echo "SELF-TEST FAIL: docs/ATTRIBUTION.md was treated as the root allowlist"
    failures=$((failures + 1))
  fi
  if ! is_attribution_path "ATTRIBUTION.md"; then
    echo "SELF-TEST FAIL: root ATTRIBUTION.md was not recognised"
    failures=$((failures + 1))
  fi

  # N8. Malformed attribution and an unclosed reference block do not exempt.
  {
    printf '%s\n' '```attribution'
    printf '%s\n' "- source: draft-example-document-00"
    printf '%s\n' '  version: "00"'
    printf '%s\n' "  date: 2026-01-01"
    printf '%s\n' "  url: https://example.com/draft-example-document-00"
    printf '%s\n' "  authors_as_published:"
    printf '%s\n' "    - zzSentinelToken"
    printf '%s\n' '```'
  } > "${attr}"
  if load_attribution "${attr}"; then
    echo "SELF-TEST FAIL: N8 malformed attribution parsed"
    failures=$((failures + 1))
  fi
  cat > "${draft}" << 'EOF'
---
informative:
  I-D.example:
    author:
      - name: zzSentinelToken
---
EOF
  if scan_draft_file "${draft}" >/dev/null; then
    echo "SELF-TEST FAIL: N8 malformed attribution exempted a bibliographic token"
    failures=$((failures + 1))
  fi
  write_test_attr "${attr}" "informative reference" "zzSentinelToken"
  if ! load_attribution "${attr}"; then
    echo "SELF-TEST FAIL: N8 setup attribution did not parse"
    failures=$((failures + 1))
  fi
  cat > "${draft}" << 'EOF'
---
informative:
  I-D.example:
    author:
      - name: zzSentinelToken
# Introduction
EOF
  if scan_draft_file "${draft}" >/dev/null; then
    echo "SELF-TEST FAIL: N8 unclosed reference block exempted a token"
    failures=$((failures + 1))
  fi

  # N9. No public flag skips a path, and a draft path is not skipped whole.
  for flag in --skip --skip-path --exclude --ignore --ignore-path; do
    bash "${SCRIPT_PATH}" "${flag}" >/dev/null 2>&1
    n9=$?
    if [ "${n9}" -eq 0 ]; then
      echo "SELF-TEST FAIL: N9 flag ${flag} reported success"
      failures=$((failures + 1))
    elif [ "${n9}" -ne 2 ]; then
      echo "SELF-TEST FAIL: N9 flag ${flag} exited ${n9}, expected 2"
      failures=$((failures + 1))
    fi
  done
  cat > "${draft}" << 'EOF'
---
title: Temporary
---

# Introduction

reviewed by zzSentinelToken
EOF
  if scan_one "${draft}" >/dev/null; then
    echo "SELF-TEST FAIL: N9 an allowed draft path was skipped"
    failures=$((failures + 1))
  fi

  if [ -f ATTRIBUTION.md ]; then
    if ! load_attribution ATTRIBUTION.md; then
      echo "SELF-TEST FAIL: ATTRIBUTION.md in the worktree is unparseable"
      failures=$((failures + 1))
    fi
  fi

  rm -rf "${tmp}"
  EXTRA_HASHES=""
  unset SCAN_GIT_DIR
  attribution_clear

  if [ "${failures}" -eq 0 ]; then
    echo "name_guard.sh v${VERSION} self-test: PASS"
    return 0
  fi
  echo "name_guard.sh v${VERSION} self-test: FAIL (${failures})"
  return 1
}

scan_files() {
  local violations=0 scanned=0 file
  if [ -f ATTRIBUTION.md ]; then
    if ! load_attribution ATTRIBUTION.md; then
      echo "MALFORMED  ATTRIBUTION.md: attribution block cannot be parsed"
      violations=$((violations + 1))
    fi
  else
    attribution_clear
  fi
  while IFS= read -r file; do
    [ -f "${file}" ] || continue
    # This script necessarily discusses the incident; its own prose is
    # scanned like anything else. A matching path is not a skip.
    scanned=$((scanned + 1))
    if ! scan_one "${file}"; then
      violations=$((violations + 1))
    fi
  done < <(git ls-files | sort -u)
  echo "Scanned ${scanned} tracked files."
  [ "${violations}" -eq 0 ]
}

scan_commits() {
  local violations=0 count=0 sha msg who hit ok line
  local -a range=( "$@" )
  local -a gitcmd=(git)
  if [ -n "${SCAN_GIT_DIR:-}" ]; then
    gitcmd=(git -C "${SCAN_GIT_DIR}")
  fi
  for sha in $("${gitcmd[@]}" rev-list "${range[@]}" 2>/dev/null); do
    count=$((count + 1))
    msg="$("${gitcmd[@]}" log -1 --format='%B' "${sha}")"
    while IFS= read -r line || [ -n "${line}" ]; do
      if hit="$(line_violation "${line}" "plain")"; then
        echo "DENIED  commit ${sha:0:12} message: token '${hit}'"
        violations=$((violations + 1))
      fi
    done <<< "${msg}"
    while IFS= read -r who; do
      [ -z "${who}" ] && continue
      ok=1
      for a in "${ALLOWED_IDENTITIES[@]}"; do
        [ "${who}" = "${a}" ] && ok=0
      done
      if [ "${ok}" -ne 0 ]; then
        echo "IDENTITY  commit ${sha:0:12}: '${who}' is not an allowed public identity"
        violations=$((violations + 1))
      fi
    done < <("${gitcmd[@]}" log -1 --format='%an%n%cn' "${sha}")
  done
  echo "Scanned ${count} commits in range '${range[*]}'."
  # An empty range is a FAILURE, never a pass. A scan that examined
  # nothing and reported success is precisely how the 2026-08-11
  # exposure survived its first audit, and how the first version of
  # this function reported PASS on the very commit it was written to
  # catch. Silence is not evidence.
  if [ "${count}" -eq 0 ]; then
    echo "EMPTY   range '${range[*]}' matched no commits — refusing to report PASS."
    return 1
  fi
  [ "${violations}" -eq 0 ]
}

# -------------------------------------------------------------------
mode="${1:---all}"
rc=0

case "${mode}" in
  --self-test) self_test; exit $? ;;
  --files)
    echo "name_guard.sh v${VERSION} — tracked files"; echo
    self_test || exit 1; echo
    scan_files || rc=1 ;;
  --commits)
    shift
    [ "$#" -ge 1 ] || { echo "usage: name_guard.sh --commits <rev-range...>" >&2; exit 2; }
    echo "name_guard.sh v${VERSION} — commit range $*"; echo
    self_test || exit 1; echo
    scan_commits "$@" || rc=1 ;;
  --pull-request)
    echo "name_guard.sh v${VERSION} — pull-request text"; echo
    self_test || exit 1; echo
    scan_pr_text "${PR_TITLE:-}" "${PR_BODY:-}" || rc=1 ;;
  --all)
    echo "name_guard.sh v${VERSION} — files and full history"; echo
    self_test || exit 1; echo
    scan_files  || rc=1
    scan_commits --all || rc=1 ;;
  *) echo "usage: name_guard.sh [--self-test|--files|--commits <range>|--pull-request|--all]" >&2; exit 2 ;;
esac

echo
if [ "${rc}" -eq 0 ]; then echo "PASS"; else
  echo "FAIL — the Public Name Rule is violated above."
  echo "Fix the text. Do not widen the IETF attribution exception."
fi
exit "${rc}"
