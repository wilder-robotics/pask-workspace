#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# ===================================================================
# check_current_draft.py - the one reader of docs/current-draft.json.
#
# docs/current-draft.json is the sole selection of the active profile
# document. This reader is what scripts/revision_guard.sh, the draft CI
# job and tools/proposed07/draft02_checks.py consume. The two Rust
# document tests carry their own reader of the same file
# (crates/pask-wire-cli/tests/common/draft_source.rs) with the same rules.
#
# This file is Apache-2.0 on purpose: an Apache-2.0 tool imports it, and
# a permissive file must not depend on a copyleft one.
#
# What is checked, in this order, before any document content is read
#
#   1. docs/ and docs/current-draft.json are real entries, not links.
#   2. The manifest is ASCII, ends in exactly one LF, parses as JSON with
#      no duplicate member, and is byte-identical to its own canonical
#      form (members sorted, no insignificant whitespace). A manifest that
#      does not round-trip is refused, so a duplicate member or an
#      alternate spelling cannot be lost during parsing.
#   3. Closed member sets: {active, historical, posted} at the top;
#      {bytes, path, sha256} for a source; {bytes, revision, sha256, url}
#      for the posted text.
#   4. Counts are non-negative JSON integers (a Boolean or a fraction is
#      not a count). Hashes are 64 lowercase hexadecimal digits.
#   5. Paths are the two exact repository-relative paths below. An
#      absolute path, a path that traverses, and any other spelling are
#      refused before the comparison is made, and say so.
#   6. Inventory: the entries of docs/ whose name starts with `draft-`
#      are exactly the declared active and historical sources. There is
#      no fallback and no newest-file rule. An undeclared draft fails.
#   7. Each declared source is a regular file, not a link, with the
#      declared size and SHA-256.
#
# The posted-text size and hash are recorded values. This reader checks
# their type and shape. It does not fetch the posted text.
#
# Exit codes
#   0  the selection is valid
#   1  the selection is absent, malformed or does not match the tree
#   2  usage error
#
# Usage
#   python3 scripts/check_current_draft.py
#   python3 scripts/check_current_draft.py --print-active-path
#   python3 scripts/check_current_draft.py --root <tree>
# ===================================================================
import argparse
import hashlib
import json
import os
import re
import stat
import sys

MANIFEST = 'docs/current-draft.json'
DOCS = 'docs'
ACTIVE_PATH = 'docs/draft-wilder-scitt-physical-site-engage-receipt-07.md'
HISTORICAL_PATH = 'docs/draft-wilder-scitt-physical-site-engage-receipt-05.md'
POSTED_REVISION = '07'
POSTED_URL = ('https://www.ietf.org/archive/id/'
              'draft-wilder-scitt-physical-site-engage-receipt-07.txt')

TOP_KEYS = ('active', 'historical', 'posted')
SOURCE_KEYS = ('bytes', 'path', 'sha256')
POSTED_KEYS = ('bytes', 'revision', 'sha256', 'url')
HEX64 = re.compile(r'[0-9a-f]{64}')
DEFAULT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class SelectionError(Exception):
    """The active-draft selection is absent, malformed or contradicted."""


def _fail(detail):
    raise SelectionError(detail)


def _reject_duplicates(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            _fail('manifest: duplicate member ' + repr(key))
        seen[key] = value
    return seen


def _reject_fraction(token):
    _fail('manifest: ' + token + ' is not a JSON integer')


def _closed_object(value, keys, where):
    if type(value) is not dict:
        _fail(where + ': expected an object')
    if tuple(sorted(value)) != keys:
        _fail(where + ': members must be exactly ' + ', '.join(keys)
              + '; found ' + ', '.join(sorted(value)))
    return value


def _count(value, where):
    # bool is a subclass of int in Python. It is not a count.
    if type(value) is not int or value < 0:
        _fail(where + ': expected a non-negative JSON integer')
    return value


def _hash(value, where):
    if type(value) is not str or not HEX64.fullmatch(value):
        _fail(where + ': expected 64 lowercase hexadecimal digits')
    return value


def _path(value, expected, where):
    if type(value) is not str:
        _fail(where + ': expected a string')
    if value.startswith('/') or value.startswith('\\') or re.match(r'[A-Za-z]:', value):
        _fail(where + ': absolute path refused: ' + repr(value))
    if '\\' in value or any(part in ('', '.', '..') for part in value.split('/')):
        _fail(where + ': traversing or unnormalized path refused: ' + repr(value))
    if value != expected:
        _fail(where + ': expected exactly ' + expected + ', found ' + repr(value))
    return value


def _source(value, expected_path, where):
    value = _closed_object(value, SOURCE_KEYS, where)
    return {'bytes': _count(value['bytes'], where + '.bytes'),
            'path': _path(value['path'], expected_path, where + '.path'),
            'sha256': _hash(value['sha256'], where + '.sha256')}


def canonical(manifest):
    """The one accepted serialization: sorted members, no spare bytes, one LF."""
    return json.dumps(manifest, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True) + '\n'


def parse_manifest(raw):
    """Validate manifest bytes. Returns the manifest as plain Python values."""
    try:
        text = raw.decode('ascii')
    except UnicodeDecodeError:
        _fail('manifest: not ASCII')
    if not text.endswith('\n') or text.endswith('\n\n'):
        _fail('manifest: must end in exactly one LF')
    try:
        value = json.loads(text, object_pairs_hook=_reject_duplicates,
                           parse_float=_reject_fraction,
                           parse_constant=_reject_fraction)
    except ValueError as error:
        _fail('manifest: not valid JSON: ' + str(error))
    top = _closed_object(value, TOP_KEYS, 'manifest')
    active = _source(top['active'], ACTIVE_PATH, 'active')
    if type(top['historical']) is not list or len(top['historical']) != 1:
        _fail('historical: expected an array of exactly one source')
    historical = _source(top['historical'][0], HISTORICAL_PATH, 'historical[0]')
    posted = _closed_object(top['posted'], POSTED_KEYS, 'posted')
    if type(posted['revision']) is not str or posted['revision'] != POSTED_REVISION:
        _fail('posted.revision: expected exactly "' + POSTED_REVISION + '"')
    if not ACTIVE_PATH.endswith('-' + posted['revision'] + '.md'):
        _fail('posted.revision: does not name the active source revision')
    if type(posted['url']) is not str or posted['url'] != POSTED_URL:
        _fail('posted.url: expected exactly ' + POSTED_URL)
    manifest = {
        'active': active,
        'historical': [historical],
        'posted': {'bytes': _count(posted['bytes'], 'posted.bytes'),
                   'revision': posted['revision'],
                   'sha256': _hash(posted['sha256'], 'posted.sha256'),
                   'url': posted['url']},
    }
    if canonical(manifest) != text:
        _fail('manifest: not in canonical form (sorted members, no '
              'insignificant whitespace, one trailing LF)')
    return manifest


def _regular_file(root, relative, where):
    full = os.path.join(root, *relative.split('/'))
    try:
        info = os.lstat(full)
    except OSError:
        _fail(where + ': ' + relative + ' is absent')
    if stat.S_ISLNK(info.st_mode):
        _fail(where + ': ' + relative + ' is a symbolic link')
    if not stat.S_ISREG(info.st_mode):
        _fail(where + ': ' + relative + ' is not a regular file')
    with open(full, 'rb') as handle:
        return handle.read()


def _verified_source(root, source, where):
    data = _regular_file(root, source['path'], where)
    if len(data) != source['bytes']:
        _fail(where + ': ' + source['path'] + ' is ' + str(len(data))
              + ' bytes, manifest declares ' + str(source['bytes']))
    digest = hashlib.sha256(data).hexdigest()
    if digest != source['sha256']:
        _fail(where + ': ' + source['path'] + ' has SHA-256 ' + digest
              + ', manifest declares ' + source['sha256'])
    return data


def load(root=DEFAULT_ROOT):
    """Return the verified selection for the tree at `root`.

    Raises SelectionError before any document content is returned. The
    result carries the active source bytes that were hashed, so a caller
    checks exactly the bytes the manifest names.
    """
    docs = os.path.join(root, DOCS)
    try:
        info = os.lstat(docs)
    except OSError:
        _fail('docs: directory is absent')
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        _fail('docs: not a real directory')
    manifest = parse_manifest(_regular_file(root, MANIFEST, 'manifest'))
    declared = sorted(os.path.basename(path) for path in (ACTIVE_PATH, HISTORICAL_PATH))
    present = sorted(name for name in os.listdir(docs) if name.startswith('draft-'))
    if present != declared:
        undeclared = sorted(set(present) - set(declared))
        missing = sorted(set(declared) - set(present))
        _fail('inventory: docs/ must hold exactly the declared sources; '
              'undeclared: ' + (', '.join(undeclared) or 'none')
              + '; absent: ' + (', '.join(missing) or 'none'))
    active_bytes = _verified_source(root, manifest['active'], 'active')
    _verified_source(root, manifest['historical'][0], 'historical[0]')
    return {'manifest': manifest,
            'active_path': manifest['active']['path'],
            'active_bytes': active_bytes}


def main(argv=None):
    parser = argparse.ArgumentParser(description='Verify docs/current-draft.json.')
    parser.add_argument('--root', default=DEFAULT_ROOT,
                        help='tree to check (default: this checkout)')
    parser.add_argument('--print-active-path', action='store_true',
                        help='print only the verified active source path')
    args = parser.parse_args(argv)
    try:
        selection = load(args.root)
    except SelectionError as error:
        print('check_current_draft: FAIL: ' + str(error), file=sys.stderr)
        return 1
    manifest = selection['manifest']
    if args.print_active_path:
        print(selection['active_path'])
        return 0
    print('check_current_draft: ' + MANIFEST + ' is canonical')
    for label, source in (('active', manifest['active']),
                          ('historical', manifest['historical'][0])):
        print('  ' + label + ': ' + source['path'] + ' ' + str(source['bytes'])
              + ' bytes sha256:' + source['sha256'] + ' verified')
    posted = manifest['posted']
    print('  posted: revision ' + posted['revision'] + ' ' + str(posted['bytes'])
          + ' bytes sha256:' + posted['sha256'] + ' recorded, not fetched')
    print('RESULT: PASS')
    return 0


if __name__ == '__main__':
    sys.exit(main())
