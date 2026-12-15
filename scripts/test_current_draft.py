#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# ===================================================================
# test_current_draft.py - self-tests for scripts/check_current_draft.py
# and for the way scripts/revision_guard.sh consumes it.
#
# Every negative case names the refusal it expects. A case that fails
# for some other reason is reported as a failure of this self-test, so a
# check that has stopped working cannot hide behind a different one.
#
# Semantic cases re-serialize the altered manifest canonically. Only the
# serialization cases leave it non-canonical. That keeps the canonical
# form check from standing in for a field check that has gone missing.
#
# Usage
#   python3 scripts/test_current_draft.py
# ===================================================================
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import check_current_draft as ccd  # noqa: E402

# The values this change was ordered to record. They are pinned here, in
# the self-test, and not in the reader: the manifest stays the one
# selection, and this test says what the committed manifest must hold.
PINNED = {
    'active': {'bytes': 234127, 'path': ccd.ACTIVE_PATH,
               'sha256': '0ad3f388d08a9ed1af583dc441728e0552786231e586794c871500543aaaf16c'},
    'historical': [{'bytes': 197557, 'path': ccd.HISTORICAL_PATH,
                    'sha256': 'b480ae330aa4c8e389babe6a8c63fd96703ae9687b1f283f364b2c5ed1195755'}],
    'posted': {'bytes': 292624, 'revision': '07',
               'sha256': 'f6b1bf64810c530832ebfa0fa490e452c4d6009c7b801084871aa70c0f592825',
               'url': 'https://www.ietf.org/archive/id/'
                      'draft-wilder-scitt-physical-site-engage-receipt-07.txt'},
}

ACTIVE_BODY = b'synthetic active source\n'
HISTORICAL_BODY = b'synthetic historical source\n'
RESULTS = []


def record(ok, name, detail):
    RESULTS.append(ok)
    print(('PASS ' if ok else 'FAIL ') + name + ': ' + detail)


def write(root, relative, data):
    full = os.path.join(root, *relative.split('/'))
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, 'wb') as handle:
        handle.write(data)


def good_manifest():
    return {
        'active': {'bytes': len(ACTIVE_BODY), 'path': ccd.ACTIVE_PATH,
                   'sha256': hashlib.sha256(ACTIVE_BODY).hexdigest()},
        'historical': [{'bytes': len(HISTORICAL_BODY), 'path': ccd.HISTORICAL_PATH,
                        'sha256': hashlib.sha256(HISTORICAL_BODY).hexdigest()}],
        'posted': dict(PINNED['posted']),
    }


def fixture(base, name):
    """A small tree that the reader accepts. Returns (root, manifest)."""
    root = os.path.join(base, name)
    write(root, ccd.ACTIVE_PATH, ACTIVE_BODY)
    write(root, ccd.HISTORICAL_PATH, HISTORICAL_BODY)
    manifest = good_manifest()
    write(root, ccd.MANIFEST, ccd.canonical(manifest).encode('ascii'))
    return root, manifest


def expect_refusal(name, root, fragment):
    try:
        ccd.load(root)
    except ccd.SelectionError as error:
        record(fragment in str(error), name,
               'refused: ' + str(error) if fragment in str(error)
               else 'refused for the wrong reason: ' + str(error)
                    + ' (wanted: ' + fragment + ')')
    else:
        record(False, name, 'accepted, expected refusal: ' + fragment)


def semantic(base, name, change, fragment):
    """Alter the manifest value, store it canonically, expect one refusal."""
    root, manifest = fixture(base, name)
    change(manifest)
    write(root, ccd.MANIFEST, ccd.canonical(manifest).encode('ascii'))
    expect_refusal(name, root, fragment)


def textual(base, name, change, fragment):
    """Alter the manifest bytes only, expect one refusal."""
    root, manifest = fixture(base, name)
    write(root, ccd.MANIFEST, change(ccd.canonical(manifest).encode('ascii')))
    expect_refusal(name, root, fragment)


def tree(base, name, change, fragment):
    """Alter the tree and leave the manifest alone, expect one refusal."""
    root, _ = fixture(base, name)
    change(root)
    expect_refusal(name, root, fragment)


def set_in(section, key, value):
    def change(manifest):
        target = manifest['historical'][0] if section == 'historical' else manifest[section]
        target[key] = value
    return change


def drop_in(section, key):
    def change(manifest):
        target = manifest['historical'][0] if section == 'historical' else manifest[section]
        del target[key]
    return change


def positive_cases(base):
    try:
        selection = ccd.load(ROOT)
    except ccd.SelectionError as error:
        record(False, 'committed tree is accepted', str(error))
    else:
        record(True, 'committed tree is accepted', selection['active_path'])
        record(selection['manifest'] == PINNED, 'committed manifest holds the ordered values',
               'active, historical and posted values match the pinned record')
        record(hashlib.sha256(selection['active_bytes']).hexdigest()
               == PINNED['active']['sha256']
               and len(selection['active_bytes']) == PINNED['active']['bytes'],
               'returned bytes are the hashed active source',
               str(len(selection['active_bytes'])) + ' bytes')
    with open(os.path.join(ROOT, *ccd.MANIFEST.split('/')), 'rb') as handle:
        raw = handle.read()
    record(raw == ccd.canonical(PINNED).encode('ascii'),
           'committed manifest bytes are the canonical form',
           str(len(raw)) + ' bytes, sha256:' + hashlib.sha256(raw).hexdigest())
    root, manifest = fixture(base, 'positive-fixture')
    try:
        selection = ccd.load(root)
    except ccd.SelectionError as error:
        record(False, 'synthetic fixture is accepted', str(error))
    else:
        record(selection['active_bytes'] == ACTIVE_BODY
               and selection['active_path'] == ccd.ACTIVE_PATH,
               'synthetic fixture is accepted', 'returns the declared active source')


def manifest_form_cases(base):
    def absent(root):
        os.remove(os.path.join(root, *ccd.MANIFEST.split('/')))
    tree(base, 'absent manifest, no fallback to the files present', absent,
         'manifest: docs/current-draft.json is absent')

    def linked(root):
        full = os.path.join(root, *ccd.MANIFEST.split('/'))
        os.rename(full, full + '.real')
        os.symlink(os.path.basename(full) + '.real', full)
    tree(base, 'manifest is a symbolic link', linked, 'is a symbolic link')

    def directory(root):
        full = os.path.join(root, *ccd.MANIFEST.split('/'))
        os.remove(full)
        os.mkdir(full)
    tree(base, 'manifest is a directory', directory, 'is not a regular file')

    textual(base, 'empty manifest', lambda raw: b'', 'must end in exactly one LF')
    textual(base, 'manifest is not JSON', lambda raw: b'not json\n', 'not valid JSON')
    textual(base, 'truncated manifest', lambda raw: raw[:40] + b'\n', 'not valid JSON')
    textual(base, 'no trailing LF', lambda raw: raw[:-1], 'must end in exactly one LF')
    textual(base, 'two trailing LFs', lambda raw: raw + b'\n', 'must end in exactly one LF')
    textual(base, 'CRLF line ending', lambda raw: raw[:-1] + b'\r\n', 'not in canonical form')
    textual(base, 'non-ASCII byte', lambda raw: raw.replace(b'"07"', b'"0\xc3\xa97"'),
            'not ASCII')
    textual(base, 'insignificant whitespace', lambda raw: raw.replace(b'":', b'": ', 1),
            'not in canonical form')

    def pretty(raw):
        import json
        return (json.dumps(json.loads(raw), indent=2, sort_keys=True) + '\n').encode('ascii')
    textual(base, 'pretty-printed manifest', pretty, 'not in canonical form')

    def unsorted(raw):
        import json
        value = json.loads(raw)
        reordered = {'posted': value['posted'], 'active': value['active'],
                     'historical': value['historical']}
        return (json.dumps(reordered, separators=(',', ':')) + '\n').encode('ascii')
    textual(base, 'unsorted top-level members', unsorted, 'not in canonical form')

    def escaped(raw):
        return raw.replace(b'"revision":"07"', b'"revision":"\\u0030\\u0037"')
    textual(base, 'alternate string spelling (escapes)', escaped, 'not in canonical form')
    textual(base, 'alternate member-name spelling (escape)',
            lambda raw: raw.replace(b'"active"', b'"\\u0061ctive"'), 'not in canonical form')

    def duplicate_same(raw):
        return raw.replace(b'"revision":"07"', b'"revision":"07","revision":"07"')
    textual(base, 'identical duplicate member', duplicate_same, 'duplicate member')

    def duplicate_first_wins(raw):
        return raw.replace(b'"revision":"07"', b'"revision":"06","revision":"07"')
    textual(base, 'conflicting duplicate member', duplicate_first_wins, 'duplicate member')

    def duplicate_top(raw):
        return raw[:-2] + b',"active":{}}\n'
    textual(base, 'duplicate top-level member', duplicate_top, 'duplicate member')
    textual(base, 'top level is an array', lambda raw: b'[' + raw[:-1] + b']\n',
            'manifest: expected an object')
    textual(base, 'leading zero in a count',
            lambda raw: raw.replace(b'"bytes":', b'"bytes":0', 1), 'not valid JSON')


def member_cases(base):
    def unknown_top(manifest):
        manifest['fallback'] = ccd.HISTORICAL_PATH
    semantic(base, 'unknown top-level member', unknown_top, 'manifest: members must be exactly')

    def missing_top(manifest):
        del manifest['posted']
    semantic(base, 'missing top-level member', missing_top, 'manifest: members must be exactly')
    semantic(base, 'unknown member in active', set_in('active', 'revision', '07'),
             'active: members must be exactly')
    semantic(base, 'missing member in active', drop_in('active', 'sha256'),
             'active: members must be exactly')
    semantic(base, 'unknown member in historical', set_in('historical', 'note', 'x'),
             'historical[0]: members must be exactly')
    semantic(base, 'missing member in historical', drop_in('historical', 'bytes'),
             'historical[0]: members must be exactly')
    semantic(base, 'unknown member in posted', set_in('posted', 'path', ccd.ACTIVE_PATH),
             'posted: members must be exactly')
    semantic(base, 'missing member in posted', drop_in('posted', 'url'),
             'posted: members must be exactly')

    def active_not_object(manifest):
        manifest['active'] = ccd.ACTIVE_PATH
    semantic(base, 'active is a string', active_not_object, 'active: expected an object')

    def historical_object(manifest):
        manifest['historical'] = manifest['historical'][0]
    semantic(base, 'historical is not an array', historical_object,
             'historical: expected an array of exactly one source')

    def historical_empty(manifest):
        manifest['historical'] = []
    semantic(base, 'historical is empty', historical_empty,
             'historical: expected an array of exactly one source')

    def historical_two(manifest):
        manifest['historical'] = manifest['historical'] * 2
    semantic(base, 'historical has two entries', historical_two,
             'historical: expected an array of exactly one source')


def type_cases(base):
    integer = 'expected a non-negative JSON integer'
    for section in ('active', 'historical', 'posted'):
        where = 'historical[0]' if section == 'historical' else section
        semantic(base, section + '.bytes is true', set_in(section, 'bytes', True),
                 where + '.bytes: ' + integer)
        semantic(base, section + '.bytes is a string', set_in(section, 'bytes', '24'),
                 where + '.bytes: ' + integer)
        semantic(base, section + '.bytes is negative', set_in(section, 'bytes', -1),
                 where + '.bytes: ' + integer)
        semantic(base, section + '.bytes is null', set_in(section, 'bytes', None),
                 where + '.bytes: ' + integer)
        semantic(base, section + '.sha256 is uppercase',
                 set_in(section, 'sha256', 'A' * 64), where + '.sha256: expected 64 lowercase')
        semantic(base, section + '.sha256 is 63 digits',
                 set_in(section, 'sha256', 'a' * 63), where + '.sha256: expected 64 lowercase')
        semantic(base, section + '.sha256 carries a prefix',
                 set_in(section, 'sha256', 'sha256:' + 'a' * 64),
                 where + '.sha256: expected 64 lowercase')
        semantic(base, section + '.sha256 is a number', set_in(section, 'sha256', 0),
                 where + '.sha256: expected 64 lowercase')
    textual(base, 'active.bytes is false',
            lambda raw: raw.replace(b'"bytes":%d' % len(ACTIVE_BODY), b'"bytes":false', 1),
            'active.bytes: ' + integer)
    textual(base, 'active.bytes is a fraction',
            lambda raw: raw.replace(b'"bytes":%d' % len(ACTIVE_BODY),
                                    b'"bytes":%d.0' % len(ACTIVE_BODY), 1),
            'is not a JSON integer')
    textual(base, 'active.bytes uses an exponent',
            lambda raw: raw.replace(b'"bytes":%d' % len(ACTIVE_BODY), b'"bytes":24e0', 1),
            'is not a JSON integer')
    semantic(base, 'active.path is a number', set_in('active', 'path', 7),
             'active.path: expected a string')
    semantic(base, 'posted.revision is "06"', set_in('posted', 'revision', '06'),
             'posted.revision: expected exactly "07"')
    semantic(base, 'posted.revision is "7"', set_in('posted', 'revision', '7'),
             'posted.revision: expected exactly "07"')
    semantic(base, 'posted.revision is the number 7', set_in('posted', 'revision', 7),
             'posted.revision: expected exactly "07"')
    semantic(base, 'posted.url names another revision',
             set_in('posted', 'url', ccd.POSTED_URL.replace('-07.txt', '-06.txt')),
             'posted.url: expected exactly')
    semantic(base, 'posted.url is not https',
             set_in('posted', 'url', ccd.POSTED_URL.replace('https://', 'http://')),
             'posted.url: expected exactly')
    semantic(base, 'posted.url is a number', set_in('posted', 'url', 7),
             'posted.url: expected exactly')


def path_cases(base):
    absolute = os.path.join(base, 'elsewhere.md')
    semantic(base, 'absolute active path', set_in('active', 'path', absolute),
             'active.path: absolute path refused')
    semantic(base, 'absolute historical path', set_in('historical', 'path', '/etc/hostname'),
             'historical[0].path: absolute path refused')
    semantic(base, 'drive-letter path', set_in('active', 'path', 'C:/docs/draft.md'),
             'active.path: absolute path refused')
    semantic(base, 'traversing active path',
             set_in('active', 'path', 'docs/../' + ccd.ACTIVE_PATH),
             'active.path: traversing or unnormalized path refused')
    semantic(base, 'dot-prefixed active path', set_in('active', 'path', './' + ccd.ACTIVE_PATH),
             'active.path: traversing or unnormalized path refused')
    semantic(base, 'doubled separator', set_in('active', 'path',
                                               ccd.ACTIVE_PATH.replace('/', '//')),
             'active.path: traversing or unnormalized path refused')
    semantic(base, 'backslash separator', set_in('active', 'path',
                                                 ccd.ACTIVE_PATH.replace('/', '\\')),
             'active.path: traversing or unnormalized path refused')
    semantic(base, 'historical source named as active',
             set_in('active', 'path', ccd.HISTORICAL_PATH), 'active.path: expected exactly')
    semantic(base, 'active source named as historical',
             set_in('historical', 'path', ccd.ACTIVE_PATH), 'historical[0].path: expected exactly')
    semantic(base, 'a later revision named as active',
             set_in('active', 'path', ccd.ACTIVE_PATH.replace('-07.md', '-08.md')),
             'active.path: expected exactly')
    semantic(base, 'uppercase path spelling', set_in('active', 'path', ccd.ACTIVE_PATH.upper()),
             'active.path: expected exactly')


def source_cases(base):
    semantic(base, 'declared active size is wrong',
             set_in('active', 'bytes', len(ACTIVE_BODY) + 1), 'active: ' + ccd.ACTIVE_PATH + ' is ')
    semantic(base, 'declared active hash is wrong', set_in('active', 'sha256', '0' * 64),
             'active: ' + ccd.ACTIVE_PATH + ' has SHA-256')
    semantic(base, 'declared historical size is wrong',
             set_in('historical', 'bytes', 0), 'historical[0]: ' + ccd.HISTORICAL_PATH + ' is ')
    semantic(base, 'declared historical hash is wrong', set_in('historical', 'sha256', 'f' * 64),
             'historical[0]: ' + ccd.HISTORICAL_PATH + ' has SHA-256')

    def flip(relative):
        def change(root):
            full = os.path.join(root, *relative.split('/'))
            with open(full, 'rb') as handle:
                data = bytearray(handle.read())
            data[0] ^= 0x20
            with open(full, 'wb') as handle:
                handle.write(bytes(data))
        return change

    def append(relative):
        def change(root):
            with open(os.path.join(root, *relative.split('/')), 'ab') as handle:
                handle.write(b'\n')
        return change

    def remove(relative):
        def change(root):
            os.remove(os.path.join(root, *relative.split('/')))
        return change

    def link(relative):
        def change(root):
            full = os.path.join(root, *relative.split('/'))
            outside = os.path.join(root, 'copy.md')
            os.rename(full, outside)
            os.symlink(outside, full)
        return change

    def as_directory(relative):
        def change(root):
            full = os.path.join(root, *relative.split('/'))
            os.remove(full)
            os.mkdir(full)
        return change

    tree(base, 'outer hash gate: active source changed, same size', flip(ccd.ACTIVE_PATH),
         'active: ' + ccd.ACTIVE_PATH + ' has SHA-256')
    tree(base, 'outer size gate: active source grew', append(ccd.ACTIVE_PATH),
         'active: ' + ccd.ACTIVE_PATH + ' is ')
    tree(base, 'changed historical source, same size', flip(ccd.HISTORICAL_PATH),
         'historical[0]: ' + ccd.HISTORICAL_PATH + ' has SHA-256')
    tree(base, 'changed historical source, new size', append(ccd.HISTORICAL_PATH),
         'historical[0]: ' + ccd.HISTORICAL_PATH + ' is ')
    tree(base, 'absent active source', remove(ccd.ACTIVE_PATH), 'inventory: docs/ must hold')
    tree(base, 'absent historical source', remove(ccd.HISTORICAL_PATH),
         'inventory: docs/ must hold')
    tree(base, 'active source is a symbolic link', link(ccd.ACTIVE_PATH),
         'active: ' + ccd.ACTIVE_PATH + ' is a symbolic link')
    tree(base, 'historical source is a symbolic link', link(ccd.HISTORICAL_PATH),
         'historical[0]: ' + ccd.HISTORICAL_PATH + ' is a symbolic link')
    tree(base, 'active source is a directory', as_directory(ccd.ACTIVE_PATH),
         'active: ' + ccd.ACTIVE_PATH + ' is not a regular file')

    def docs_link(root):
        os.rename(os.path.join(root, 'docs'), os.path.join(root, 'real-docs'))
        os.symlink('real-docs', os.path.join(root, 'docs'))
    tree(base, 'docs is a symbolic link', docs_link, 'docs: not a real directory')

    def docs_absent(root):
        shutil.rmtree(os.path.join(root, 'docs'))
    tree(base, 'docs is absent', docs_absent, 'docs: directory is absent')


def inventory_cases(base):
    newer = ccd.ACTIVE_PATH.replace('-07.md', '-08.md')

    def add(relative, data=b'undeclared\n'):
        def change(root):
            write(root, relative, data)
        return change

    tree(base, 'undeclared later revision is not selected', add(newer),
         'undeclared: ' + os.path.basename(newer))
    tree(base, 'undeclared earlier revision',
         add(ccd.ACTIVE_PATH.replace('-07.md', '-06.md')), 'undeclared: ')
    tree(base, 'undeclared draft of another name', add('docs/draft-example-00.md'),
         'undeclared: draft-example-00.md')
    tree(base, 'undeclared rendering beside the source',
         add(ccd.ACTIVE_PATH.replace('.md', '.xml')), 'undeclared: ')
    tree(base, 'undeclared backup copy', add(ccd.ACTIVE_PATH + '.bak', ACTIVE_BODY),
         'undeclared: ')

    def newer_and_no_manifest(root):
        write(root, newer, b'newest\n')
        os.remove(os.path.join(root, *ccd.MANIFEST.split('/')))
    tree(base, 'no newest-file selection when the manifest is absent', newer_and_no_manifest,
         'manifest: docs/current-draft.json is absent')


def cli_cases(base):
    script = os.path.join(HERE, 'check_current_draft.py')
    root, _ = fixture(base, 'cli-good')
    done = subprocess.run([sys.executable, '-B', script, '--root', root, '--print-active-path'],
                          capture_output=True, text=True)
    record(done.returncode == 0 and done.stdout == ccd.ACTIVE_PATH + '\n' and done.stderr == '',
           'CLI prints only the verified active path', 'exit ' + str(done.returncode))
    done = subprocess.run([sys.executable, '-B', script, '--root', root],
                          capture_output=True, text=True)
    record(done.returncode == 0 and done.stdout.rstrip().endswith('RESULT: PASS'),
           'CLI reports PASS on a valid tree', 'exit ' + str(done.returncode))
    root, _ = fixture(base, 'cli-bad')
    with open(os.path.join(root, *ccd.ACTIVE_PATH.split('/')), 'ab') as handle:
        handle.write(b'x')
    for flags in ([], ['--print-active-path']):
        done = subprocess.run([sys.executable, '-B', script, '--root', root] + flags,
                              capture_output=True, text=True)
        record(done.returncode == 1 and done.stdout == '' and 'FAIL' in done.stderr,
               'CLI exits 1 and prints no path on a changed source ' + ' '.join(flags),
               'exit ' + str(done.returncode) + ', stderr: ' + done.stderr.strip())


def guard_tree(base, name):
    """A copy of just what scripts/revision_guard.sh reads."""
    root = os.path.join(base, name)
    for relative in ('scripts/revision_guard.sh', 'scripts/check_current_draft.py',
                     'KNOWN-LIMITATIONS.md', '.revision-guard-baseline',
                     'crates/pask-wire/src/payload.rs', ccd.MANIFEST,
                     ccd.ACTIVE_PATH, ccd.HISTORICAL_PATH):
        with open(os.path.join(ROOT, *relative.split('/')), 'rb') as handle:
            write(root, relative, handle.read())
    return root


def run_guard(root):
    return subprocess.run(['bash', os.path.join(root, 'scripts', 'revision_guard.sh')],
                          capture_output=True, text=True)


def guard_cases(base):
    done = run_guard(guard_tree(base, 'guard-good'))
    record(done.returncode == 0 and 'RESULT: PASS' in done.stdout
           and 'current revision -07' in done.stdout
           and '6 references to other revisions, baseline 7' in done.stdout,
           'revision guard passes on a copy of this tree and keeps the ratchet at 6 of 7',
           'exit ' + str(done.returncode))

    def refuses(name, change, fragment):
        root = guard_tree(base, name)
        change(root)
        done = run_guard(root)
        output = done.stdout + done.stderr
        ok = done.returncode != 0 and fragment in output and 'RESULT: PASS' not in output
        record(ok, 'revision guard refuses: ' + name,
               'exit ' + str(done.returncode) + ', ' + (fragment if ok else output.strip()))

    def no_manifest(root):
        os.remove(os.path.join(root, *ccd.MANIFEST.split('/')))
    refuses('absent selection', no_manifest, 'manifest: docs/current-draft.json is absent')

    def bad_manifest(root):
        write(root, ccd.MANIFEST, b'{}\n')
    refuses('malformed selection', bad_manifest, 'manifest: members must be exactly')

    def changed_active(root):
        with open(os.path.join(root, *ccd.ACTIVE_PATH.split('/')), 'ab') as handle:
            handle.write(b'\n')
    refuses('changed active source', changed_active, 'active: ' + ccd.ACTIVE_PATH + ' is ')

    def changed_historical(root):
        with open(os.path.join(root, *ccd.HISTORICAL_PATH.split('/')), 'ab') as handle:
            handle.write(b'\n')
    refuses('changed historical source', changed_historical,
            'historical[0]: ' + ccd.HISTORICAL_PATH + ' is ')

    def undeclared(root):
        write(root, ccd.ACTIVE_PATH.replace('-07.md', '-08.md'), b'undeclared\n')
    refuses('undeclared draft', undeclared, 'undeclared: ')

    def stale_header(root):
        full = os.path.join(root, 'KNOWN-LIMITATIONS.md')
        with open(full, encoding='utf-8') as handle:
            text = handle.read()
        base_name = os.path.basename(ccd.ACTIVE_PATH)[:-len('.md')]
        changed = text.replace(base_name, base_name[:-2] + '05', 1)
        assert changed != text
        with open(full, 'w', encoding='utf-8') as handle:
            handle.write(changed)
    refuses('Applies-to row naming the historical source', stale_header,
            "'Applies to' does not name")

    def one_more_stale(root):
        with open(os.path.join(root, 'KNOWN-LIMITATIONS.md'), 'a', encoding='utf-8') as handle:
            handle.write('\nA new mention of `-06` and of `-05`.\n')
    refuses('stale-reference count above the allowance', one_more_stale,
            '8 references to other revisions, baseline is 7')

    def spec_mismatch(root):
        full = os.path.join(root, 'crates', 'pask-wire', 'src', 'payload.rs')
        with open(full, encoding='utf-8') as handle:
            text = handle.read()
        changed = text.replace('"wilder.pser/0.5"', '"wilder.pser/0.7"', 1)
        assert changed != text
        with open(full, 'w', encoding='utf-8') as handle:
            handle.write(changed)
    refuses('SPEC_VERSION that no longer matches the profile row', spec_mismatch,
            'KNOWN-LIMITATIONS.md says wilder.pser/0.5')


def main():
    base = tempfile.mkdtemp(prefix='pask-current-draft-')
    try:
        positive_cases(base)
        manifest_form_cases(base)
        member_cases(base)
        type_cases(base)
        path_cases(base)
        source_cases(base)
        inventory_cases(base)
        cli_cases(base)
        guard_cases(base)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    failed = RESULTS.count(False)
    print()
    print('test_current_draft: ' + str(len(RESULTS)) + ' cases, ' + str(failed) + ' failed')
    print('RESULT: ' + ('PASS' if failed == 0 else 'FAIL'))
    return 0 if failed == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
