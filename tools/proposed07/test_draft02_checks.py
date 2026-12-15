#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Self-tests for draft02_checks.py against the selected active document.

Three layers are tested separately, so that one cannot answer for another:

* the fold reader on small synthetic displays;
* the content layer, `check(text)`, on altered copies of the active text.
  No hash gate runs here, so each refusal is the content check's own, and
  each case names the refusal it expects;
* the outer gate, on a copied tree whose active source, historical source or
  manifest was altered. One of those alterations is a prose change the
  content layer accepts, which shows the hash gate is what refuses it.
"""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import draft02_checks as checks  # noqa: E402

HEADER = checks.FOLD_HEADER
RESULTS = []


def record(ok, name, detail):
    RESULTS.append(ok)
    print(('PASS ' if ok else 'FAIL ') + name + ': ' + detail)


def refused(name, call, fragment):
    try:
        call()
    except (ValueError, KeyError, json.JSONDecodeError) as error:
        message = str(error)
        record(fragment in message, name,
               'refused: ' + message if fragment in message
               else 'refused for the wrong reason: ' + message + ' (wanted: ' + fragment + ')')
    else:
        record(False, name, 'accepted, expected refusal: ' + fragment)


def display(*lines):
    return '\n'.join((HEADER, '') + lines)


LONG_A = '    "digest": "sha256:0000000000000000000000000000000000000000\\'
LONG_B = '      000000000000000000000000",'


def fold_cases():
    unfold = checks.unfold_rfc8792
    got = unfold(display('{', LONG_A, LONG_B, '    "n": 1', '}'))
    record(got == '{\n    "digest": "sha256:' + '0' * 64 + '",\n    "n": 1\n}',
           'a folded line unfolds to the exact logical line', repr(got[:24]))
    head = '  "k": "' + 'a b' * 19 + ' \\'
    got = unfold(display(head, '        tail  "'))
    record(got == '  "k": "' + 'a b' * 19 + ' tail  "',
           'only the marker, line ending and leading spaces are removed', 'interior spaces kept')
    got = unfold(display('{', '', '  "a": 1', '}'))
    record(got == '{\n\n  "a": 1\n}', 'an unfolded body passes through unchanged', 'blank line kept')
    part = '0' * 60
    got = unfold(display('"' + part + '\\', '  ' + part + '\\', '  ' + part + '"'))
    record(got == '"' + '0' * 180 + '"', 'a line may fold more than once', '180 digits')

    refused('missing header', lambda: unfold('\n'.join(('{', LONG_A, LONG_B, '}'))),
            'fold header: missing RFC 8792 header')
    refused('empty body', lambda: unfold(''), 'fold header: missing RFC 8792 header')
    refused('indented header', lambda: unfold(' ' + display('{', '}')),
            'fold header: missing RFC 8792 header')
    for name, header in (('double-backslash header', HEADER.replace("'\\'", "'\\\\'")),
                         ('header with trailing space', HEADER + ' '),
                         ('header naming another RFC', HEADER.replace('8792', '7994')),
                         ('header in another case', HEADER.replace('line', 'Line'))):
        refused(name, lambda header=header: unfold('\n'.join((header, '', '{', '}'))),
                'fold header: unsupported header')
    refused('no blank line after the header', lambda: unfold('\n'.join((HEADER, '{', '}'))),
            'fold header: not followed by one blank line')
    refused('header alone', lambda: unfold(HEADER), 'fold header: not followed by one blank line')
    refused('dangling continuation', lambda: unfold(display('{', LONG_A)),
            'continuation: dangling fold marker')
    refused('continuation is an empty line', lambda: unfold(display('{', LONG_A, '', '}')),
            'continuation: nothing follows the fold')
    refused('continuation is only spaces', lambda: unfold(display('{', LONG_A, '      ', '}')),
            'continuation: nothing follows the fold')
    refused('continuation indented with a tab',
            lambda: unfold(display('{', LONG_A, '\t000000000000000000000000",', '}')),
            'continuation: indentation other than spaces')
    refused('marker with nothing before it', lambda: unfold(display('{', '    \\', LONG_B, '}')),
            'continuation: fold marker with nothing before it')
    refused('unexpected wrapping of a line that fits',
            lambda: unfold(display('{', '  "a": \\', '    1', '}')), 'unexpected wrapping')
    wide = '  "k": "' + '0' * 64 + '"'
    refused('overlong display line', lambda: unfold(display('{', wide, '}')),
            'display: line 4 is wider than 69 columns')
    refused('overlong continuation line',
            lambda: unfold(display('{', LONG_A, '      ' + '0' * 64 + '"', '}')),
            'display: line 5 is wider than 69 columns')


def figure_of(text):
    return dict((row[0], row[2]) for row in checks.blocks(text))['payload-example']


def altered(text, old, new):
    changed = text.replace(old, new, 1)
    assert changed != text, 'mutation did not apply: ' + repr(old[:40])
    return changed


def content_cases(text):
    figure = figure_of(text)
    unfolded = checks.unfold_rfc8792(figure)
    try:
        result = checks.check(text)
    except (ValueError, KeyError) as error:
        record(False, 'active document passes the content layer', str(error))
        return
    record(result['blocks'] == 53 and result['complete_rows'] == 47
           and result['long_artwork_lines'] == 0,
           'active document passes the content layer',
           '53 blocks, 47 complete rows, 0 overlong display lines')
    terminated = (unfolded + '\n').encode()
    record(len(terminated) == 2278 and hashlib.sha256(terminated).hexdigest()
           == '2ebe6db749675d62c92d0881c8b7e27184e86439ee2b69bd507382d009faabe2',
           'unfolded figure has the recorded size and hash',
           str(len(terminated)) + ' bytes sha256:' + hashlib.sha256(terminated).hexdigest())
    record(json.loads(unfolded)['spec'] == 'wilder.pser/0.7'
           and unfolded == json.dumps(json.loads(unfolded), indent=2, sort_keys=True),
           'unfolded figure is the pretty-printed sorted JSON object', 'parses and re-emits exactly')
    try:
        json.loads(figure)
    except ValueError:
        record(True, 'folded display is not JSON until unfolded', 'refused by the JSON parser')
    else:
        record(False, 'folded display is not JSON until unfolded', 'parsed')

    # Round trip: refold the logical lines the way the figure folds them.
    refolded = []
    for line in unfolded.split('\n'):
        if len(line) <= checks.VOCABULARY_SOURCE_COLUMNS:
            refolded.append(line)
        else:
            indent = len(line) - len(line.lstrip(' '))
            refolded.extend([line[:65] + '\\', ' ' * (indent + 2) + line[65:]])
    redisplayed = HEADER + '\n\n' + '\n'.join(refolded)
    record(redisplayed == figure and checks.unfold_rfc8792(redisplayed) == unfolded,
           'exact fold/unfold round trip reproduces the displayed figure',
           str(len(figure.split('\n'))) + ' displayed lines')

    cases = [
        # Inherited content mutations.
        ('backtick fence', altered(text, '~~~ json', '```json'), 'backtick fence'),
        ('indented fence', altered(text, '~~~ json', '  ~~~ json'), 'unclosed/extra fence'),
        ('unclosed fence', text + '\n~~~ json\n{}\n', 'unclosed/extra fence'),
        ('extra unaccounted block', text + '\n~~~ json\n{}\n~~~\n{: #unreviewed}\n',
         'block inventory'),
        ('duplicate block identity',
         altered(text, '{: #content-evidence-pointer-fragment}',
                 '{: #content-evidence-digest-fragment}'), 'block inventory'),
        ('unlabelled block', altered(text, '{: #content-evidence-pointer-fragment}',
                                     'Not a block label.'), 'unlabelled block'),
        ('changed rule', altered(text, '"maxLength": 64', '"maxLength": 65'),
         'all 47 complete rows / order'),
        ('changed meaning', altered(text, 'Meaning: Model designation', 'Meaning: Bad designation'),
         'all 47 complete rows / order'),
        ('changed global annotation',
         altered(text, 'All numeric values are integers', 'All numeric values are floats'),
         'global annotation numbers'),
        ('identical duplicate JSON key',
         altered(text, '"maxLength": 64,', '"maxLength": 64,\n    "maxLength": 64,'),
         'row display / duplicate properties'),
        ('wrong language on the payload figure', altered(text, '~~~ json', '~~~ text'),
         'figure language'),
        ('issuer URI requirement removed',
         altered(text, 'a URI identifying the Issuer, encoded as a', 'any string, encoded as a'),
         'issuer URI requirement'),
        ('dated EPSG metadata', altered(text, 'date: false', 'date: 2026-01-01'),
         'undated EPSG metadata'),
        ('duplicate anchor', text + '\n\n# Extra {#content-evidence-pointer-fragment}\n',
         'duplicate anchors'),
        ('unresolved cross reference', text + '\n\nSee {{no-such-anchor}}.\n',
         'unresolved cross references'),
        ('private filing marker', text + '\n\nPRIVATE AUTHOR-REVIEW COPY\n',
         'private filing marker'),
        # The folded figure.
        ('figure without its fold header', altered(text, HEADER + '\n\n', ''),
         'fold header: missing RFC 8792 header'),
        ('figure with the double-backslash header',
         altered(text, HEADER, HEADER.replace("'\\'", "'\\\\'")),
         'fold header: unsupported header'),
        ('figure header naming another RFC',
         altered(text, HEADER, HEADER.replace('8792', '7994')), 'fold header: unsupported header'),
        ('figure header without its blank line', altered(text, HEADER + '\n\n', HEADER + '\n'),
         'fold header: not followed by one blank line'),
        ('dangling continuation at the end of the figure', altered(text, figure, figure + '\\'),
         'continuation: dangling fold marker'),
        ('continuation emptied',
         altered(text, '      444444444444444444444444",', '      '),
         'continuation: nothing follows the fold'),
        ('continuation indented with a tab',
         altered(text, '      444444444444444444444444",', '\t444444444444444444444444",'),
         'continuation: indentation other than spaces'),
        ('unexpected wrapping, JSON unchanged',
         altered(text, '    "seq": 0', '    "seq": \\\n      0'), 'unexpected wrapping'),
        ('figure displayed unfolded, JSON unchanged',
         altered(text, figure, HEADER + '\n\n' + unfolded), 'display: line'),
        ('changed digit in a continuation line',
         altered(text, '978d2fede70bde4a1bb', '978d2fede70bde4a1bc'),
         'figure / source-derived hash'),
        ('changed digit before a fold marker',
         altered(text, 'sha256:d9818729036b31e66078dade02bc83dc69cb5935ac226\\',
                 'sha256:d9818729036b31e66078dade02bc83dc69cb5935ac227\\'),
         'figure / source-derived hash'),
        ('changed value on an unfolded line', altered(text, '"seq": 0', '"seq": 1'),
         'figure / source-derived hash'),
        ('changed whitespace inside the figure',
         altered(text, '"prevHash": null', '"prevHash":  null'), 'figure / source-derived hash'),
        ('changed profile string in the figure',
         altered(text, '"spec": "wilder.pser/0.7"', '"spec": "wilder.pser/0.6"'),
         'figure / source-derived hash'),
        ('fold header on another block',
         altered(text, '{"digest":"sha256:<64 lowercase hexadecimal digits>"}',
                 HEADER + '\n\n{"digest":"sha256:<64 lowercase hexadecimal digits>"}'),
         'fold header outside the payload figure'),
        ('line of more than 72 columns in another block',
         altered(text, 'Local policy: evaluated separately',
                 'Local policy: evaluated separately' + ' and at length' * 4),
         'overlong display line'),
        ('line of 70 columns in another block',
         altered(text, 'Local policy: evaluated separately',
                 'Local policy: evaluated separately' + 'x' * 36),
         'artwork exceeds reserved renderer margin'),
    ]
    for name, bad, fragment in cases:
        refused('content layer: ' + name, lambda bad=bad: checks.check(bad), fragment)
    built_in = checks.mutations(text)
    missed = 0
    for bad in built_in:
        try:
            checks.check(bad)
        except (ValueError, KeyError, json.JSONDecodeError):
            pass
        else:
            missed += 1
    record(missed == 0, 'every --self-test mutation applies and is refused',
           str(len(built_in)) + ' mutations, ' + str(missed) + ' missed')


def copy_tree(base, name):
    """Only what draft02_checks.py reads, so the script can run from a copy."""
    root = Path(base) / name
    for relative in ('tools/proposed07/draft02_checks.py', 'scripts/check_current_draft.py',
                     'schemas/proposed/pser-0.7/content-vocabulary.json',
                     'schemas/proposed/pser-0.7/content-vocabulary-v2-candidate.json',
                     'crates/pask-wire/src/testvectors.rs', 'docs/current-draft.json',
                     checks.check_current_draft.ACTIVE_PATH,
                     checks.check_current_draft.HISTORICAL_PATH):
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, target)
    return root


def run_copy(root, *flags):
    return subprocess.run([sys.executable, '-B', str(root / 'tools/proposed07/draft02_checks.py')]
                          + list(flags), capture_output=True, text=True)


def gate_cases(text):
    active = checks.check_current_draft.ACTIVE_PATH
    historical = checks.check_current_draft.HISTORICAL_PATH
    base = tempfile.mkdtemp(prefix='pask-draft02-')
    try:
        done = run_copy(copy_tree(base, 'good'), '--self-test')
        record(done.returncode == 0 and json.loads(done.stdout)['active_source'] == active,
               'checker passes from a copied tree', 'exit ' + str(done.returncode))

        # A prose change the content layer accepts. Only the hash can refuse it.
        prose = altered(text, 'This figure is illustrative.', 'This figure is Illustrative.')
        try:
            checks.check(prose)
        except (ValueError, KeyError) as error:
            record(False, 'a same-size prose change passes the content layer', str(error))
        else:
            record(len(prose.encode()) == len(text.encode()),
                   'a same-size prose change passes the content layer',
                   'so the next refusal belongs to the outer gate alone')
        root = copy_tree(base, 'prose')
        (root / active).write_bytes(prose.encode())
        refused('outer hash gate refuses that prose change',
                lambda: checks.active_text(root), 'active: ' + active + ' has SHA-256')
        done = run_copy(root)
        record(done.returncode != 0 and 'has SHA-256' in done.stderr and done.stdout == '',
               'checker run fails on that prose change before printing a result',
               'exit ' + str(done.returncode))

        def gate(name, change, fragment):
            root = copy_tree(base, name.replace(' ', '-'))
            change(root)
            refused('outer gate: ' + name, lambda: checks.active_text(root), fragment)
            done = run_copy(root)
            ok = done.returncode != 0 and fragment in done.stderr and done.stdout == ''
            record(ok, 'checker run fails: ' + name,
                   'exit ' + str(done.returncode) + ('' if ok else ', ' + done.stderr.strip()[-200:]))

        manifest = 'docs/current-draft.json'
        gate('absent selection', lambda root: (root / manifest).unlink(),
             'manifest: docs/current-draft.json is absent')
        gate('malformed selection', lambda root: (root / manifest).write_bytes(b'{}\n'),
             'manifest: members must be exactly')
        gate('non-canonical selection',
             lambda root: (root / manifest).write_bytes(
                 (root / manifest).read_bytes().replace(b'":', b'": ', 1)),
             'not in canonical form')
        gate('duplicate member in the selection',
             lambda root: (root / manifest).write_bytes(
                 (root / manifest).read_bytes().replace(
                     b'"revision":"07"', b'"revision":"07","revision":"07"')),
             'duplicate member')
        gate('wrong declared size',
             lambda root: (root / manifest).write_bytes(
                 (root / manifest).read_bytes().replace(b'"bytes":234127', b'"bytes":234128')),
             'is 234127 bytes, manifest declares 234128')
        gate('wrong declared hash',
             lambda root: (root / manifest).write_bytes(
                 (root / manifest).read_bytes().replace(b'"sha256":"0ad3f388', b'"sha256":"1ad3f388')),
             'active: ' + active + ' has SHA-256')
        gate('historical source named as active',
             lambda root: (root / manifest).write_bytes(
                 (root / manifest).read_bytes().replace(
                     b'"path":"' + active.encode() + b'"', b'"path":"' + historical.encode() + b'"')),
             'active.path: expected exactly')
        gate('active source grew by one byte',
             lambda root: (root / active).write_bytes((root / active).read_bytes() + b'\n'),
             'is 234128 bytes, manifest declares 234127')
        gate('active source absent', lambda root: (root / active).unlink(),
             'inventory: docs/ must hold exactly')
        gate('changed historical source',
             lambda root: (root / historical).write_bytes(
                 (root / historical).read_bytes().replace(b'docname', b'Docname', 1)),
             'historical[0]: ' + historical + ' has SHA-256')
        gate('undeclared later draft',
             lambda root: (root / active.replace('-07.md', '-08.md')).write_bytes(b'newer\n'),
             'undeclared: ')
    finally:
        shutil.rmtree(base, ignore_errors=True)


def main():
    fold_cases()
    path, text = checks.active_text()
    record(path == checks.check_current_draft.ACTIVE_PATH
           and hashlib.sha256(text.encode()).hexdigest()
           == '0ad3f388d08a9ed1af583dc441728e0552786231e586794c871500543aaaf16c',
           'checker reads the selected active source', path)
    content_cases(text)
    gate_cases(text)
    failed = RESULTS.count(False)
    print()
    print('test_draft02_checks: ' + str(len(RESULTS)) + ' cases, ' + str(failed) + ' failed')
    print('RESULT: ' + ('PASS' if failed == 0 else 'FAIL'))
    return 0 if failed == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
