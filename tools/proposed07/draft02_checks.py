# SPDX-License-Identifier: Apache-2.0
"""Author-side document/rule checks; no Rust or RFCXML execution is implied.

The document checked is the one docs/current-draft.json selects. Its size and
SHA-256 are verified by scripts/check_current_draft.py before any content is
read; there is no fallback to another file under docs/. `check(text)` is the
content layer and takes text directly, so a mutation can be tested against it
without the outer hash gate answering first.
"""
import argparse
import hashlib
import json
import math
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'scripts'))
import check_current_draft  # noqa: E402  (Apache-2.0, like this file)

V1 = ROOT / 'schemas/proposed/pser-0.7/content-vocabulary.json'
V2 = ROOT / 'schemas/proposed/pser-0.7/content-vocabulary-v2-candidate.json'
H1 = '030cd709841fc057ba76f2568d44401b36d8ce823369756e11e2989309d4468d'
H2 = '2fb4e3a099003638d318333dee66fe2b710fb39b6dec78f570f6ecf31592a248'


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


VOCABULARY_SOURCE_COLUMNS = 69  # Pinned renderer adds three columns.

# The payload figure, and only that figure, is displayed folded.
FOLD_HEADER = "NOTE: '\\' line wrapping per RFC 8792"
# Unfolded figure with each line LF-terminated. Without the final LF it is
# the text canonical_example_07() returns.
UNFOLDED_FIGURE_BYTES = 2278
UNFOLDED_FIGURE_SHA256 = '2ebe6db749675d62c92d0881c8b7e27184e86439ee2b69bd507382d009faabe2'


def unfold_rfc8792(body):
    """Unfold one RFC 8792 single-backslash display. Nothing is normalized.

    For a line ending in a backslash, that backslash, the line ending and the
    leading spaces of the next line are removed. Refused: a missing or other
    header, no blank line after it, a marker on the last line or with nothing
    before it, a continuation that is empty or tab-indented, a displayed line
    wider than the reserved width, and a fold on a line that already fits.
    """
    lines = body.split('\n')
    if lines[0] != FOLD_HEADER:
        require(not lines[0].startswith('NOTE: '), 'fold header: unsupported header ' + repr(lines[0]))
        raise ValueError('fold header: missing RFC 8792 header')
    require(len(lines) > 1 and lines[1] == '', 'fold header: not followed by one blank line')
    lines = lines[2:]
    output = []
    index = 0
    while index < len(lines):
        logical = ''
        current = lines[index]
        folded = False
        require(len(current) <= VOCABULARY_SOURCE_COLUMNS,
                'display: line %d is wider than %d columns' % (index + 3, VOCABULARY_SOURCE_COLUMNS))
        while current.endswith('\\'):
            head = current[:-1]
            require(head.strip(' ') != '',
                    'continuation: fold marker with nothing before it at line %d' % (index + 3))
            require(index + 1 < len(lines), 'continuation: dangling fold marker at line %d' % (index + 3))
            following = lines[index + 1]
            require(len(following) <= VOCABULARY_SOURCE_COLUMNS,
                    'display: line %d is wider than %d columns' % (index + 4, VOCABULARY_SOURCE_COLUMNS))
            rest = following.lstrip(' ')
            require(rest != '', 'continuation: nothing follows the fold at line %d' % (index + 3))
            require(not rest[0].isspace(),
                    'continuation: indentation other than spaces at line %d' % (index + 4))
            logical += head
            folded = True
            index += 1
            current = rest
        logical += current
        require(not folded or len(logical) > VOCABULARY_SOURCE_COLUMNS,
                'unexpected wrapping: the line ending at %d fits without a fold' % (index + 3))
        output.append(logical)
        index += 1
    return '\n'.join(output)


def display_json(value):
    output = []
    for line in json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2).splitlines():
        if len(line) > VOCABULARY_SOURCE_COLUMNS:
            key, sep, token = line.partition(': ')
            require(bool(sep) and len(key) < VOCABULARY_SOURCE_COLUMNS, 'long unsplittable key')
            output.append(key + ':')
            if len(token) > VOCABULARY_SOURCE_COLUMNS:
                require(token.endswith(','), 'long unsplittable token')
                value_token = token[:-1]
                require(len(value_token) <= VOCABULARY_SOURCE_COLUMNS, 'long unsplittable token')
                output.extend([value_token, ','])
            else:
                output.append(token)
        else:
            output.append(line)
    return '\n'.join(output)


def blocks(text):
    require(not re.search(r'^\s*```', text, re.M), 'backtick fence')
    result = []
    pattern = re.compile(r'^~~~([^\n]*)\n(.*?)^~~~\n([^\n]+)', re.M | re.S)
    for m in pattern.finditer(text):
        info = m.group(1).strip()
        body = m.group(2).removesuffix('\n')
        attr = m.group(3)
        if attr == '{: title="Physical-Site Engagement Receipt payload"}':
            ident = 'payload-example'
        else:
            require(bool(re.fullmatch(r'\{: #[a-z0-9-]+\}', attr)), 'unlabelled block')
            ident = attr[4:-1]
        preceding = text[:m.start()].rstrip().rsplit('\n\n', 1)[-1].replace('\n', ' ')
        result.append((ident, info, body, preceding))
    require(sum(1 for l in text.splitlines() if l.startswith('~~~')) == 2 * len(result), 'unclosed/extra fence')
    require(len(result) == 53 and len({r[0] for r in result}) == 53, 'block inventory')
    return result


def check(text):
    require(hashlib.sha256(V1.read_bytes()).hexdigest() == H1, 'v1 changed')
    require(hashlib.sha256(V2.read_bytes()).hexdigest() == H2, 'v2 changed')
    v1, v2 = json.loads(V1.read_bytes()), json.loads(V2.read_bytes())
    require(len(v2['facts']) == 47 and v1['facts'] == v2['facts'][:46], 'legacy row identity')
    rows = blocks(text)
    indexed = {r[0]: r for r in rows}
    global_value = json.loads(indexed['vocabulary-global-definition'][2])
    for key in ['numbers', 'operatorPseudonym', 'remoteOrigin']:
        prefix = 'Artifact annotation `' + key + '`: '
        matches = [p[len(prefix):].replace('\n', ' ') for p in text.split('\n\n') if p.startswith(prefix)]
        require(matches == [v2['globalRules'][key]], 'global annotation ' + key)
        global_value['globalRules'][key] = matches[0]
    expected_global = {k: v for k, v in v2.items() if k not in ('version', 'facts')}
    require(global_value == expected_global, 'global definition')
    order = []
    for ident, info, body, preceding in rows:
        if ident.startswith('vocabulary-rule-'):
            row = json.loads(body)
            require(preceding.startswith('Meaning: '), 'row meaning missing')
            row['meaning'] = preceding[len('Meaning: '):]
            order.append(row)
            display = dict(row)
            display.pop('meaning')
            require(body == display_json(display), 'row display / duplicate properties')
    require(order == v2['facts'], 'all 47 complete rows / order')
    # ASCII/integer-only source vector: this is not a general JCS implementation.
    rust = (ROOT / 'crates/pask-wire/src/testvectors.rs').read_text()
    raw = re.search(r'pub const MINIMAL_VALID_JCS: &str = r#"(.*?)"#;', rust, re.S).group(1)
    payload = json.loads(raw)
    payload['spec'] = 'wilder.pser/0.7'
    payload['engagement']['contentDigest'] = None
    del payload['chain']['hash']
    canonical = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
    payload['chain']['hash'] = 'sha256:' + hashlib.sha256(canonical).hexdigest()
    expected_figure = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2)
    require(indexed['payload-example'][1] == 'json', 'figure language')
    # Unfold the one folded figure, then the same exact comparison as before.
    figure = unfold_rfc8792(indexed['payload-example'][2])
    require(figure == expected_figure, 'figure / source-derived hash')
    terminated = (figure + '\n').encode()
    require(len(terminated) == UNFOLDED_FIGURE_BYTES
            and hashlib.sha256(terminated).hexdigest() == UNFOLDED_FIGURE_SHA256,
            'unfolded figure size / hash')
    for ident, info, body, _ in rows:
        require(ident == 'payload-example' or not body.startswith('NOTE: '),
                'fold header outside the payload figure: ' + ident)
    require('a URI identifying the Issuer, encoded as a' in text, 'issuer URI requirement')
    require('date: false\n    seriesinfo:\n      EPSG: "4979"' in text, 'undated EPSG metadata')
    require('dataset release date or version' in text, 'EPSG qualification')
    for forbidden in ['PRIVATE AUTHOR-REVIEW COPY', '3043168d9302786a838986322a95c8bf03dfe8ba',
                      'this private working copy', 'owner promotion/licensing decision']:
        require(forbidden not in text, 'private filing marker')
    require('including when its value is null' in text, 'legacy rejection wording')
    require('A generator for /2 MUST' not in text, 'generator-only requirement')
    # No overlong display line in any of the 53 blocks. The folded payload
    # figure is held to the same reserved width as the other artwork;
    # rendered text/idnits remain separate.
    long_lines = [(ident, i+1, len(line)) for ident, _, body, _ in rows
                  for i, line in enumerate(body.splitlines()) if len(line) > 72]
    require(not long_lines, 'overlong display line ' + repr(long_lines[:1]))
    overflow = [(ident, i + 1, len(line)) for ident, _, body, _ in rows
                for i, line in enumerate(body.splitlines())
                if len(line) > VOCABULARY_SOURCE_COLUMNS]
    require(not overflow, 'artwork exceeds reserved renderer margin ' + repr(overflow[:1]))
    anchors = re.findall(r'\{#([^}]+)\}|\{: #([^}]+)\}', text)
    anchors = [a or b for a,b in anchors]
    require(len(anchors) == len(set(anchors)), 'duplicate anchors')
    references = set(re.findall(r'^  ([A-Za-z0-9][A-Za-z0-9.-]*):', text.split('--- abstract')[0], re.M))
    unresolved = sorted(set(re.findall(r'\{\{([^}]+)\}\}', text)) - set(anchors) - references)
    require(not unresolved, 'unresolved cross references ' + repr(unresolved))
    return {'blocks': len(rows), 'complete_rows': len(order), 'long_artwork_lines': len(long_lines),
            'new_example_jcs_sha256': hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
            'draft_sha256': hashlib.sha256(text.encode()).hexdigest(),
            'unfolded_figure_bytes': len(terminated),
            'unfolded_figure_sha256': hashlib.sha256(terminated).hexdigest(),
            'display_source_columns': VOCABULARY_SOURCE_COLUMNS,
            'reserved_renderer_margin': 3}


def integer_oracle(token):
    value = int(token)
    if abs(value) > 9007199254740991:
        raise ValueError('integer_token_out_of_range')
    return value


def reject_constant(token):
    raise ValueError('nonfinite ' + token)


def numeric_checks():
    # Independent stdlib parse_int callback, not a translation of the Rust scanner.
    positive = ['0', '9007199254740991', '-9007199254740991', '0.5', '1e+30',
                '"100000000000000000000"', '"quoted\\\"100000000000000000000"']
    negative = ['9007199254740992', '-9007199254740992', '18446744073709551616',
                '100000000000000000000', '-100000000000000000000',
                '[0,100000000000000000000]', '{"x":100000000000000000000}',
                '9' * 4096]
    for raw in positive:
        json.loads(raw, parse_int=integer_oracle, parse_constant=reject_constant)
    for raw in negative:
        try:
            json.loads(raw, parse_int=integer_oracle, parse_constant=reject_constant)
        except ValueError:
            pass
        else:
            raise ValueError('unexpected integer-domain acceptance')
    return {'author_numeric_oracle_positive': len(positive), 'negative': len(negative)}


def active_text(root=ROOT):
    """The verified active document. Raises before returning any content."""
    try:
        selection = check_current_draft.load(str(root))
    except check_current_draft.SelectionError as error:
        raise ValueError('active-draft selection refused: ' + str(error))
    return selection['active_path'], selection['active_bytes'].decode('utf-8')


def mutations(text):
    """Altered documents `check` must refuse. Each one really differs."""
    figure = dict((r[0], r[2]) for r in blocks(text))['payload-example']
    unfolded = unfold_rfc8792(figure)
    cases = [
        text.replace('~~~ json', '```json', 1),
        text.replace('"maxLength": 64', '"maxLength": 65', 1),
        text.replace('Meaning: Model designation', 'Meaning: Bad designation', 1),
        text.replace('All numeric values are integers', 'All numeric values are floats', 1),
        text.replace('"maxLength": 64,', '"maxLength": 64,\n    "maxLength": 64,', 1),
        text + '\n~~~ json\n{}\n~~~\n{: #unreviewed}\n',
        text.replace('a URI identifying the Issuer, encoded as a', 'any string, encoded as a',1),
        text.replace('date: false', 'date: 2026-01-01',1),
        # The folded figure: header, continuation, wrapping, display, content.
        text.replace(FOLD_HEADER + '\n\n', '', 1),
        text.replace(FOLD_HEADER, FOLD_HEADER.replace("'\\'", "'\\\\'"), 1),
        text.replace(FOLD_HEADER + '\n\n', FOLD_HEADER + '\n', 1),
        text.replace(figure, figure + '\\', 1),
        text.replace('      444444444444444444444444",', '      ', 1),
        text.replace('    "seq": 0', '    "seq": \\\n      0', 1),
        text.replace(figure, FOLD_HEADER + '\n\n' + unfolded, 1),
        text.replace('978d2fede70bde4a1bb', '978d2fede70bde4a1bc', 1),
        text.replace('"seq": 0', '"seq": 1', 1),
    ]
    for i, bad in enumerate(cases):
        require(bad != text, 'self-test mutation %d did not apply' % i)
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    path, text = active_text()
    result=check(text)
    result['active_source'] = path
    result.update(numeric_checks())
    if args.self_test:
        cases = mutations(text)
        for i,bad in enumerate(cases):
            try:check(bad)
            except (ValueError,KeyError,json.JSONDecodeError):pass
            else:raise ValueError('self-test missed mutation '+str(i))
        result['mutation_checks']=len(cases)
    print(json.dumps(result,indent=2,sort_keys=True))


if __name__=='__main__':
    main()
