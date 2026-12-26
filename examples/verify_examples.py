#!/usr/bin/env python3
"""Reproduce the CERT manual's saved examinations and check their source bindings."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
ISO = ROOT / 'isolette-assurance'
SCORE = ROOT / 'score-exchange'
PAGES = REPO / 'docs/content/en/pages'
ISOLETTE_PAGE = PAGES / 'examples/isolette.md'
FLAGSHIPS = (
    'satellite', 'automotive', 'medical', 'amr',
    'isolette', 'cfs-monitor', 'fprime-health', 'score-delivery',
)


def load(path):
    return json.loads(path.read_bytes())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_file(path, record):
    size = record.get('bytes', record.get('byte_len'))
    require(size is None or path.stat().st_size == size, f'Length differs: {path}')
    require(digest(path) == record['sha256'].removeprefix('sha256:'), f'Digest differs: {path}')


def inputs(folder):
    for key, expected in load(folder / 'sha256.json').items():
        require(digest(folder / key) == expected, f'Restore the pinned {folder.name}/{key}')
    entries = load(folder / 'inventory.json')['entries']
    for entry in entries:
        check_file(folder / entry['key'], entry)
    return {entry['key']: entry for entry in entries}


def examine(cert, folder, args, expected):
    result = subprocess.run([cert, *args, '--input', 'inventory.json'], cwd=folder,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=30)
    # Both baselines have an open obligation. A refusal is not an examination.
    require(result.returncode == 1, f'{folder.name}: unexpected exit {result.returncode}: {result.stdout[:300]!r}')
    actual = hashlib.sha256(result.stdout).hexdigest()
    require(actual == expected, f'{folder.name}: {args[0]} digest {actual} differs; check inputs and CERT reader features')
    print(folder.name, args[0], actual)
    return json.loads(result.stdout)['obligations']


def observation(cert, name, entry, criteria, exception=None):
    folder = ROOT / name
    result = subprocess.run([cert, 'verify', entry, '--reader', f'critx.{name}/1',
                             '--input', 'inventory.json', '--format', 'json'], cwd=folder,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=30)
    expected = 1 if exception else 0
    require(result.returncode == expected, f'{entry}: expected exit {expected}, got {result.returncode}')
    record = json.loads(result.stdout)
    rows = [r for r in record['obligations'] if r['required']]
    require([r['criterion'] for r in rows] == criteria, f'{entry}: unexpected obligations')
    unmet = [(r['criterion'], r['outcome'], r['reason']) for r in rows if r['outcome'] != 'pass']
    require(unmet == ([exception] if exception else []), f'{entry}: unexpected result {unmet}')
    print(name, entry, 'exit', expected, unmet)
    return record['options'][name.replace('-', '_')]


def target_observations(cert):
    channels = ['measurement-provenance', 'measurement-stream', 'measurement-channel',
                'measurement-channel', 'measurement-environment']
    sil = observation(cert, 'target-measurement', 'target-measurement.json', channels)
    target = observation(cert, 'target-measurement', 'target-required.json', channels,
                         ('measurement-environment', 'unknown',
                          'target_environment_unobserved:observed=sil_simulation,required=embedded_target'))
    require(sil['channels'] == target['channels'] and sil['sample_count'] == 6 and
            sil['channels']['clock-skew']['min'] == -350 and sil['channels']['frame-age']['max'] == 2000,
            'Check the six simulated frames and their scaled budgets')
    traces = ['equivalence-provenance', 'equivalence-coverage', 'equivalence-behavior',
              'equivalence-timing', 'equivalence-environment']
    pair = observation(cert, 'instrumentation-equivalence', 'instrumentation-equivalence.json', traces)
    fault = observation(cert, 'instrumentation-equivalence', 'probe-effect.json', traces,
                        ('equivalence-behavior', 'fail', 'behavioral_divergence:wrong-epoch'))
    before, after = pair['comparison'], fault['comparison']
    require(before['stimulus_count'] == 6 and before['diverging_stimuli'] == 0 and
            before['timing']['max_overhead_us'] == 4 and after == dict(before, diverging_stimuli=1),
            'Check the recorded probe overhead and the changed fault latch')


def check_alarm_view(case):
    diagrams = ISOLETTE_PAGE.read_text(encoding='utf-8').split('```regen-diagram\n')[1:]
    books = [json.loads(body.split('\n```', 1)[0]) for body in diagrams]
    alarm = next(book for book in books if book['id'] == 'isolette-alarm')
    view = alarm['views'][0]
    nodes = {node['id']: node for node in case['nodes']}
    for node in view['nodes']:
        original = nodes[node['id']]
        data = node['data']
        for field in ('kind', 'statement', 'status', 'undeveloped'):
            if field in data:
                require(original[field] == data[field], f"Diagram differs: {node['id']} {field}")
        if original['kind'] == 'solution':
            source = original['evidence']
            require(data['evidence']['path'] == source['path'] and
                    data['evidence']['sha256'] == source['sha256'].removeprefix('sha256:'),
                    'Diagram cites another solution')
    links = {link['id']: link for link in case['links']}
    for edge in view['edges']:
        link = links[edge['id']]
        require((edge['from'], edge['to'], edge['relation']) == (link['from'], link['to'], link['kind']),
                f"Diagram differs: {edge['id']}")


def check_docs_and_catalog():
    catalog = load(REPO / 'docs/artifact-catalog.json')
    require(catalog.get('format') == 'critx-doc-artifacts/1', 'Unexpected artifact catalog format')
    for entry in catalog['artifacts']:
        source = REPO / entry['source']
        require(source.is_file() and source.stat().st_size > 0, f"Missing catalog source: {entry['source']}")
    for project in FLAGSHIPS:
        page = PAGES / 'examples' / f'{project}.md'
        require(page.is_file(), f'Missing flagship workbench page: {page}')
        text = page.read_text(encoding='utf-8')
        require(f'flagship = "{project}"' in text, f'{page.name}: missing flagship frontmatter')
        require(f':::project-chain id={project}' in text, f'{page.name}: missing project-chain directive')
        require(':::project-note kind=measurement' in text, f'{page.name}: missing measurement note')
        diagrams = text.split('```regen-diagram\n')[1:]
        require(bool(diagrams), f'{page.name}: missing regen-diagram block')
        for raw in diagrams:
            book = json.loads(raw.split('\n```', 1)[0])
            require(book.get('format') == 'regen.diagram/1', f'{page.name}: unexpected diagram format')
            for view in book['views']:
                require(len(view['nodes']) <= 10, f"{page.name}: view {view['id']} exceeds 10 nodes")


def add_bundle(cert, work):
    """Re-inventory one source edit without regenerating the graph or its note."""
    folder = shutil.copytree(ROOT / 'add-bundle', work / 'add-bundle')
    inventory = load(folder / 'inventory.json')
    entries = {row['key']: row for row in inventory['entries']}
    for key, entry in entries.items():
        check_file(folder / key, entry)
    criteria = ['add-bundle-contract', 'add-bundle-bindings', 'add-policy-lock',
                'add-assurance-argument', 'add-repo-graph-freshness', 'add-trace-closure',
                'add-gates-complete']
    for status in (0, 1):
        if status:
            path = folder / 'src/alarm.c'
            path.write_bytes(path.read_bytes().replace(b'>=', b'>'))
            entries['src/alarm.c'].update(sha256=digest(path), byte_len=path.stat().st_size)
            # Keep every direct pin current so only graph freshness can catch the edit.
            handoff = folder / 'bundle.json'
            bundle = load(handoff)
            for gate in bundle['gates']:
                for pin in gate['evidence']:
                    if pin['key'] == 'src/alarm.c':
                        pin.update(entries[pin['key']])
            handoff.write_bytes(json.dumps(bundle, sort_keys=True, separators=(',', ':')).encode())
            entries['bundle.json'].update(sha256=digest(handoff), byte_len=handoff.stat().st_size)
            (folder / 'inventory.json').write_bytes(
                json.dumps(inventory, sort_keys=True, separators=(',', ':')).encode())
        result = subprocess.run([cert, 'verify', 'bundle.json', '--reader', 'critx.add-bundle/1',
                                 '--input', 'inventory.json', '--format', 'json'], cwd=folder,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=30)
        require(result.returncode == status, f'ADD handoff returned {result.returncode}, expected {status}')
        rows = json.loads(result.stdout)['obligations']
        require([row['criterion'] for row in rows] == criteria, 'Unexpected ADD obligations')
        for row in rows:
            stale = status and row['criterion'] == 'add-repo-graph-freshness'
            require(row['required'] and row['outcome'] == ('fail' if stale else 'pass'),
                    f"Unexpected ADD result for {row['criterion']}")
    print('add-bundle verified, re-inventoried threshold edit detected')


def isolette(cert):
    inputs(ISO)
    evidence = ISO / 'evidence'
    subject = load(evidence / 'subject.json')
    proof = load(evidence / 'kani-subject.json')
    require(subject.items() <= proof.items() and subject['requirements.rst'] == digest(ISO / 'requirements.rst'),
            'The test and proof subjects differ')
    subject_digest = digest(evidence / 'subject.json')
    reports = {name: digest(evidence / name) for name in ('nextest.xml', 'clippy.jsonl')}
    events = (evidence / 'checks.jsonl').read_bytes().splitlines()
    for row, event in zip(load(evidence / 'findings.json')['rows'], events, strict=True):
        fields = row['fields']
        source = json.loads(event)
        require(source['sha256'] == fields['sha256']['value'] == reports[fields['report']['value']],
                'Findings cite another report')
        require(source['subject'] == fields['subject']['value'] == subject_digest, 'Findings cite another subject')
    args = ['case.json', '--reader', 'critx.assurance-case/2']
    analyze = examine(cert, ISO, ['analyze', *args], digest(ISO / 'analyze.json'))
    examine(cert, ISO, ['assess', *args, '--policy', 'policy.json'], digest(ISO / 'assess.json'))
    case = load(ISO / 'case.json')
    check_alarm_view(case)
    for node in case['nodes']:
        if node['kind'] == 'solution':
            record = node['evidence']
            check_file(ISO / record['path'], record)
    unsupported = {r['target']: r['reason'] for r in analyze if r['criterion'] == 'unsupported-goal'}
    require(unsupported == {'G1': 'support_beneath_incomplete', 'G5': 'undeveloped', 'G6': 'undeveloped'},
            'Review the unsupported goals')


def attack_input(folder, entries, replacements):
    folder.mkdir()
    rows = []
    require(replacements.keys() <= entries.keys() - {'policy.json', 'pins.json'}, 'Expected a supplier input')
    for key, entry in sorted(entries.items()):
        source = replacements.get(key, key)
        if source is None:
            continue
        target = folder / key
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(SCORE / source, target)
        rows.append(entry if key not in replacements else dict(byte_len=target.stat().st_size, key=key, sha256=digest(target)))
    inventory = dict(entries=rows, format='critx.inventory/1')
    (folder / 'inventory.json').write_bytes(json.dumps(inventory, separators=(',', ':')).encode())


def measurement(cert, edition, direction, source, target, conversion, total, spelling):
    products = []
    for kind, reader in [('metrics', 'regen.transformation-metrics/2'), ('trace', 'regen.element-trace/2')]:
        path = edition / f'{direction}-{kind}.json'
        result = subprocess.run([cert, 'report', path.name, '--reader', reader], cwd=edition,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=30, check=True)
        report = json.loads(result.stdout)
        check_file(path, report['subjects'][0])
        require(any(row['criterion'] == 'native' and row['outcome'] == 'pass'
                    for row in report['obligations']), f'No native check for {path}')
        products.append(load(path))
    metrics, trace = products
    step, = trace['steps']
    require(metrics['conversion'] == step['adapter'] == conversion and
            metrics['disposition'] == step['disposition'] == 'completed', f'Wrong direction or result: {edition}')
    for path, record, layer in zip([source, target], [*metrics['inputs'], metrics['output']], trace['layers'], strict=True):
        check_file(edition / path, record)
        check_file(edition / path, layer['artifact'])
    numbers = {row['id']: row for row in metrics['metrics']}
    coverage = numbers['coverage.typed_values']
    parts = {p['key']: p['value'] for p in numbers['loss.units']['parts']}
    excluded = parts.pop('typed values')
    require((coverage['value'], coverage['of'], excluded) == (104, total, total - 104)
            and coverage['checked_by'] == 'producer' and metrics['measured']['oracle'] == 'none'
            and step['scope']['measured'] == total and step['totals']['carried'] == 104,
            'Check the reported typed population and attribution')
    require(sum(parts.values()) == spelling and all(key.startswith('spelling: ') for key in parts)
            and numbers['loss.units']['value'] == step['totals']['ended'] == spelling + excluded,
            'Check the spelling and typed exclusions')
    print(edition.name, direction, f"{coverage['value']}/{coverage['of']} typed values,",
          sum(parts.values()), 'spelling units excluded')


def score(cert, work):
    entries = inputs(SCORE)
    supplier = load(SCORE / 'supplier.json')
    for member in supplier['members']:
        check_file(SCORE / member['path'], member)
    for source in load(SCORE / 'provenance.json'):
        check_file(SCORE / 'excerpt' / source['upstream'].split('/')[-1] / source['path'], source)
    delta = load(SCORE / 'delivery/delta.json')
    for name, key in [('before', 'baseline'), ('after', 'delivery')]:
        edition = SCORE / 'delivery' / name
        subject = load(edition / 'subject.json')
        for source, file in [('requirements.rst', edition / 'requirements.rst'),
                             ('crate/src/lib.rs', edition / 'lib.rs'),
                             ('crate/rust-toolchain.toml', SCORE / 'crate/rust-toolchain.toml')]:
            require(subject[source] == digest(file), f'{name} subject differs: {source}')
        require(digest(edition / 'delivery.reqif') == delta[key] == supplier[key], f'Wrong {key}')
        items = load(edition / 'items.json')['items']
        require(items[delta['changed']] == delta[name], f'Check {name} lookup rule')
        measurement(cert, edition, 'export', 'requirements.rst', 'delivery.reqif', 'rst-needs-to-reqif', 104, 7)
        measurement(cert, edition, 'receive', 'delivery.reqif', 'received.rst', 'reqif-to-rst-needs', 308, 10)
    # The plan selection comes only from the receiver's copy, outside the wire packet.
    args = ['analyze', 'packet.json', '--reader', 'critx-wire.packet/1', '--pins', 'pins.json',
            '--packet-plan-sha256', digest(SCORE / 'policy.json'), '--as-of', '1797076800000',
            '--carrier', 'declaration.json=critx-wire.attestation/1']
    examine(cert, SCORE, args, digest(SCORE / 'examination.json'))
    packet = load(SCORE / 'packet.json')
    members = {item['path']: item for item in packet['occurrences']}
    require(members.keys() == {m['path'] for m in supplier['members']} | {'plan.json', 'declaration.json'},
            'Packet population differs from the selected transfer')
    for path, item in members.items():
        check_file(SCORE / path, item)
    for name, fixture in load(SCORE / 'attacks/index.json').items():
        folder = work / name
        attack_input(folder, entries, fixture['replace'])
        rows = examine(cert, folder, args, fixture['sha256'])
        findings = [{k: row[k] for k in ('criterion', 'target', 'outcome', 'reason')}
                    for row in rows if row['outcome'] in ('fail', 'unknown')]
        require(findings and findings == fixture['findings'], f'Check findings for {folder.name}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    target = Path(os.environ.get('CARGO_TARGET_DIR', REPO / 'target'))
    parser.add_argument('--cert', type=Path,
                        default=target / 'debug' / ('critx-cert.exe' if os.name == 'nt' else 'critx-cert'))
    cert = parser.parse_args().cert.resolve(strict=True)
    check_docs_and_catalog()
    target_observations(cert)
    isolette(cert)
    with tempfile.TemporaryDirectory() as tmp:
        add_bundle(cert, Path(tmp))
        score(cert, Path(tmp))
