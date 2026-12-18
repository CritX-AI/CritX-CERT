"""Regenerate with: python3 tests/pack-review-coverage.py WORKFLOW_BINARY WORKFLOW_CHECKOUT

The reviewer and the delivery examiner start from the same plan. Only the
reviewer imports statements; the examiner independently publishes requirements.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

TESTS = Path(__file__).resolve().parent


def binding(key, body):
    return dict(key=key, byte_len=len(body), sha256=hashlib.sha256(body).hexdigest())


def generate(directory, binary, checkout):
    lifecycle = checkout / 'crates/critx-workflow/tests/fixtures/lifecycle'
    plan = json.loads((lifecycle / 'plan.json').read_bytes())
    plan['scope']['outputs'].append('notice.md')
    roots = [directory / name for name in ('reviewer', 'examiner')]

    def run(root, args):
        home = root.parent / (root.name + '-home')
        env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
        env.update(HOME=str(home), XDG_CONFIG_HOME=str(home/'config'), XDG_STATE_HOME=str(home/'state'),
                   GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull, GIT_ATTR_NOSYSTEM='1',
                   GIT_AUTHOR_DATE='2000-01-01T00:00:00Z', GIT_COMMITTER_DATE='2000-01-01T00:00:00Z')
        result = subprocess.run(args, cwd=root, env=env, capture_output=True, check=False)
        if result.returncode:
            raise RuntimeError(f'{args}: {result.stdout.decode()} {result.stderr.decode()}')
        return result.stdout

    def review(root, *args):
        result = json.loads(run(root, [binary, 'review', 'chapter', *args]))['result']
        return root / result['review']['key']

    for root in roots:
        root.mkdir()
        (root/'plan.json').write_text(json.dumps(plan), encoding='utf-8')
        shutil.copyfile(checkout/'critx-guidelines.lock', root/'critx-guidelines.lock')
        shutil.copyfile(lifecycle/'chapter.md', root/'chapter.md')
        for args in [('init', '-q', '--template=', '-b', 'main'), ('add', '.'),
                     ('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'chapter'),
                     ('update-ref', 'refs/remotes/origin/main', 'HEAD')]:
            run(root, ['git', *args])
        run(root, [binary, 'work', 'mission', 'plan.json'])
    reviewer, examiner = roots

    def publish(draft):
        (reviewer/'draft.json').write_text(json.dumps(draft), encoding='utf-8')
        return review(reviewer, '--draft', 'draft.json')

    partial = review(reviewer)
    for root in roots:
        (root/'notice.md').write_bytes(b'Keep the record.\n')

    def package(case, saved, rendered=None):
        current = review(examiner)
        delivery = json.loads(current.read_bytes())
        work = current.parent.parent
        requirements = work/'review-requirements'/f"units-r{delivery['revision']}.json"
        export = directory / case
        export.mkdir()
        members = {'review.json': saved.read_bytes(), 'requirements.json': requirements.read_bytes()}
        if rendered:
            members['rendered.json'] = rendered.read_bytes()
        record = json.loads(members['review.json'])
        for root, review_doc in [(reviewer, record), (examiner, delivery)]:
            for subject in review_doc['subjects'] + review_doc['baselines']:
                key = subject['original']['key']
                members[key] = (root/key).read_bytes()
        for origin in record['origins']:
            key = origin['source']['key']
            members[key] = (reviewer/key).read_bytes()
        entries = [binding(k, b) for k, b in sorted(members.items())]
        members['inventory.json'] = json.dumps(dict(format='critx.inventory/1', entries=entries)).encode()
        for key, body in members.items():
            path = export / key
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
        output = TESTS/'fixtures/review-coverage'/f'{case}.json'
        output.parent.mkdir(exist_ok=True)
        subprocess.run([sys.executable, TESTS/'pack-review-route.py', export, output], check=True)

    full = json.loads(review(reviewer).read_bytes())
    notice = next(u for u in full['units'] if u['subject'] == 'notice.md')
    full['actors'].append(dict(id='reader', kind='person', user='Reader'))
    full['observations'].append(dict(actor='reader', unit=notice['id'], revision=notice['anchor']['revision'],
                                     view='source', observed='rendered'))
    rendered = publish(full)
    package('omitted', partial, rendered)
    full = json.loads(rendered.read_bytes())
    originals = sorted((s['original'] for s in full['subjects']), key=lambda b: b['key'])
    source = json.dumps(dict(format='critx.inventory/1', entries=originals)).encode()
    (reviewer/'source.json').write_bytes(source)
    full['origins'].append(dict(id='notes', actor='reader', run_id='read',
                                source=dict(format='critx.inventory/1', **binding('source.json', source))))
    for unit in full['units']:
        full['judgements'].append(dict(unit=unit['id'], revision=unit['anchor']['revision'],
                                       item_sha256=unit['item_sha256'], verdict='clean', origin='notes', remarks=[]))
    clean = publish(full)
    package('clean', clean)
    # Equal-length change: same derived unit ID and span, different passage.
    (examiner/'notice.md').write_bytes(b'Omit the record.\n')
    package('changed', clean)


if __name__ == '__main__':
    binary, checkout = (Path(arg).resolve(strict=True) for arg in sys.argv[1:])
    with tempfile.TemporaryDirectory() as tmp:
        generate(Path(tmp), binary, checkout)
