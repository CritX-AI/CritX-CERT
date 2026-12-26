"""Materialize synthetic originals (and optionally an installed guidelines checkout) in a new directory."""
import hashlib
import json
from pathlib import Path
import sys


def encoded(v):
    return json.dumps(v, sort_keys=True, separators=(',', ':')).encode()


def binding(k, b):
    return dict(key=k, byte_len=len(b), sha256=hashlib.sha256(b).hexdigest())


def inventory(files):
    return encoded(dict(format='critx.inventory/1', entries=[binding(k, files[k]) for k in sorted(files)]))


def save(path, files):
    for k, b in {**files, 'inventory.json': inventory(files)}.items():
        p = path / k
        p.parent.mkdir(exist_ok=True, parents=True)
        p.write_bytes(b)


def prepare(root, guidelines=None):
    root.mkdir()
    here = Path(__file__).resolve().parent
    scan = dict(A=b'alpha', B=b'beta')
    scan['map.toml'] = b'''source="json"\ndialect="sarif@2.1.0"\nrows="$.findings"\ncompletion="$.done:boolean"\ncompleted_subjects="$.completed[*]:string"\n[fields]\nrule="rule:string"\nlevel="level:string"\n'''
    scan['scan.json'] = encoded(dict(done=True, completed=['A'], findings=[]))
    scan['no-completion.toml'] = b'\n'.join(x for x in scan['map.toml'].split(b'\n') if not x.startswith(b'completion='))
    scan['clippy.toml'] = (here / 'clippy-jsonl.toml').read_bytes()
    def span(file, start, end, primary):
        return dict(file_name=file, byte_start=start, byte_end=end, is_primary=primary)
    scan['clippy.jsonl'] = b'\n'.join([encoded(dict(reason='compiler-message',package_id='demo',target=dict(name='demo'),message=dict(code=dict(code='clippy::needless_bool'),level='warning',message='remove the boolean branch',spans=[span('a.rs',4,8,True),span('b.rs',3,5,True),span('c.rs',1,2,False)]))),encoded(dict(reason='build-finished',success=True))])
    scan.update({'a.rs':b'fn alpha() {}', 'b.rs':b'fn beta() {}', 'c.rs':b'#[expect(unused)]\nfn gamma() {}', 'win.rs':b'fn win() {}'})
    scan['classes.json']=encoded({'classes':[{'id':'J-TEST'}]})
    scan['scoped.toml']=b'''completed_subjects='$[*][reason="build-finished"].completed[*]:string'\n'''+scan['clippy.toml']
    diag,terminal=scan['clippy.jsonl'].splitlines()
    scan['scoped.jsonl']=diag+b'\n'+encoded(dict(json.loads(terminal),completed=['a.rs','b.rs','c.rs']))
    items=[dict(package='demo',source=binding(k,scan[k]),item=k.split('.')[0],start=0,end=len(scan[k]),targets=['windows' if k=='win.rs' else 'linux'],features=[]) for k in ['a.rs','b.rs','c.rs','win.rs']]
    baseline=[dict(package='demo',file=k,item=k.split('.')[0],lint='clippy::needless_bool') for k in ['b.rs','c.rs','win.rs']]
    scan['lint.json']=encoded(dict(report=binding('scoped.jsonl',scan['scoped.jsonl']),target='linux',features=[],items=items,baseline=baseline,classes=binding('classes.json',scan['classes.json']),suppressions=[dict(source=binding('c.rs',scan['c.rs']),start=0,end=17,**{'class':None})]))
    payload=json.loads((here.parent.parent/'tests/fixtures/native-proof.json').read_bytes())['payload']
    def proof_input(key,data):
        scan[key]=data
        return dict(id=key,format='raw',bytes=len(data),digest='sha256:'+hashlib.sha256(data).hexdigest())
    src=proof_input('source.rs',b'fn prop() -> bool {true}')
    agreement=proof_input('agreement.txt',b'Sampled cases: 12; agreement domain is not exhaustive.')
    payload.update(model=proof_input('model.lean',b'theorem prop : True := True.intro'),disposition='proved',inputs=[src],effective_configuration=src['digest'])
    payload['execution']['observation']=agreement
    scan['proof.json']=encoded(payload)
    scan['suite.xml'] = b'<testsuites tests="1"><testsuite name="A" tests="1"><testcase name="tests::parse" classname="A"><flakyFailure/></testcase></testsuite></testsuites>'
    scan['list.json'] = encoded({'rust-suites': {b: {'binary-id': b, 'status': 'listed', 'testcases':{'tests::parse':{'filter-match':{'status':'matches'}}}} for b in 'AB'}})
    scan['discovery.json'] = encoded({
        'format': 'critx.test-discovery/1', 'producer': 'fixture-runner',
        'suites': [
            {'suite': 'A', 'status': 'listed', 'cases': [
                {'classname': 'A', 'name': 'tests::parse', 'ignored': False}
            ]},
            {'suite': 'B', 'status': 'skipped', 'cases': []}
        ]
    })
    save(root/'reports',scan)

    fixtures = here.parent.parent/'tests'/'fixtures'/'lifecycle'
    # Rebind a real typed plan; no dispatch or tool execution.
    files = {p.name:p.read_bytes() for p in fixtures.iterdir() if p.is_file()}
    files['repo/src/lib.rs']=b'B'
    plan=json.loads(files['plan.json']); template=json.loads(files['run.json']);sel=template['selection'];t=template['tool_receipt']
    files['suite.xml']=b'<testsuite name="A" tests="1"><testcase name="tests::parse"/></testsuite>'
    files['list.json']=encoded({'rust-suites':{'A':{'binary-id':'A','status':'listed','testcases':{'tests::parse':{}}}}})
    files['requested.json']=encoded({'requested':{'os':'linux','architecture':'x86_64','variables':{'LC_ALL':'C'},'seed':42}})
    files['observed.json']=encoded({'observed':{'os':'linux','architecture':'x86_64','variables':{'LC_ALL':'C'},'seed':42}})
    files['tool.toml']=b'id="tests"\nreader="nextest-junit"\npolicy="required-tests-passed"\n'
    files['policy.json']=encoded({'format':'critx-cert-policy/1','release':'Hephaestus','criteria':[{'id':'tests','check':'binding_matches','path':'suite.xml'}]})
    def ref(k,f): return dict(**binding(k,files[k]),format=f)
    keys=['list.json','requested.json','tool.toml','policy.json','repo/src/lib.rs'];files['inputs.json']=inventory({k:files[k] for k in keys})
    template['inputs']=ref('inputs.json','critx.inventory/1');sel.update(reader={'id':'nextest-junit','version':'0.2.0','build':'critx-cert@0.2.0'},expected_members=['list.json'],required_outputs=['report']);sel['inputs']['environment']=['requested.json'];t['inputs']=sel['inputs'];t['outputs']={'report':['suite.xml'],'environment-observation':['observed.json']};template['outputs']=[binding(k,files[k]) for k in ['observed.json','suite.xml']];
    plan['cells']=[dict(plan['cells'][0],id=f'cell-{n}') for n in range(1,11)]
    check=plan['criteria'][0]['checks'][0];check.update(predicate='required-tests-passed',definition=binding('tool.toml',files['tool.toml']),policy=ref('policy.json','critx-cert-policy/1'))
    plan['context']['catalog']=[binding('tool.toml',files['tool.toml'])];files['plan.json']=encoded(plan);template['plan']=ref('plan.json','critx.plan/1')
    for n in range(1,10): files[f'run-{n}.json']=encoded(dict(template,id=f'verify-{n}',cell_id=f'cell-{n}'))
    files['original.json']=encoded(dict(template,id='original',cell_id='cell-1'))
    save(root/'runs',files);save(root/'baseline',dict(files,**{'repo/src/lib.rs':b'A'}))
    missing=dict(files, **{'suite.xml':scan['suite.xml'],'list.json':scan['list.json']})
    missing['inputs.json']=inventory({k:missing[k] for k in keys})
    missing['run-1.json']=encoded(dict(json.loads(files['run-1.json']),
        inputs=dict(binding('inputs.json',missing['inputs.json']),format='critx.inventory/1'),
        outputs=[binding(k,missing[k]) for k in ['observed.json','suite.xml']]))
    save(root/'zero-exit',missing)
    for variant in ['missing-env','self-env','different-env','changed-report','missing-role']:
        modified=files.copy()
        current=json.loads(files['run-1.json'])
        if variant=='self-env':
            current['tool_receipt']['outputs']['environment-observation']=['requested.json']
            current['outputs'].append(binding('requested.json',files['requested.json']))
        elif variant=='missing-role':
            current['tool_receipt']['outputs']['report']=['observed.json']
        elif variant=='changed-report':
            modified['suite.xml']=b'\n'+files['suite.xml']
        else:
            obs=json.loads(files['observed.json'])
            if variant=='missing-env': del obs['observed']['os']
            else: obs['observed']['os']='other'
            modified['observed.json']=encoded(obs)
        current['outputs']=[binding(b['key'],modified[b['key']]) for b in current['outputs']]
        modified['run-1.json']=encoded(current);save(root/variant,modified)
    # Two valid proof outputs on the same target; neither is the scheduled test.
    files['proof-a.json']=scan['proof.json'];files['proof-b.json']=scan['proof.json']
    files['proof-tool.toml']=b'id="model"\n'
    proof_sel=dict(sel,catalog_entry='proof-tool.toml',required_outputs=['proof'])
    proof_keys=keys+['proof-tool.toml'];files['proof-inputs.json']=inventory({k:files[k] for k in proof_keys})
    body=dict(template,id='model-proof',selection=proof_sel,inputs=ref('proof-inputs.json','critx.inventory/1'),outputs=[binding(k,files[k]) for k in ['proof-a.json','proof-b.json','observed.json']],tool_receipt=dict(t,outputs={'proof':['proof-a.json','proof-b.json'],'environment-observation':['observed.json']}))
    files['proof-run.json']=encoded(body)
    save(root/'proofs',files)
    if guidelines:
        g=Path(guidelines);idx=json.loads((g/'guidelines.json').read_bytes());keys={'guidelines.json',*idx['schemas'].values(),*idx['checks'].values(),*idx['chapters'],*idx['profiles'],idx['upstream']['file'],idx['upstream']['decisions'],idx['upstream']['licence_file'],idx['release_policy'],idx['lints']}
        for v in idx['records'].values():keys.update(v if isinstance(v,list) else [v])
        data={k:(g/k).read_bytes() for k in keys if (g/k).resolve().is_relative_to(g.resolve())};data['base.json']=data[idx['checks']['policy']];save(root/'guidelines',data)
        upstream=idx['upstream']['file'];adoption=idx['upstream']['decisions'];policy=idx['checks']['policy']
        new_source=data[upstream]+b'\nRevision example.\n'
        next_pin=hashlib.sha256(new_source).hexdigest();commit='ab'*20
        idx['upstream'].update(commit=commit,sha256=next_pin)
        proposal=dict(data,**{'guidelines.json':encoded(idx)})
        save(root/'proposal-only',proposal)
        proposal[adoption]=encoded(dict(json.loads(data[adoption]),commit=commit))
        proposal[upstream]=new_source
        case=idx['checks']['assurance_case']
        old_pin=b'sha256:'+hashlib.sha256(data[upstream]).hexdigest().encode()
        proposal[case]=data[case].replace(old_pin, b'sha256:'+next_pin.encode())
        base=json.loads(data['base.json'])
        for criterion in base['criteria']:
            if criterion['id']=='pin-digest':criterion['expected']=next_pin
            if criterion['id'] in ['pin-commit','pin-commit-decisions']:criterion['expected']=commit
        proposal['base.json']=proposal[policy]=encoded(base)
        save(root/'planned-pin',proposal)
        base['criteria']=[c for c in base['criteria'] if c['id']!='pin-digest']
        proposal[policy]=encoded(base)
        save(root/'removed-obligation',proposal)

if __name__=='__main__': prepare(Path(sys.argv[1]),*sys.argv[2:])
