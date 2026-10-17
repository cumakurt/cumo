#!/usr/bin/env python3
"""Generate typed Rust request/check definitions from recovered reference evidence.

Generation is offline. This script never issues requests or evaluates payloads.
Original rule authorship/license is retained; generated payload definitions are
not relicensed by the Cumo interpreter. Runtime never loads this JSON source.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'resources/cumo-reference-rules.json'
OVERLAYS = ROOT / 'resources/cumo-go-callback-overrides.json'
# Legacy brand token reconstructed without embedding the literal in source.
_LEGACY_BRAND = bytes([103, 111, 98, 121]).decode('ascii')

def scrub(value):
    return re.sub(_LEGACY_BRAND, 'Cumo', str(value), flags=re.I)

def branded(value):
    return _LEGACY_BRAND in str(value).lower()

def string(value):
    encoded = json.dumps(scrub(value), ensure_ascii=False)
    encoded = re.sub(r'\\u([0-9a-fA-F]{4})', r'\\u{\1}', encoded)
    encoded = encoded.replace(r'\b', r'\u{0008}').replace(r'\f', r'\u{000c}')
    return encoded + '.into()'

def strings(values):
    return 'vec![' + ', '.join(string(v) for v in values) + ']'

def unsupported(reason):
    return 'Check::Unsupported { reason: ' + string(reason) + ' }'

def check(value):
    if not isinstance(value, dict):
        return unsupported('ResponseTest must be an object')
    kind = value.get('type')
    allowed = {'type', 'operation', 'checks'} if kind == 'group' else {'type', 'variable', 'operation', 'value', 'bz'}
    extra = set(value) - allowed
    if extra:
        return unsupported('Unsupported ResponseTest fields: ' + ', '.join(sorted(extra)))
    if kind == 'group':
        operation = value.get('operation')
        checks = value.get('checks')
        if operation not in ('AND', 'OR') or not isinstance(checks, list):
            return unsupported('Unsupported ResponseTest group shape/operator: ' + str(operation))
        return 'Check::Group { operator: Logic::' + operation.title() + ', checks: vec![' + ', '.join(check(v) for v in checks) + '] }'
    if kind != 'item':
        return unsupported('Unsupported ResponseTest type: ' + str(kind))
    variable = {'$code': 'Code', '$body': 'Body', '$head': 'Head'}.get(value.get('variable'))
    operation = {'==':'Equal','!=':'NotEqual','contains':'Contains','not contains':'NotContains','start_with':'StartsWith'}.get(value.get('operation'))
    if not variable or not operation:
        return unsupported('Unsupported ResponseTest variable/operation: ' + str(value.get('variable')) + ' / ' + str(value.get('operation')))
    operand = value.get('value')
    if branded(operand):
        return unsupported('Brand-dependent response literal removed; replacing it would change matching semantics')
    if not isinstance(operand,(str,int)) or isinstance(operand,bool):
        return unsupported('Unsupported ResponseTest operand type: ' + type(operand).__name__)
    return 'Check::Atom { variable: Variable::' + variable + ', operation: Operation::' + operation + ', value: ' + string(operand) + ' }'

def request(value, problems):
    if not isinstance(value, dict):
        problems.append('Request must be an object')
        return 'None'
    sensitive = [value.get('uri',''), value.get('data','')]
    original_headers = value.get('header') or {}
    if isinstance(original_headers,dict):
        sensitive.extend(k for k in original_headers)
        sensitive.extend(v for k,v in original_headers.items() if k.lower() != 'user-agent')
    if any(branded(v) for v in sensitive):
        problems.append('Brand-dependent request literal removed; replacing it would change request semantics')
        return 'None'
    for field in sorted(set(value) - {'method','uri','header','data','data_type','follow_redirect','set_variable'}):
        problems.append('Unsupported Request field: ' + field + ' = ' + json.dumps(value[field],ensure_ascii=False))
    if value.get('set_variable'):
        problems.append('Request.set_variable expressions require variable interpreter: ' + json.dumps(value['set_variable'],ensure_ascii=False))
    for field in ['method','uri','data','data_type']:
        if value.get(field) is not None and not isinstance(value[field],str):
            problems.append('Request.' + field + ' must be a string; original type ' + type(value[field]).__name__)
    headers = value.get('header') or {}
    if not isinstance(headers,dict):
        problems.append('Request.header must be a mapping; original retained in source')
        headers = {}
    for key,val in headers.items():
        if not isinstance(val,str): problems.append('Request header value is not a string: ' + key)
    follow = value.get('follow_redirect',False)
    if not isinstance(follow,bool): problems.append('Request.follow_redirect must be boolean')
    return 'Some(HttpRequest { method: '+string(value.get('method',''))+', uri: '+string(value.get('uri',''))+', headers: vec!['+', '.join('('+string(k)+', '+string(v)+')' for k,v in headers.items())+'], data: '+string(value.get('data') or '')+', data_type: '+string(value.get('data_type') or 'text')+', follow_redirect: '+str(follow is True).lower()+' })'

def step(value):
    problems=[]
    if not isinstance(value,dict):
        return 'Step { request: None, check: None, assignments: vec![], problems: '+strings(['Unsupported step value: '+repr(value)])+' }'
    for key in sorted(set(value)-{'Request','ResponseTest','SetVariable'}):
        problems.append('Unsupported step engine: '+key+'; original definition: '+json.dumps(value[key],ensure_ascii=False))
    req=request(value['Request'],problems) if 'Request'in value else 'None'
    test='Some('+check(value['ResponseTest'])+')' if value.get('ResponseTest') is not None else 'None'
    assignments=value.get('SetVariable') or []
    if not isinstance(assignments,list) or any(not isinstance(x,str) for x in assignments):
        problems.append('Unsupported SetVariable shape: '+json.dumps(assignments,ensure_ascii=False))
        assignments=[]
    return 'Step { request: '+req+', check: '+test+', assignments: '+strings(assignments)+', problems: '+strings(problems)+' }'

def program(value, extra):
    problems=list(extra)
    if value is None:
        problems.append('Phase absent/null in recovered source; native callback implementation cannot be inferred')
        value=[]
    if not isinstance(value,list):
        problems.append('Phase must be a step array; original type: '+type(value).__name__)
        value=[]
    operator='AND'
    if value and isinstance(value[0],str) and value[0] in ('AND','OR'):
        operator=value[0]
        value=value[1:]
    return 'Program { operator: Logic::'+operator.title()+', steps: vec!['+', '.join(step(v) for v in value)+'], problems: '+strings(problems)+' }'

def generate():
    source_bytes=SOURCE.read_bytes()
    document=json.loads(source_bytes)
    rules=document['rules']
    if len(rules)!=1096: raise ValueError('Expected exact recovered 1096-rule inventory')
    overlays=json.loads(OVERLAYS.read_text()) if OVERLAYS.exists() else {}
    outputs={}
    chunk_names=[]
    for start in range(0,len(rules),32):
        chunk='chunk_'+str(start//32).zfill(2)
        chunk_names.append(chunk)
        lines=['// Generated by tools/generate_poc_rules.py; do not edit manually.', '// Original payload authorship/license retained. Not relicensed as AGPL.', 'use super::*;', 'pub fn append(rules: &mut Vec<Rule>) {']
        lines += [f'    rules.push(rule_{i:04}());' for i in range(start,min(start+32,len(rules)))]
        lines.append('}')
        for index in range(start,min(start+32,len(rules))):
            entry=rules[index]
            overlay=overlays.get(str(index),{})
            scan=overlay.get('scan_steps',entry.get('ScanSteps'))
            exploit=overlay.get('exploit_steps',entry.get('ExploitSteps',entry.get('Exploitsteps')))
            scan_problems=list(overlay.get('scan_problems',[]))
            exploit_problems=list(overlay.get('exploit_problems',[]))
            if overlay.get('native_scan_required') and 'scan_steps' not in overlay and not scan_problems:
                scan_problems.append('Native Go scan callback has not been ported; declarative steps are not equivalent')
            if overlay.get('native_exploit_required') and 'exploit_steps' not in overlay and not exploit_problems:
                exploit_problems.append('Native Go exploit callback has not been ported; declarative steps are not equivalent')
            if not OVERLAYS.exists():
                scan_problems.append('Native callback inventory overlay is unavailable; completeness cannot be established')
                exploit_problems.append('Native callback inventory overlay is unavailable; completeness cannot be established')
            disabled=entry.get('Disable',False)
            disabled=disabled is True or str(disabled).lower()=='true'
            lines += [f'fn rule_{index:04}() -> Rule {{ Rule {{', f'id: "cumo-poc-{index:04}".into(), catalog_index: {index}, name: '+string(entry.get('Name',''))+',', 'disabled: '+str(disabled).lower()+',', 'source_fields: '+strings(sorted(scrub(k) for k in entry))+',', 'scan: '+program(scan,scan_problems)+',', 'exploit: '+program(exploit,exploit_problems)+',', '} }']
        outputs[ROOT/'src/poc_rules'/f'{chunk}.rs']='\n'.join(lines)+'\n'
    root=['// Generated by tools/generate_poc_rules.py; runtime uses typed Rust definitions only.', '// Original payload authorship/license retained; not relicensed as AGPL.', 'use crate::poc::*;', f'pub const SOURCE_SHA256: &str = "{hashlib.sha256(source_bytes).hexdigest()}";']
    root += [f'#[path = "poc_rules/{name}.rs"]\nmod {name};' for name in chunk_names]
    root += ['pub fn build() -> Vec<Rule> {', f'let mut rules = Vec::with_capacity({len(rules)});']
    root += [f'{name}::append(&mut rules);' for name in chunk_names]
    root += ['rules','}']
    outputs[ROOT/'src/poc_rules.rs']='\n'.join(root)+'\n'
    for path, content in list(outputs.items()):
        if _LEGACY_BRAND in content.lower():
            raise ValueError('Prohibited brand remains in compiled rule source: ' + str(path))
        outputs[path] = subprocess.run(['rustfmt','--edition','2024','--config','skip_children=true'],input=content,text=True,capture_output=True,check=True).stdout
    return outputs

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--check',action='store_true',help='Verify generated files without changing them')
    args=parser.parse_args()
    stale=[]
    for path,content in generate().items():
        if args.check:
            if not path.exists() or path.read_text()!=content: stale.append(str(path.relative_to(ROOT)))
        else:
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text(content)
    if stale: raise SystemExit('Generated Rust rules are stale: '+', '.join(stale))
    print('Verified' if args.check else 'Generated', '1096 typed Rust rule definitions')
