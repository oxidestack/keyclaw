#!/usr/bin/env python3
"""Inherent impls and trait impls that a crate split must respect (orphan rule, inherent impls).

Lists `impl Type {` blocks whose Type is defined (struct/enum/type/union) only in another top-level module, and
`impl Trait for Type` where both Trait and Type are defined outside the implementing module.
Name-based (no type resolution): a hit is a candidate to check, not a proof. Usage: impls.py <src-dir>
"""
import os, re, sys, importlib.util
from collections import defaultdict
here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location('mg', os.path.join(here, 'modgraph.py'))
mg = importlib.util.module_from_spec(spec); spec.loader.exec_module(mg)
src = sys.argv[1]
defs = defaultdict(set); texts = {}
for root, _, files in os.walk(src):
    for f in files:
        if not f.endswith('.rs'): continue
        full = os.path.join(root, f); rel = os.path.relpath(full, src)
        if rel in ('lib.rs', 'main.rs'): continue
        t = mg.strip(open(full, encoding='utf-8').read()); texts[rel] = t
        for m in re.finditer(r'\b(?:struct|enum|union|trait|type)\s+([A-Z]\w*)', t):
            defs[m.group(1)].add(mg.top_module(rel))
inh = re.compile(r'\bimpl(?:\s*<[^>{]*>)?\s+(?:[\w:]+::)?([A-Z]\w*)(?:<[^{]*>)?\s*\{')
tr = re.compile(r'\bimpl(?:\s*<[^>{]*>)?\s+(?:[\w:]+::)?([A-Z]\w*)(?:<[^{]*?>)?\s+for\s+(?:[\w:]+::)?([A-Z]\w*)')
for rel, t in sorted(texts.items()):
    a = mg.top_module(rel)
    for m in inh.finditer(t):
        n = m.group(1)
        if defs.get(n) and a not in defs[n]:
            print(f"inherent\t{rel}\timpl {n}\tdefined in {' '.join(sorted(defs[n]))}")
    for m in tr.finditer(t):
        trait, ty = m.group(1), m.group(2)
        if defs.get(trait) and defs.get(ty) and a not in defs[trait] and a not in defs[ty]:
            print(f"orphan?\t{rel}\timpl {trait} for {ty}\t{' '.join(sorted(defs[trait]))} / {' '.join(sorted(defs[ty]))}")
