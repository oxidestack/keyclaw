#!/usr/bin/env python3
"""Measure the top-level module graph of a Rust crate.

An edge A -> B exists when a file of top-level module A names `crate::B` (in a `use` path, a `use crate::{..}`
group or an expression path), or when a direct child file of the crate root (`src/a.rs`) names `super::B`.
Comments and string literals are stripped first. Edge weight = number of distinct (file, item path) pairs, where the
item path is `B::rest::of::path` as written; that is roughly the number of names a move must rewire.

Usage: modgraph.py <src-dir> [--edges A B] [--json]
  default      : modules with line counts, the edge list with weights, SCCs (Tarjan) and a topological order of the
                 condensation.
  --edges A B  : every item path A uses from B, with the files that use it.
  --layers F   : F lists crates bottom-up, one per line `crate: mod mod ...` (`#` comments). Prints each crate's
                 size, then every back-edge (a module using a module of a crate above its own, or of a crate in
                 neither's dependency chain) with its item paths and file counts, summed per crate pair.
  --brief      : with --layers: the same without the per-edge item paths, and a one-line summary.
  --check BASE : with --layers and --breaks (the gate, `make layering-check`): print the figures and exit 1 when a
                 module is in no crate, a back-edge use is in no break, or the uses exceed the number in BASE (a file
                 holding `uses <n>`; lowering it after a cut is part of the cut's commit).
  --breaks B   : with --layers: B assigns every back-edge use to a break, one rule per line
                 `<break-id> <item-path-prefix> [<using-file-prefix>]` (first match wins; `#` comments). Prints the
                 weight and module edges per break and every use no rule covers (the design is complete at zero).
"""
import json
import os
import re
import sys
from collections import defaultdict

STR_OR_COMMENT = re.compile(
    r'//[^\n]*'                      # line comment (incl. doc comments)
    r'|/\*.*?\*/'                    # block comment (not nested; good enough here)
    r'|b?r(#*)".*?"\1'               # raw string
    r'|b?"(?:\\.|[^"\\])*"'          # string
    r"|b?'(?:\\.|[^'\\])'",          # char literal (not lifetimes: those have no closing quote)
    re.S,
)


def strip(src):
    return STR_OR_COMMENT.sub(lambda m: '\n' * m.group(0).count('\n'), src)


def top_module(rel):
    parts = rel.split(os.sep)
    head = parts[0]
    if head.endswith('.rs'):
        head = head[:-3]
    return head


def expand_use_groups(text):
    """Turn `crate::{a::{b, c}, d}` into `crate::a::b crate::a::c crate::d` (one level of recursion per pass)."""
    pat = re.compile(r'((?:crate|super)(?:::\w+)*)::\{([^{}]*)\}')
    for _ in range(6):
        new = pat.sub(lambda m: ' '.join(
            f"{m.group(1)}::{p.strip()}" for p in m.group(2).split(',') if p.strip()), text)
        if new == text:
            break
        text = new
    return text


PATH = re.compile(r'\b(crate|super)((?:\s*::\s*(?:\w+|\*))+)')


def scan(src_dir):
    modules = {}
    lines = defaultdict(int)
    uses = defaultdict(lambda: defaultdict(set))  # A -> B -> {(file, path)}
    for root, _, files in os.walk(src_dir):
        for f in files:
            if not f.endswith('.rs'):
                continue
            full = os.path.join(root, f)
            rel = os.path.relpath(full, src_dir)
            if rel in ('lib.rs', 'main.rs'):
                continue
            a = top_module(rel)
            with open(full, encoding='utf-8') as fh:
                raw = fh.read()
            lines[a] += raw.count('\n')
            text = expand_use_groups(strip(raw))
            depth = rel.count(os.sep)  # 0: src/a.rs, where super:: is the crate root
            for m in PATH.finditer(text):
                segs = [s.strip() for s in m.group(2).split('::') if s.strip()]
                if m.group(1) == 'super':
                    if depth != 0 and not (depth == 1 and f == 'mod.rs'):
                        continue
                    while segs and segs[0] == 'super':
                        segs = segs[1:]
                if not segs:
                    continue
                b = segs[0]
                if b in ('self', '*'):
                    continue
                if b == a:
                    continue
                uses[a][b].add((rel, '::'.join(segs)))
            modules[a] = True
    for a in list(uses):
        for b in list(uses[a]):
            if b not in modules:
                del uses[a][b]  # a macro or crate-root item, not a module
    return sorted(modules), lines, uses


def tarjan(nodes, adj):
    index, low, on, stack, out = {}, {}, set(), [], []
    counter = [0]

    def strong(v):
        index[v] = low[v] = counter[0]
        counter[0] += 1
        stack.append(v)
        on.add(v)
        for w in adj.get(v, ()):
            if w not in index:
                strong(w)
                low[v] = min(low[v], low[w])
            elif w in on:
                low[v] = min(low[v], index[w])
        if low[v] == index[v]:
            comp = []
            while True:
                w = stack.pop()
                on.discard(w)
                comp.append(w)
                if w == v:
                    break
            out.append(sorted(comp))

    sys.setrecursionlimit(10000)
    for v in nodes:
        if v not in index:
            strong(v)
    return out  # reverse topological order (sinks first)


def load_breaks(path):
    rules = []
    for ln in open(path, encoding='utf-8'):
        ln = ln.split('#')[0].split()
        if ln:
            rules.append((ln[0], ln[1], ln[2] if len(ln) > 2 else ''))
    return rules


def classify(rules, item, rel):
    for bid, pre, fpre in rules:
        if (item == pre or item.startswith(pre + '::') or (pre.endswith('*') and item.startswith(pre[:-1]))) \
                and rel.startswith(fpre):
            return bid
    return None


def layers(path, mods, lines, uses, breaks_path=None):
    order, crate_of = [], {}
    for ln in open(path, encoding='utf-8'):
        ln = ln.split('#')[0].strip()
        if not ln:
            continue
        name, ms = ln.split(':', 1)
        order.append(name.strip())
        for m in ms.split():
            crate_of[m] = name.strip()
    missing = [m for m in mods if m not in crate_of]
    result = {'unassigned_modules': missing, 'unclassified': [], 'uses': 0, 'edges': 0}
    if missing:
        print('# unassigned modules:', ' '.join(missing))
    rank = {c: i for i, c in enumerate(order)}
    print('# crates bottom-up: lines, modules')
    for c in order:
        ms = sorted(m for m in mods if crate_of.get(m) == c)
        print(f"{c}\t{sum(lines[m] for m in ms)}\t{' '.join(ms)}")
    pair = defaultdict(int)
    print('\n# back-edges: A (crate) -> B (crate) weight; item path, files')
    for a in mods:
        for b in sorted(uses[a]):
            ca, cb = crate_of.get(a), crate_of.get(b)
            if ca is None or cb is None or ca == cb or rank[cb] < rank[ca]:
                continue
            w = len(uses[a][b])
            result['edges'] += 1
            result['uses'] += w
            pair[(ca, cb)] += w
            print(f"\n{a} ({ca}) -> {b} ({cb}) {w}")
            by_path = defaultdict(set)
            for rel, p in uses[a][b]:
                by_path[p].add(rel)
            for p in sorted(by_path):
                print(f"    {p}\t{len(by_path[p])}")
    print('\n# back-edge weight per crate pair')
    for (ca, cb), w in sorted(pair.items(), key=lambda kv: (rank[kv[0][0]], rank[kv[0][1]])):
        print(f"{ca} -> {cb}\t{w}")
    print(f"total\t{sum(pair.values())}")
    if not breaks_path:
        return result
    rules = load_breaks(breaks_path)
    weight, edges, unclassified = defaultdict(int), defaultdict(set), []
    for a in mods:
        for b in uses[a]:
            ca, cb = crate_of.get(a), crate_of.get(b)
            if ca is None or cb is None or ca == cb or rank[cb] < rank[ca]:
                continue
            for rel, p in sorted(uses[a][b]):
                bid = classify(rules, p, rel)
                if bid is None:
                    unclassified.append(f"{a} -> {p}  ({rel})")
                else:
                    weight[bid] += 1
                    edges[bid].add(f"{a}->{b}")
    print('\n# per break: weight (file x item uses), module edges')
    for bid in sorted(weight):
        print(f"{bid}\t{weight[bid]}\t{' '.join(sorted(edges[bid]))}")
    print(f"\n# unclassified: {len(unclassified)}")
    for u in unclassified:
        print('  ' + u)
    result['unclassified'] = unclassified
    return result


def read_baseline(path):
    for ln in open(path, encoding='utf-8'):
        ln = ln.split('#')[0].split()
        if len(ln) == 2 and ln[0] == 'uses':
            return int(ln[1])
    raise SystemExit(f"{path}: no `uses <n>` line")


def check(result, baseline):
    """The gate: returns the problems (empty when it passes) and prints the figures."""
    problems = []
    if result['unassigned_modules']:
        problems.append('modules in no crate: ' + ' '.join(result['unassigned_modules']))
    if result['unclassified']:
        problems.append(f"{len(result['unclassified'])} back-edge uses in no break (add them to breaks.txt)")
    if result['uses'] > baseline:
        problems.append(f"back-edge uses rose to {result['uses']}, baseline {baseline}")
    print(f"layering: {result['edges']} module edges, {result['uses']} uses, "
          f"{len(result['unclassified'])} unassigned, baseline {baseline}"
          + (f", {baseline - result['uses']} below it (lower the baseline)" if result['uses'] < baseline else ''))
    for p in problems:
        print('layering: ' + p)
    return problems


def main():
    args = sys.argv[1:]
    src = args[0]
    mods, lines, uses = scan(src)
    if '--edges' in args:
        i = args.index('--edges')
        a, b = args[i + 1], args[i + 2]
        by_path = defaultdict(set)
        for rel, path in uses[a][b]:
            by_path[path].add(rel)
        for path in sorted(by_path):
            print(f"{path}\t{len(by_path[path])}\t{' '.join(sorted(by_path[path]))}")
        return
    if '--layers' in args:
        brk = args[args.index('--breaks') + 1] if '--breaks' in args else None
        if '--check' in args:
            import contextlib
            import io
            base = read_baseline(args[args.index('--check') + 1])
            with contextlib.redirect_stdout(io.StringIO()):
                result = layers(args[args.index('--layers') + 1], mods, lines, uses, brk)
            sys.exit(1 if check(result, base) else 0)
        if '--brief' in args:  # without the per-edge item paths
            import contextlib
            import io
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                result = layers(args[args.index('--layers') + 1], mods, lines, uses, brk)
            skip = False
            for ln in buf.getvalue().splitlines():
                if ln.startswith('# back-edges:'):
                    skip = True
                elif ln.startswith('# back-edge weight'):
                    skip = False
                if not skip:
                    print(ln)
            print(f"\n{result['edges']} module edges point up, {result['uses']} uses, "
                  f"{len(result['unclassified'])} unassigned to a break")
            return
        layers(args[args.index('--layers') + 1], mods, lines, uses, brk)
        return
    adj = {a: sorted(uses[a]) for a in mods}
    sccs = tarjan(mods, adj)
    if '--json' in args:
        json.dump({'lines': lines, 'edges': {a: {b: len(uses[a][b]) for b in uses[a]} for a in uses},
                   'sccs': sccs}, sys.stdout, indent=1, sort_keys=True)
        return
    print(f"# modules: {len(mods)}, lines: {sum(lines.values())}")
    for a in sorted(mods, key=lambda m: -lines[m]):
        print(f"{a}\t{lines[a]}\tout={len(uses[a])}\tin={sum(1 for x in mods if a in uses[x])}")
    print("\n# edges A -> B (weight = distinct file x item-path uses)")
    for a in mods:
        for b in sorted(uses[a]):
            print(f"{a} -> {b}\t{len(uses[a][b])}")
    print("\n# SCCs, sinks first")
    for c in sccs:
        print(f"{len(c)}\t{sum(lines[m] for m in c)}\t{' '.join(c)}")


if __name__ == '__main__':
    main()
