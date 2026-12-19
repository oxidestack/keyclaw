#!/usr/bin/env python3
"""Reads upstream Keycloak's JAX-RS resource classes and prints `src/metrics/resources.rs`.

Usage: python3 -I bin/gen-metrics-resources.py <keycloak-rs checkout> > src/metrics/resources.rs

Each resource class becomes its binary name (`ResourceClass.getClassName()`, which `KeycloakTracingCustomizer` puts in
`code.namespace`) and a list of entries: the Java method's name, its `@Path` value (empty without one), its HTTP methods
(empty for a sub-resource locator) and, for a locator, the class it returns. Annotations a class inherits from its
superclasses and interfaces are merged as JAX-RS inherits them. Locators returning `Object` or an interface are
resolved through OVERRIDES (read from each locator's body).
"""

import os
import re
import sys

ROOTS = [
    "services/src/main/java",
    "model/storage-services/src/main/java",
    "quarkus/runtime/src/main/java",
    "rest/admin-ui-ext/src/main/java",
]

HTTP = {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"}

# Locators whose declared return type is not the resource class (`Object`, an interface, a provider type): the
# classes upstream returns, by `<class>.<method>`.
OVERRIDES = {
    "RealmsResource.getProtocol": ["OIDCLoginProtocolService", "SamlService"],
    "RealmsResource.getAccountService": ["AccountLoader"],
    "RealmsResource.getAuthorizationService": ["AuthorizationService"],
    "RealmsResource.resolveRealmExtension": [],
    "AdminRoot.getServerInfo": ["ServerInfoAdminResource"],
    # `AdminRealmResourceProvider`: the stock image has only `ui-ext` (admin-ui-ext's `AdminExtResource`).
    "RealmAdminResource.extension": ["AdminExtResource"],
    # Chosen per request (`uri_template`): CORS preflight, the REST API for JSON, else the account console.
    "AccountLoader.getAccountService": ["AccountRestService", "AccountConsole"],
    "AccountLoader.getVersionedAccountRestService": ["AccountRestService"],
    "OIDCLoginProtocolService.resolveExtension": ["ParRootEndpoint", "CibaRootEndpoint"],
    "ClientRegistrationService.provider": [
        "DefaultClientRegistrationProvider",
        "OIDCClientRegistrationProvider",
        "AdapterInstallationClientRegistrationProvider",
        "EntityDescriptorClientRegistrationProvider",
    ],
    "IdentityBrokerService.getEndpoint": [
        "AbstractOAuth2IdentityProvider.Endpoint",
        "OIDCIdentityProvider.OIDCEndpoint",
        "KeycloakOIDCIdentityProvider.KeycloakEndpoint",
        "SAMLEndpoint",
        "TwitterIdentityProvider.Endpoint",
    ],
    "PolicyService.getResource": [],
}

# `@Path` values given as constants rather than literals: every `static final String X = "...";` upstream declares,
# by `X` and `Class.X` (filled by `load`).
CONSTANTS = {}
CONSTANT_ROOTS = ROOTS + ["core/src/main/java", "server-spi/src/main/java", "server-spi-private/src/main/java"]


def strip_comments(text):
    out = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"' or c == "'":
            if text.startswith('"""', i):
                j = text.index('"""', i + 3) + 3
                out.append(text[i:j])
                i = j
                continue
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            out.append(text[i : j + 1])
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def balanced(text, i, open_c, close_c):
    """Index after the bracket that closes the one at `i`."""
    depth = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
        elif c == open_c:
            depth += 1
        elif c == close_c:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def path_value(args):
    """A `@Path` value: a literal, a constant, or their concatenation (`"/{realmName}/" + DEFAULT_PATH_SUFFIX`)."""
    expr = (args or "").strip()
    if re.match(r"value\s*=", expr):
        expr = expr.split("=", 1)[1].strip()
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"|([\w.]+)', expr)
    value = []
    for literal, name in parts:
        if name:
            if name not in CONSTANTS:
                print(f"unresolved @Path constant: {name}", file=sys.stderr)
                return None
            value.append(CONSTANTS[name])
        else:
            value.append(literal.replace("\\\\", "\\"))
    return "".join(value) if parts else None


class Cls:
    def __init__(self, name):
        self.name = name
        self.path = None
        self.supers = []
        self.methods = []  # (name, http methods, path, return type, body)
        self.plain = set()  # unannotated method names (inherit their annotations)
        self.outer = None
        self.package = ""

    def binary_name(self):
        """`org.example.Outer$Inner`: the package, then the enclosing classes joined by `$`."""
        names = []
        c = self
        while c is not None:
            names.append(c.name)
            c = c.outer
        simple = "$".join(reversed(names))
        return f"{self.package}.{simple}" if self.package else simple


def parse(text, classes):
    text = strip_comments(text)
    pm = re.search(r"^\s*package\s+([\w.]+)\s*;", text, re.M)
    package = pm.group(1) if pm else ""
    i, n = 0, len(text)
    pending = []
    stack = []  # (class, brace depth at which its body opened)
    depth = 0
    while i < n:
        c = text[i]
        if c == "@" and re.match(r"@interface\b", text[i:]) is None:
            m = re.match(r"@([\w.]+)", text[i:])
            name = m.group(1).split(".")[-1]
            j = i + m.end()
            k = j
            while k < n and text[k] in " \t\r\n":
                k += 1
            args = None
            if k < n and text[k] == "(":
                e = balanced(text, k, "(", ")")
                args = text[k + 1 : e - 1]
                j = e
            pending.append((name, args))
            i = j
            continue
        if c in "{};":
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if stack and stack[-1][1] == depth + 1:
                    stack.pop()
            pending = []
            i += 1
            continue
        if c == '"' or c == "'":
            i += 1
            while i < n and text[i] != c:
                i += 2 if text[i] == "\\" else 1
            i += 1
            continue
        if c.isalpha() or c == "_":
            # A declaration: read up to the first `(`, `{`, `;` or `=`.
            m = re.match(r"[^({;=}]*", text[i:])
            head = m.group(0)
            end = i + m.end()
            stop = text[end] if end < n else ";"
            cm = re.search(r"\b(class|interface|enum|record)\s+(\w+)", head)
            if cm and stop in "{(":
                cls = Cls(cm.group(2))
                cls.package = package
                for name, args in pending:
                    if name == "Path":
                        cls.path = path_value(args)
                ext = re.search(r"\bextends\s+([\w<>,.\s]+?)(?:\bimplements\b|$)", head)
                imp = re.search(r"\bimplements\s+([\w<>,.\s]+)$", head)
                for group in (ext, imp):
                    if group:
                        for s in re.sub(r"<[^<>]*>", "", group.group(1)).split(","):
                            s = s.strip().split(".")[-1]
                            if s:
                                cls.supers.append(s)
                classes.setdefault(cls.name, cls)
                if stack:
                    cls.outer = stack[-1][0]
                    classes[f"{stack[-1][0].name}.{cls.name}"] = cls
                if stop == "(":
                    end = balanced(text, end, "(", ")")
                    end = text.index("{", end)
                stack.append((cls, depth + 1))
                depth += 1
                pending = []
                i = end + 1
                continue
            if stop == "(" and stack and stack[-1][1] == depth:
                words = re.sub(r"<[^<>]*(?:<[^<>]*>[^<>]*)*>", " ", head).split()
                words = [w for w in words if w not in ("public", "protected", "private", "static", "final",
                                                      "abstract", "default", "synchronized")]
                if len(words) >= 2:
                    mname, rtype = words[-1], words[-2].split(".")[-1]
                    pe = balanced(text, end, "(", ")")
                    # The body, for the overrides' benefit (and to skip it).
                    k = pe
                    while k < n and text[k] not in "{;":
                        k += 1
                    body = ""
                    if k < n and text[k] == "{":
                        be = balanced(text, k, "{", "}")
                        body = text[k:be]
                        k = be
                    else:
                        k += 1
                    https = sorted({name for name, _ in pending if name in HTTP})
                    path = next((path_value(a) for name, a in pending if name == "Path"), None)
                    owner = stack[-1][0]
                    if https or path is not None:
                        owner.methods.append((mname, https, path, rtype, body))
                    else:
                        owner.plain.add(mname)
                    pending = []
                    i = k
                    continue
            pending = []
            i = end
            continue
        i += 1


def load_constants(repo):
    for root in CONSTANT_ROOTS:
        base = os.path.join(repo, "upstream/keycloak", root)
        for dirpath, _, files in os.walk(base):
            for f in files:
                if not f.endswith(".java"):
                    continue
                with open(os.path.join(dirpath, f), encoding="utf-8") as fh:
                    text = fh.read()
                cls = f[:-5]
                for m in re.finditer(r'\bString\s+(\w+)\s*=\s*"((?:[^"\\]|\\.)*)"\s*;', text):
                    CONSTANTS.setdefault(m.group(1), m.group(2))
                    CONSTANTS[f"{cls}.{m.group(1)}"] = m.group(2)


def load(repo):
    load_constants(repo)
    classes = {}
    for root in ROOTS:
        base = os.path.join(repo, "upstream/keycloak", root)
        for dirpath, _, files in os.walk(base):
            for f in files:
                if f.endswith(".java"):
                    with open(os.path.join(dirpath, f), encoding="utf-8") as fh:
                        text = fh.read()
                    if "jakarta.ws.rs" not in text and "javax.ws.rs" not in text:
                        continue
                    parse(text, classes)
    return classes


def entries(classes, name, seen=None):
    """The class's JAX-RS methods, its own first, then what it inherits (by method name)."""
    seen = seen or set()
    if name in seen or name not in classes:
        return []
    seen.add(name)
    cls = classes[name]
    own = list(cls.methods)
    names = {m[0] for m in own}
    for s in cls.supers:
        for m in entries(classes, resolve_super(classes, cls, s), seen):
            if m[0] not in names:
                own.append(m)
                names.add(m[0])
    return own


def resolve_super(classes, cls, name):
    """A nested class's superclass named relative to its outer class or the outer class's superclasses."""
    outer = cls.outer
    while outer is not None:
        for scope in [outer.name] + outer.supers:
            if f"{scope}.{name}" in classes:
                return f"{scope}.{name}"
        outer = outer.outer
    return name


def main():
    repo = sys.argv[1]
    classes = load(repo)
    roots = [c for k, c in classes.items() if k == c.name and c.path is not None and entries(classes, c.name)]
    reachable = {}
    queue = [c.name for c in roots]
    unresolved = []
    while queue:
        name = queue.pop(0)
        if name in reachable:
            continue
        rows = []
        for mname, https, path, rtype, body in entries(classes, name):
            targets = []
            # `if (request.getHttpMethod().equals(HttpMethod.OPTIONS)) return new X(...)`: a preflight resource.
            preflight = [t for t in re.findall(r"HttpMethod\.OPTIONS\)\)\s*\{\s*return\s+new\s+(\w+)", body)
                         if t in classes]
            queue.extend(preflight)
            if not https:
                key = f"{name}.{mname}"
                if key in OVERRIDES:
                    targets = OVERRIDES[key]
                elif rtype in classes and entries(classes, rtype):
                    targets = [rtype]
                else:
                    # The classes the body constructs.
                    targets = [t for t in dict.fromkeys(re.findall(r"new\s+(\w+)\s*\(", body))
                               if t in classes and entries(classes, t) and t not in preflight]
                    if not targets:
                        unresolved.append(f"{key} -> {rtype}")
                    else:
                        print(f"locator {key} -> {rtype}: by body {targets}", file=sys.stderr)
                queue.extend(targets)
            rows.append((mname, path or "", https, targets, preflight))
        reachable[name] = rows
    for u in unresolved:
        print(f"unresolved locator: {u}", file=sys.stderr)
    out = []
    out.append("//! Generated by `bin/gen-metrics-resources.py` from upstream's JAX-RS resources")
    out.append("//! (`upstream/keycloak` at 26.5.3); do not edit by hand.")
    out.append("//!")
    out.append("//! Each resource class: its binary name, its `@Path` when it is a root resource, and per method the Java")
    out.append("//! method's name, its `@Path` value (empty without one), its HTTP methods (none for a sub-resource locator)")
    out.append("//! and the classes a locator returns.")
    out.append("//! Regenerate with `python3 -I bin/gen-metrics-resources.py $PWD > src/metrics/resources.rs`, then")
    out.append("//! `rustfmt --edition 2024 src/metrics/resources.rs`.")
    out.append("")
    out.append("pub(super) struct Class {")
    out.append("    pub name: &'static str,")
    out.append("    /// `ResourceClass.getClassName()`: the package and the enclosing classes joined by `$`.")
    out.append("    pub binary_name: &'static str,")
    out.append("    pub path: Option<&'static str>,")
    out.append("    pub entries: &'static [Entry],")
    out.append("}")
    out.append("")
    out.append("pub(super) struct Entry {")
    out.append("    /// The Java method's name (`ServerResourceMethod.getName()`).")
    out.append("    pub java: &'static str,")
    out.append("    pub path: &'static str,")
    out.append("    pub methods: &'static [&'static str],")
    out.append("    pub targets: &'static [&'static str],")
    out.append("    /// What the locator returns for an OPTIONS request, when that differs.")
    out.append("    pub preflight: &'static [&'static str],")
    out.append("}")
    out.append("")
    out.append("/// The root resources (a class-level `@Path`).")
    out.append("pub(super) const ROOTS: &[&str] = &[")
    for c in sorted(roots, key=lambda c: c.name):
        out.append(f"    {rust_str(c.name)},")
    out.append("];")
    out.append("")
    out.append("pub(super) const CLASSES: &[Class] = &[")
    for name in sorted(reachable):
        cls = classes[name]
        path = f"Some({rust_str(cls.path)})" if cls.path is not None else "None"
        out.append("    Class {")
        out.append(f"        name: {rust_str(name)},")
        out.append(f"        binary_name: {rust_str(cls.binary_name())},")
        out.append(f"        path: {path},")
        out.append("        entries: &[")
        for mname, path, https, targets, preflight in reachable[name]:
            m = ", ".join(rust_str(h) for h in https)
            t = ", ".join(rust_str(x) for x in targets)
            p = ", ".join(rust_str(x) for x in preflight)
            out.append(f"            Entry {{ java: {rust_str(mname)}, path: {rust_str(path)}, methods: &[{m}], targets: &[{t}], preflight: &[{p}] }},")
        out.append("        ],")
        out.append("    },")
    out.append("];")
    print("\n".join(out))


def rust_str(s):
    if "\\" in s or '"' in s:
        return 'r#"' + s + '"#'
    return '"' + s + '"'


if __name__ == "__main__":
    main()
