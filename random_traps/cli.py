"""Scan Python for randomness mistakes, insecure and broken.

The session tokens looked random. That was the problem: they
only looked random. They were built with ``random.choice``
over ``string.ascii_letters``, and the ``random`` module is a
Mersenne Twister -- a deterministic generator designed for
simulation, whose entire future output can be reconstructed
from enough observed output (624 32-bit words is the textbook
number) and which Python's own documentation says must not be
used for security. Worse, a library the app imported called
``random.seed(42)`` at import time to make its own tests
reproducible, so after a restart the "random" tokens, password
reset codes and shuffled raffle entries replayed in exactly
the same order as last time. Nobody noticed, because every
individual value looked fine.

The quieter versions are everywhere once you look. ``x =
random.shuffle(items)`` assigns ``None``, because shuffle
works in place. ``random.randint(0, len(items))`` can return
``len(items)``, because randint includes both endpoints,
unlike ``randrange``. ``random.choice(some_set)`` raises
``TypeError`` because sets are not subscriptable, and
``random.sample`` wants a sequence, not a set or dict.
``hash(user_id) % 8`` shards beautifully in one process and
differently in the next, because string hashing is randomized
per process unless ``PYTHONHASHSEED`` is pinned. ``uuid1()``
embeds the machine's MAC address and a timestamp.
``secrets.token_hex(4)`` is a real CSPRNG producing a token
with only 32 bits of entropy, which is a guessable token with
extra steps. ``if provided_token == expected_token`` leaks how
many leading characters were right through timing.
``random.seed(time.time())`` seeds a predictable generator
from a predictable number. Forked workers that inherit the
generator state draw the same "random" values in lockstep.

random-traps parses Python source with the standard library
``ast`` module and flags the shapes that produce those bugs,
explaining in plain English what the ``random``, ``secrets``,
``uuid`` and ``hash`` machinery actually does and what to use
instead -- usually ``secrets`` for anything an attacker would
like to guess, a private ``random.Random`` instance (seeded
deliberately, or not at all) for simulation, ``randrange`` /
``choice`` instead of hand-rolled scaling and modulo, and a
stable digest (``hashlib``) instead of ``hash()`` for anything
that must agree across processes. It never imports or
executes the code it scans. Standard library only,
Python 3.9+.

Detection is name- and shape-based, and the security rules
lean on names hardest: a value assigned to ``session_token``
or returned from ``make_password_reset_code`` is treated as
security material, a value assigned to ``dice_roll`` is not.
That is a heuristic, stated plainly in the README, because
the alternative -- flagging every ``random`` call -- would
make the tool useless for the simulation code where
``random`` is exactly right.
"""

import argparse
import ast
import json
import os
import re
import sys
from typing import Dict, List, NamedTuple, Optional, Set

__version__ = "0.1.0"

SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}


class Finding(NamedTuple):
    file: str
    line: int
    severity: str  # "error", "warning" or "info"
    code: str
    message: str

    def __str__(self):
        return "%s:%d: %s %s: %s" % (self.file, self.line,
                                     self.severity, self.code,
                                     self.message)

    def as_dict(self):
        return {"file": self.file, "line": self.line,
                "severity": self.severity, "code": self.code,
                "message": self.message}


# ------------------------------------------------------------------
# Name classification. Detection is name- and shape-based only:
# the tool has no types and follows no imports into other files,
# so it leans on the names randomness code conventionally uses.
# ------------------------------------------------------------------

RANDOM_METHODS = {
    "seed", "random", "randint", "randrange", "choice",
    "choices", "sample", "shuffle", "getrandbits", "randbytes",
    "uniform", "gauss", "normalvariate", "lognormvariate",
    "expovariate", "triangular", "betavariate", "gammavariate",
    "weibullvariate", "paretovariate", "vonmisesvariate",
    "getstate", "setstate",
}
# Methods whose output is a float drawn from a distribution;
# comparing one for equality with == is almost always a bug.
FLOAT_METHODS = {
    "random", "uniform", "gauss", "normalvariate",
    "lognormvariate", "expovariate", "triangular",
    "betavariate", "gammavariate", "weibullvariate",
    "paretovariate", "vonmisesvariate",
}
# Names that say "an attacker would like to guess this".
SECURITY_WORDS = {
    "token", "password", "passwd", "passcode", "secret",
    "session", "otp", "nonce", "csrf", "auth", "credential",
    "salt", "signature", "reset", "verification", "pin",
    "cookie", "private", "api", "bearer", "mac", "digest",
}
# Words that, on their own, are weaker evidence: they count
# only next to another security word (api_key, secret_key).
SECURITY_PAIR_WORDS = {"key", "code"}
ID_WORDS = {"id", "identifier"}
SHARD_WORDS = {
    "shard", "bucket", "partition", "stable", "consistent",
    "node", "slot",
}
# Receiver names that conventionally hold a Random instance.
RNG_WORDS = {"rng", "prng", "random", "generator"}
ALPHABET_ATTRS = {
    "ascii_letters", "ascii_lowercase", "ascii_uppercase",
    "digits", "hexdigits", "octdigits", "punctuation",
    "printable",
}
ALPHABET_WORDS = {"alphabet", "charset", "letters", "digits",
                  "chars", "characters"}
# numpy.random legacy (RandomState-era) entry points. The
# modern API is default_rng() returning a Generator.
NUMPY_LEGACY_METHODS = {
    "seed", "rand", "randn", "randint", "random_sample",
    "random", "choice", "shuffle", "permutation", "normal",
    "uniform", "beta", "binomial", "chisquare", "dirichlet",
    "exponential", "gamma", "geometric", "gumbel",
    "hypergeometric", "laplace", "logistic", "lognormal",
    "multinomial", "multivariate_normal", "negative_binomial",
    "noncentral_chisquare", "noncentral_f", "pareto",
    "poisson", "power", "rayleigh", "standard_cauchy",
    "standard_exponential", "standard_gamma", "standard_normal",
    "standard_t", "triangular", "vonmises", "wald", "weibull",
    "zipf", "bytes", "get_state", "set_state",
}
SKIP_DIRS = {".git", "__pycache__", "venv", ".venv", ".tox",
             "node_modules", ".mypy_cache", ".pytest_cache"}


def _tokens(name):
    parts = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name or "")
    out = []
    for tok in re.split(r"[^A-Za-z]+", parts):
        tok = tok.lower()
        if not tok:
            continue
        if tok.endswith("ies") and len(tok) > 3:
            tok = tok[:-3] + "y"
        elif tok.endswith("s") and len(tok) > 3:
            tok = tok[:-1]
        out.append(tok)
    return out


def _num_literal(node):
    """Numeric literal value, folding a leading +/- sign."""
    if isinstance(node, ast.Constant) and \
            isinstance(node.value, (int, float)) and \
            not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.UnaryOp) and \
            isinstance(node.op, (ast.USub, ast.UAdd)):
        value = _num_literal(node.operand)
        if value is not None:
            return -value if isinstance(node.op, ast.USub) \
                else value
    return None


def _str_literal(node):
    if isinstance(node, ast.Constant) and \
            isinstance(node.value, str):
        return node.value
    return None


def _call_name(node):
    """Dotted name of a call's function, e.g. 'random.choice'."""
    parts = []
    cur = node.func if isinstance(node, ast.Call) else node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return None


def _short_name(node):
    name = _call_name(node)
    if name:
        return name.rsplit(".", 1)[-1]
    func = node.func if isinstance(node, ast.Call) else node
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return None


def _receiver(node):
    if isinstance(node, ast.Call) and \
            isinstance(node.func, ast.Attribute):
        return node.func.value
    return None


def _expr_name(node):
    """Best-effort name for an expression: 'rng', 'self.rng'."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _expr_name(node.value)
        return (base + "." + node.attr) if base else node.attr
    return None


def _keyword(node, name):
    for kw in node.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _target_names(target):
    """Names a assignment target binds, incl. self.x, d['k']."""
    names = []
    if isinstance(target, ast.Name):
        names.append(target.id)
    elif isinstance(target, ast.Attribute):
        names.append(target.attr)
        base = _expr_name(target)
        if base:
            names.append(base)
    elif isinstance(target, ast.Subscript):
        key = _str_literal(target.slice)
        if key:
            names.append(key)
        base = _expr_name(target.value)
        if base:
            names.append(base)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            names.extend(_target_names(elt))
    elif isinstance(target, ast.Starred):
        names.extend(_target_names(target.value))
    return names


def _seq_literal_len(node):
    """Length of a literal sequence, or None if not literal."""
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        if any(isinstance(elt, ast.Starred) for elt in node.elts):
            return None
        return len(node.elts)
    if isinstance(node, ast.Dict):
        if any(key is None for key in node.keys):
            return None
        return len(node.keys)
    text = _str_literal(node)
    if text is not None:
        return len(text)
    if isinstance(node, ast.Call) and _short_name(node) == "range" \
            and 1 <= len(node.args) <= 3:
        values = [_num_literal(arg) for arg in node.args]
        if all(isinstance(v, int) for v in values):
            try:
                return len(range(*values))
            except (ValueError, OverflowError):
                return None
    return None


def _num_list_literal(node):
    """[1, 0.5, -2] as a list of numbers, or None."""
    if not isinstance(node, (ast.List, ast.Tuple)):
        return None
    values = []
    for elt in node.elts:
        value = _num_literal(elt)
        if value is None:
            return None
        values.append(value)
    return values


def _is_power_of_two(value):
    return isinstance(value, int) and value > 0 and \
        (value & (value - 1)) == 0


class _Scanner:
    def __init__(self, text, filename):
        self.text = text
        self.filename = filename
        self.findings = []
        self.parents = {}
        # Import aliases: local name -> what it really is.
        self.random_modules = {"random"}
        self.secrets_modules = {"secrets"}
        self.uuid_modules = {"uuid"}
        self.numpy_modules = {"numpy", "np"}
        self.time_modules = {"time"}
        self.os_modules = {"os"}
        self.from_random = {}
        self.from_secrets = {}
        self.from_uuid = {}
        self.from_numpy_random = {}
        # Variables known to hold a generator of some kind:
        # short name -> "instance" | "system" | "generator" |
        # "legacy-state".
        self.generator_vars = {}
        self.fork_calls = []
        self.uses_random_module = False
        self.has_register_at_fork = False
        self.seed_calls = []

    def add(self, node, severity, code, message):
        line = getattr(node, "lineno", 1) or 1
        finding = Finding(self.filename, line, severity, code,
                          message)
        if finding not in self.findings:
            self.findings.append(finding)

    def run(self):
        try:
            tree = ast.parse(self.text)
        except SyntaxError as exc:
            self.findings.append(Finding(
                self.filename, exc.lineno or 1, "error",
                "syntax-error",
                "file does not parse (%s), so nothing in it "
                "was scanned; fix the syntax error and run "
                "random-traps again" % (exc.msg or exc)))
            return self.findings
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                self.parents[child] = node
        self._prescan(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                self._check_call(node)
            elif isinstance(node, ast.Compare):
                self._check_compare(node)
            elif isinstance(node, ast.BinOp) and \
                    isinstance(node.op, ast.Mod):
                self._check_modulo(node)
            elif isinstance(node, ast.Subscript):
                self._check_subscript(node)
        self._check_fork()
        self.findings.sort(key=lambda f: (
            f.line, SEVERITY_RANK[f.severity], f.code))
        return self.findings

    # ----------------------------------------------------------
    # Prescan: imports and generator variables.
    # ----------------------------------------------------------

    def _prescan(self, tree):
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name
                    if alias.name == "random":
                        self.random_modules.add(local)
                    elif alias.name == "secrets":
                        self.secrets_modules.add(local)
                    elif alias.name == "uuid":
                        self.uuid_modules.add(local)
                    elif alias.name == "numpy":
                        self.numpy_modules.add(local)
                    elif alias.name == "time":
                        self.time_modules.add(local)
                    elif alias.name == "os":
                        self.os_modules.add(local)
                    elif alias.name == "numpy.random":
                        self.from_numpy_random[local] = "__module__"
            elif isinstance(node, ast.ImportFrom):
                targets = {
                    "random": self.from_random,
                    "secrets": self.from_secrets,
                    "uuid": self.from_uuid,
                    "numpy.random": self.from_numpy_random,
                }.get(node.module or "")
                if targets is not None:
                    for alias in node.names:
                        targets[alias.asname or alias.name] = \
                            alias.name
                elif node.module == "numpy":
                    for alias in node.names:
                        if alias.name == "random":
                            self.from_numpy_random[
                                alias.asname or alias.name] = \
                                "__module__"
        # Variables holding generators; needs the aliases above.
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value
                targets = node.targets if isinstance(
                    node, ast.Assign) else [node.target]
                kind = self._constructor_kind(value) \
                    if value is not None else None
                if kind:
                    for target in targets:
                        for name in _target_names(target):
                            self.generator_vars[
                                name.rsplit(".", 1)[-1]] = kind
            elif isinstance(node, ast.Call):
                name = _call_name(node)
                if name and name.rsplit(".", 1)[-1] == \
                        "register_at_fork":
                    self.has_register_at_fork = True

    def _constructor_kind(self, node):
        """Generator kind a constructor call creates, or None."""
        if not isinstance(node, ast.Call):
            return None
        name = _call_name(node)
        if not name:
            return None
        parts = name.split(".")
        short = parts[-1]
        if short == "Random" and (len(parts) == 1 and
                                  self.from_random.get(parts[0])
                                  == "Random" or
                                  len(parts) == 2 and
                                  parts[0] in self.random_modules):
            return "instance"
        if short == "SystemRandom" and (
                len(parts) == 1 and
                self.from_random.get(parts[0]) == "SystemRandom"
                or len(parts) == 2 and
                parts[0] in self.random_modules):
            return "system"
        if short == "default_rng" and (
                self._is_numpy_random(parts) or
                len(parts) == 1 and
                self.from_numpy_random.get(parts[0]) ==
                "default_rng"):
            return "generator"
        if short == "RandomState" and (
                self._is_numpy_random(parts) or
                len(parts) == 1 and
                self.from_numpy_random.get(parts[0]) ==
                "RandomState"):
            return "legacy-state"
        return None

    def _is_numpy_random(self, parts):
        """True for np.random / numpy.random / imported alias."""
        if len(parts) >= 2 and parts[0] in self.numpy_modules \
                and parts[1] == "random":
            return True
        if parts and self.from_numpy_random.get(parts[0]) == \
                "__module__":
            return True
        return False

    # ----------------------------------------------------------
    # Call classification.
    # ----------------------------------------------------------

    def classify(self, node):
        """(source, method) for a randomness call, or (None, _).

        source is "module" (random.*), "instance" (a Random or
        an rng-named receiver), "system" (SystemRandom),
        "secrets", "uuid", "numpy-legacy", "numpy-generator"
        or "numpy" (np.random.<modern>).
        """
        if not isinstance(node, ast.Call):
            return None, _short_name(node)
        name = _call_name(node)
        if not name:
            # Inline constructor receiver: SystemRandom().seed()
            recv = _receiver(node)
            if isinstance(recv, ast.Call):
                kind = self._constructor_kind(recv)
                if kind:
                    return kind, _short_name(node)
            return None, _short_name(node)
        parts = name.split(".")
        short = parts[-1]
        if len(parts) == 1:
            if parts[0] in self.from_random:
                return "module", self.from_random[parts[0]]
            if parts[0] in self.from_secrets:
                return "secrets", self.from_secrets[parts[0]]
            if parts[0] in self.from_uuid:
                return "uuid", self.from_uuid[parts[0]]
            if parts[0] in self.from_numpy_random and \
                    self.from_numpy_random[parts[0]] != "__module__":
                return "numpy-legacy", \
                    self.from_numpy_random[parts[0]]
            return None, short
        if len(parts) == 2 and parts[0] in self.random_modules:
            return "module", short
        if len(parts) == 2 and parts[0] in self.secrets_modules:
            return "secrets", short
        if len(parts) == 2 and parts[0] in self.uuid_modules:
            return "uuid", short
        if self._is_numpy_random(parts):
            if short in ("default_rng", "Generator", "PCG64",
                         "SeedSequence", "MT19937", "Philox",
                         "SFC64"):
                return "numpy", short
            if short == "RandomState":
                return "numpy-legacy", short
            return "numpy-legacy", short
        # Method on a receiver: rng.choice(...), self.rng.seed()
        recv_name = _expr_name(_receiver(node))
        if recv_name:
            recv_short = recv_name.rsplit(".", 1)[-1]
            kind = self.generator_vars.get(recv_short)
            if kind:
                return kind, short
            if set(_tokens(recv_short)) & RNG_WORDS and \
                    short in RANDOM_METHODS | {
                        "integers", "permutation", "normal",
                        "standard_normal"}:
                return "instance", short
        return None, short

    def is_randomish(self, node, methods=None):
        source, method = self.classify(node)
        if source is None:
            return None, method
        if methods is not None and method not in methods:
            return None, method
        return source, method

    # ----------------------------------------------------------
    # Context: ancestors, enclosing function, loop, test, main.
    # ----------------------------------------------------------

    def ancestors(self, node):
        out = []
        cur = self.parents.get(node)
        while cur is not None:
            out.append(cur)
            cur = self.parents.get(cur)
        return out

    def enclosing_function(self, node):
        for anc in self.ancestors(node):
            if isinstance(anc, (ast.FunctionDef,
                                ast.AsyncFunctionDef)):
                return anc.name
        return None

    def in_loop(self, node):
        for anc in self.ancestors(node):
            if isinstance(anc, (ast.For, ast.AsyncFor,
                                ast.While)):
                return True
            if isinstance(anc, (ast.FunctionDef,
                                ast.AsyncFunctionDef,
                                ast.Lambda)):
                return False
        return False

    def in_main_guard(self, node):
        for anc in self.ancestors(node):
            if isinstance(anc, ast.If) and \
                    "__main__" in ast.dump(anc.test) and \
                    "__name__" in ast.dump(anc.test):
                return True
            if isinstance(anc, (ast.FunctionDef,
                                ast.AsyncFunctionDef)):
                return False
        return False

    def in_test_context(self, node):
        base = os.path.basename(self.filename)
        if base.startswith("test_") or base.endswith("_test.py") \
                or base == "conftest.py":
            return True
        for anc in self.ancestors(node):
            if isinstance(anc, (ast.FunctionDef,
                                ast.AsyncFunctionDef)) and \
                    anc.name.startswith("test"):
                return True
            if isinstance(anc, ast.ClassDef) and \
                    anc.name.startswith("Test"):
                return True
        return False

    def context_names(self, node):
        """Names surrounding a value: assignment targets, dict
        keys, keyword names, the enclosing function, and names
        it is compared against. This is the name-based evidence
        the security rules run on."""
        names = []
        func = self.enclosing_function(node)
        if func:
            names.append(func)
        child = node
        for anc in self.ancestors(node):
            if isinstance(anc, ast.Assign):
                for target in anc.targets:
                    names.extend(_target_names(target))
            elif isinstance(anc, ast.AnnAssign):
                names.extend(_target_names(anc.target))
            elif isinstance(anc, ast.keyword) and anc.arg:
                names.append(anc.arg)
            elif isinstance(anc, ast.Dict):
                for key, value in zip(anc.keys, anc.values):
                    if value is child:
                        text = _str_literal(key) if key else None
                        if text:
                            names.append(text)
            elif isinstance(anc, ast.Compare):
                for operand in [anc.left] + list(anc.comparators):
                    name = _expr_name(operand)
                    if name:
                        names.append(name)
            elif isinstance(anc, ast.Call):
                called = _call_name(anc)
                if called and called.rsplit(".", 1)[-1] not in (
                        "join", "str", "int", "bytes", "len",
                        "print", "format"):
                    names.append(called.rsplit(".", 1)[-1])
            if isinstance(anc, (ast.FunctionDef,
                                ast.AsyncFunctionDef)):
                break
            child = anc
        return names

    def context_words(self, node):
        words = set()
        for name in self.context_names(node):
            words.update(_tokens(name.rsplit(".", 1)[-1]))
        return words

    def is_security_context(self, node):
        words = self.context_words(node)
        if words & SECURITY_WORDS:
            return True
        # api_key / secret_key / verification_code shapes: a
        # pair word next to any security word is covered above;
        # "key" or "code" alone is not evidence.
        return False

    def is_id_context(self, node):
        return bool(self.context_words(node) & ID_WORDS)

    # ----------------------------------------------------------
    # Call checks.
    # ----------------------------------------------------------

    def _check_call(self, node):
        source, method = self.classify(node)
        name = _call_name(node)
        parts = name.split(".") if name else []
        short = parts[-1] if parts else _short_name(node)

        if source == "module":
            self.uses_random_module = True
        if short == "fork" and len(parts) == 2 and \
                parts[0] in self.os_modules:
            self.fork_calls.append(node)
        if short == "get_context" and node.args and \
                _str_literal(node.args[0]) == "fork":
            self.fork_calls.append(node)

        # Constructors with a fixed seed.
        kind = self._constructor_kind(node)
        if kind in ("instance", "generator", "legacy-state"):
            self._check_seeded_constructor(node, kind)
        if source == "numpy-legacy":
            self._check_numpy_legacy(node, method)
        if source == "uuid":
            self._check_uuid(node, method)
        if source == "secrets":
            self._check_secrets(node, method)
        if source in ("module", "instance", "system",
                      "generator", "legacy-state",
                      "numpy-legacy"):
            self._check_random_call(node, source, method)
        if short == "hash" and len(parts) == 1:
            self._check_hash(node)
        # Predictable id/token built from the clock or pid.
        if self._is_time_source(node):
            self._check_time_value(node)
        # int(random() * n) and friends.
        if short in ("int", "round", "floor", "ceil") and \
                node.args:
            self._check_int_scaling(node, short)

    def _is_time_source(self, node):
        name = _call_name(node)
        if not name:
            return False
        parts = name.split(".")
        if len(parts) == 2 and parts[0] in self.time_modules \
                and parts[1] in ("time", "time_ns", "monotonic",
                                 "monotonic_ns", "perf_counter"):
            return True
        if parts[-1] in ("now", "utcnow", "today") and \
                len(parts) >= 2:
            return True
        if len(parts) == 2 and parts[0] in self.os_modules \
                and parts[1] == "getpid":
            return True
        return False

    def _check_time_value(self, node):
        if self.in_test_context(node):
            return
        # Only when the clock value itself becomes the id or
        # token, not when it seeds or timestamps something.
        for anc in self.ancestors(node):
            if isinstance(anc, ast.Call) and \
                    _short_name(anc) in ("seed", "strftime",
                                         "isoformat", "timestamp"):
                return
            if isinstance(anc, (ast.Assign, ast.AnnAssign,
                                ast.Return)):
                break
            if isinstance(anc, (ast.FunctionDef,
                                ast.AsyncFunctionDef)):
                return
        security = self.is_security_context(node)
        if not security and not self.is_id_context(node):
            return
        self.add(
            node, "error" if security else "warning",
            "predictable-id-from-time",
            "this %s is built from the clock (or pid): anyone "
            "who knows roughly when it was created can "
            "enumerate the plausible values in seconds, and "
            "two created in the same tick collide. Use "
            "secrets.token_urlsafe() for anything secret, or "
            "uuid.uuid4() / a database sequence for a plain "
            "identifier" % ("token" if security else "id"))

    def _check_random_call(self, node, source, method):
        test = self.in_test_context(node)
        security = self.is_security_context(node)
        # Mersenne Twister (and numpy's generators) must not
        # produce security material. SystemRandom is the OS
        # CSPRNG and is fine.
        if method in (RANDOM_METHODS | {
                "integers", "permutation", "rand", "randn",
                "random_sample", "bytes", "normal"}) - {
                "seed", "getstate", "setstate", "shuffle"} \
                and source in ("module", "instance",
                               "generator", "legacy-state",
                               "numpy-legacy") \
                and security and not test:
            self.add(
                node, "error", "insecure-random-for-security",
                "%s() feeding a security-named value (token, "
                "password, session, code...): the random "
                "module is a Mersenne Twister built for "
                "simulation, not security -- its output is "
                "deterministic from its state, the state can "
                "be reconstructed from enough observed output, "
                "and a stray seed() anywhere in the process "
                "makes it replay exactly. Use the secrets "
                "module (secrets.token_urlsafe, "
                "secrets.choice, secrets.randbelow) or "
                "random.SystemRandom for anything an attacker "
                "would like to guess" % method)
        if method in ("choice", "choices", "sample"):
            self._check_choice_sample(node, source, method)
        if method == "shuffle":
            self._check_shuffle(node, source)
        if method == "seed":
            self._check_seed(node, source)
        if method in ("getstate", "setstate") and \
                source == "system":
            self._check_systemrandom_state(node, method)
        if method in ("randint", "randrange"):
            self._check_int_range(node, method, source)
        if method in ("getrandbits", "randbytes"):
            self._check_bits(node, method, security, test)
        if method == "choices":
            self._check_choices_weights(node)
        if method in FLOAT_METHODS and method != "random":
            self._check_distribution(node, method)
        # Random integer as a database-style identifier.
        if method in ("randint", "randrange", "getrandbits",
                      "choice", "choices", "integers") and \
                source in ("module", "instance") and \
                not security and not test and \
                self.is_id_context(node):
            self.add(
                node, "warning", "random-value-for-id",
                "%s() used as an identifier: random ids "
                "collide by the birthday bound far sooner than "
                "intuition says, they are guessable in "
                "sequence if the generator state leaks, and "
                "nothing enforces uniqueness. Use a database "
                "sequence/autoincrement for row ids or "
                "uuid.uuid4() for opaque ids" % method)

    def _check_bits(self, node, method, security, test):
        if not node.args:
            return
        value = _num_literal(node.args[0])
        if value is None:
            return
        if value <= 0:
            self.add(
                node, "error", "invalid-random-range",
                "%s(%s) can only ever produce 0 (or raise "
                "ValueError for a negative count): the "
                "argument is a bit/byte count and has to be "
                "positive. Check for an off-by-one or a "
                "swapped argument" % (method, value))
            return
        bits = value if method == "getrandbits" else value * 8
        if security and not test and bits < 64:
            self.add(
                node, "error" if bits < 32 else "warning",
                "random-bits-too-small-for-token",
                "%s(%s) is only %d bits of entropy for a "
                "security value: that space is brute-forceable "
                "offline in seconds to hours, however good "
                "the generator is. Tokens want at least 128 "
                "bits from secrets.token_bytes(16) / "
                "token_urlsafe(16) or more"
                % (method, value, bits))

    def _check_secrets(self, node, method):
        if method in ("token_hex", "token_bytes",
                      "token_urlsafe") and node.args:
            value = _num_literal(node.args[0])
            if value is not None and value < 16:
                self.add(
                    node, "warning", "secrets-token-too-short",
                    "secrets.%s(%s) asks the right generator "
                    "for too little: the argument is a byte "
                    "count, so this token has %d bits of "
                    "entropy and can be brute-forced. The "
                    "default (32 bytes) or at least 16 bytes "
                    "is the sane floor for a token"
                    % (method, value, int(value) * 8))
        if method == "randbelow" and node.args:
            value = _num_literal(node.args[0])
            if value is not None and value <= 1:
                self.add(
                    node, "error", "invalid-random-range",
                    "secrets.randbelow(%s) %s: randbelow(n) "
                    "returns a value in [0, n), so n has to "
                    "be at least 2 to mean anything"
                    % (value, "raises ValueError"
                       if value <= 0 else "always returns 0"))

    def _check_uuid(self, node, method):
        if method == "uuid1":
            self.add(
                node, "warning", "uuid1-leaks-host-and-time",
                "uuid1() embeds a timestamp and the host's "
                "MAC address (uuid.getnode()) in every id: "
                "ids reveal when they were created, on which "
                "machine, and how many were created in "
                "between, and consecutive ids are easy to "
                "enumerate. Use uuid4() unless you "
                "specifically need time-ordered ids, in "
                "which case look at UUIDv6/v7 rather than "
                "leaking the node id")

    def _check_hash(self, node):
        if self.in_test_context(node):
            return
        if self.is_security_context(node):
            self.add(
                node, "error", "hash-for-security",
                "hash() used for a security value: it is a "
                "fast, unsalted, process-randomized hash "
                "built for dict lookups, not a password or "
                "token hash -- it is trivially brute-forced "
                "and the same input hashes differently in "
                "every process (PYTHONHASHSEED "
                "randomization), so a stored value will not "
                "even match after a restart. Use hashlib / "
                "hmac for digests and a password KDF "
                "(hashlib.pbkdf2_hmac, bcrypt, argon2) for "
                "passwords")
            return
        words = self.context_words(node)
        parent = self.parents.get(node)
        sharding = isinstance(parent, ast.BinOp) and \
            isinstance(parent.op, ast.Mod)
        if sharding or words & SHARD_WORDS:
            self.add(
                node, "warning",
                "hash-not-stable-across-processes",
                "hash() used to place a value (shard, bucket, "
                "partition): string and bytes hashing is "
                "randomized per process unless PYTHONHASHSEED "
                "is pinned, so different processes -- and "
                "the same process after a restart -- assign "
                "the same key to different shards, quietly "
                "splitting data that was supposed to "
                "co-locate. Use a stable digest instead: "
                "int.from_bytes(hashlib.sha256(key).digest()"
                "[:8]) % n, or zlib.crc32 for a cheap one")

    # ----------------------------------------------------------
    # Seeding.
    # ----------------------------------------------------------

    def _check_seed(self, node, source):
        if source == "system":
            self._check_systemrandom_state(node, "seed")
            return
        self.seed_calls.append(node)
        test = self.in_test_context(node)
        arg = node.args[0] if node.args else None
        if arg is not None and not test:
            value = _num_literal(arg)
            text = _str_literal(arg)
            if value is not None or text is not None:
                self.add(
                    node, "warning", "seed-with-constant",
                    "seed(%r) makes every subsequent draw "
                    "deterministic and identical on every run: "
                    "exactly right for a reproducible "
                    "simulation or test, and a security hole "
                    "anywhere the values are supposed to be "
                    "unpredictable (tokens, shuffles that "
                    "matter, raffle draws), because anyone who "
                    "reads the code can replay the sequence. "
                    "If reproducibility is the point, seed a "
                    "private random.Random(%r) instead of the "
                    "global generator so the rest of the "
                    "process is not silently made "
                    "deterministic too"
                    % (value if value is not None else text,
                       value if value is not None else text))
            elif self._is_time_source(arg) or \
                    (isinstance(arg, ast.Call) and arg.args
                     and self._is_time_source(arg.args[0])):
                self.add(
                    node, "warning",
                    "seed-from-predictable-source",
                    "seeding from the clock (or pid): the seed "
                    "space an attacker has to search is the "
                    "number of seconds (or pids) in the "
                    "plausible window, which is tiny, and "
                    "processes started in the same second draw "
                    "identical sequences. seed() with no "
                    "argument already seeds from OS entropy; "
                    "for security values skip random entirely "
                    "and use secrets")
            elif isinstance(arg, ast.Call) and \
                    _short_name(arg) == "hash":
                self.add(
                    node, "warning", "seed-from-hash",
                    "seed(hash(...)) is not reproducible "
                    "across runs: string/bytes hashing is "
                    "randomized per process (PYTHONHASHSEED), "
                    "so the seed -- and therefore the whole "
                    "sequence -- changes every restart, "
                    "defeating the usual reason to seed from "
                    "a name at all. Derive the seed with "
                    "hashlib instead, e.g. "
                    "int.from_bytes(hashlib.sha256(name."
                    "encode()).digest()[:8])")
        if self.in_loop(node):
            self.add(
                node, "warning", "seed-in-loop",
                "seed() inside a loop resets the generator "
                "every iteration: with a constant or slowly "
                "changing seed each iteration draws the same "
                "values, and even with a fresh seed it "
                "throws away the generator's period and "
                "correlation properties. Seed once, before "
                "the loop -- or better, keep a private "
                "random.Random instance for this work")
        # Global seeding from library code.
        if source == "module" and not test \
                and not self.in_main_guard(node):
            func = self.enclosing_function(node)
            if func is not None:
                self.add(
                    node, "warning",
                    "global-seed-in-library-code",
                    "seed() inside %s() reseeds the "
                    "process-global generator: every other "
                    "module's random values -- including any "
                    "that were supposed to be unpredictable "
                    "-- become a deterministic replay from "
                    "this point, and calling this function "
                    "twice replays the same sequence. Use a "
                    "private random.Random(...) instance for "
                    "reproducible work and leave the global "
                    "generator alone" % func)
            else:
                self.add(
                    node, "info", "global-seed-in-library-code",
                    "seed() at module level runs on import "
                    "and reseeds the process-global generator "
                    "for every importer: fine in a script's "
                    "__main__ block, surprising in a library, "
                    "where it makes the whole process's "
                    "randomness deterministic. Seed a private "
                    "random.Random(...) instead, or move this "
                    "under if __name__ == '__main__':")

    def _check_seeded_constructor(self, node, kind):
        if not node.args or self.in_test_context(node):
            return
        value = _num_literal(node.args[0])
        text = _str_literal(node.args[0])
        if value is None and text is None:
            return
        shown = value if value is not None else text
        if self.in_loop(node):
            self.add(
                node, "warning", "seed-in-loop",
                "a generator seeded with the constant %r is "
                "created inside a loop: every iteration "
                "starts the identical sequence, so the "
                "'random' choice/shuffle/draw is the same "
                "each time around. Create the generator "
                "once, before the loop" % shown)
        elif self.enclosing_function(node) is not None:
            self.add(
                node, "info", "fixed-seed-every-call",
                "a generator seeded with the constant %r is "
                "created inside a function: every call "
                "replays the identical sequence, so callers "
                "get the same 'random' values each time. "
                "That is right for a deterministic fixture; "
                "if each call should differ, create the "
                "generator once at module level or pass one "
                "in" % shown)

    def _check_systemrandom_state(self, node, method):
        self.add(
            node, "warning", "systemrandom-state-misuse",
            "SystemRandom.%s() does not do what it looks "
            "like: SystemRandom draws from the OS CSPRNG and "
            "has no seedable state -- seed() is a silent "
            "no-op stub and getstate()/setstate() raise "
            "NotImplementedError. If you need reproducible "
            "output use random.Random(seed); if you need "
            "unpredictable output, drop the state handling "
            "and let SystemRandom (or secrets) draw from "
            "the OS" % method)

    # ----------------------------------------------------------
    # shuffle / choice / sample.
    # ----------------------------------------------------------

    def _check_shuffle(self, node, source):
        parent = self.parents.get(node)
        if parent is not None and not isinstance(parent,
                                                  ast.Expr):
            self.add(
                node, "error", "shuffle-return-value-used",
                "the return value of shuffle() is used, but "
                "shuffle() shuffles in place and returns "
                "None: this assigns/passes/returns None and "
                "the shuffled list is the argument, mutated. "
                "Write shuffle(items) on its own line and "
                "use items, or use random.sample(items, "
                "len(items)) for a shuffled copy")
        if node.args:
            arg = node.args[0]
            immutable = isinstance(arg, (ast.Tuple, ast.Set)) \
                or _str_literal(arg) is not None or \
                (isinstance(arg, ast.Call) and
                 _short_name(arg) in ("tuple", "frozenset",
                                      "str", "range", "sorted")
                 and _short_name(arg) != "sorted")
            if isinstance(arg, ast.Call) and \
                    _short_name(arg) in ("sorted", "list"):
                self.add(
                    node, "warning", "shuffle-immutable-sequence",
                    "shuffle() on a temporary %s(...) copy: "
                    "the copy is shuffled and then thrown "
                    "away, so the original sequence is "
                    "unchanged and nothing keeps the shuffled "
                    "order. Bind it first -- items = "
                    "%s(...); shuffle(items) -- or use "
                    "random.sample(seq, len(seq))"
                    % (_short_name(arg), _short_name(arg)))
            elif immutable:
                self.add(
                    node, "error", "shuffle-immutable-sequence",
                    "shuffle() on an immutable sequence "
                    "(tuple/str/range/set): shuffle assigns "
                    "into the sequence in place, so this "
                    "raises TypeError when it runs. Convert "
                    "first -- items = list(...); "
                    "shuffle(items) -- or use "
                    "random.sample(seq, len(seq))")

    def _population_kind(self, node):
        """'set'/'dict'/'keys-view'/None for a population arg."""
        if isinstance(node, ast.Set):
            return "set"
        if isinstance(node, ast.Dict):
            return "dict"
        if isinstance(node, ast.Call):
            short = _short_name(node)
            if short in ("set", "frozenset"):
                return "set"
            if short == "dict":
                return "dict"
            if short in ("keys", "values", "items") and \
                    isinstance(node.func, ast.Attribute):
                return "dict view"
        return None

    def _check_choice_sample(self, node, source, method):
        if not node.args:
            return
        pop = node.args[0]
        kind = self._population_kind(pop)
        if kind and method in ("choice", "choices"):
            self.add(
                node, "error", "choice-on-set-or-dict",
                "%s() on a %s: choice indexes the population "
                "by position, and sets/dicts/dict views are "
                "not subscriptable sequences, so this raises "
                "TypeError/ValueError (KeyError for a dict) "
                "when it runs. "
                "Convert first -- %s(sorted(population)) -- "
                "sorted() also keeps the order stable "
                "across runs" % (method, kind, method))
        if kind and method == "sample":
            self.add(
                node, "error", "sample-on-set-or-dict",
                "sample() on a %s: sample requires a "
                "sequence and raises TypeError('Population "
                "must be a sequence') for sets and dicts. "
                "Convert first -- sample(sorted(population), "
                "k) -- which is what the error message "
                "itself suggests" % kind)
        pop_len = _seq_literal_len(pop)
        if method in ("choice", "choices") and pop_len == 0:
            self.add(
                node, "error", "choice-from-empty-sequence",
                "%s() on an empty sequence raises IndexError "
                "when it runs. If the population can be "
                "empty at runtime, check for that before "
                "choosing instead of letting it crash (or "
                "worse, catching it far away)" % method)
        if method == "sample":
            self._check_sample_size(node, pop_len)
        if method == "choice" and \
                _keyword(node, "p") is not None:
            self._check_numpy_choice_shape(node)
        if method in ("choice", "choices") and \
                source in ("module", "instance") and \
                not self.in_test_context(node):
            self._check_alphabet_string(node, method, pop)

    def _check_sample_size(self, node, pop_len):
        k_node = node.args[1] if len(node.args) > 1 else \
            _keyword(node, "k")
        k = _num_literal(k_node) if k_node is not None else None
        counts_node = _keyword(node, "counts")
        counts = _num_list_literal(counts_node) \
            if counts_node is not None else None
        if counts is not None:
            if pop_len is not None and len(counts) != pop_len:
                self.add(
                    node, "error", "sample-counts-mismatch",
                    "sample() counts has %d entries for a "
                    "population of %d: counts is per-element, "
                    "so this raises ValueError('The number "
                    "of counts does not match the "
                    "population'). Give one count per "
                    "population element"
                    % (len(counts), pop_len))
            elif any(c < 0 for c in counts):
                self.add(
                    node, "error", "sample-counts-mismatch",
                    "sample() counts contains a negative "
                    "count: counts are multiplicities and "
                    "must be non-negative")
            elif k is not None and sum(counts) < k:
                self.add(
                    node, "error",
                    "sample-larger-than-population",
                    "sample() asks for k=%s from counts "
                    "summing to %s: sampling is without "
                    "replacement, so this raises ValueError"
                    "('Sample larger than population or is "
                    "negative'). Lower k or raise the counts"
                    % (k, sum(counts)))
            return
        if k is None:
            return
        if k < 0:
            self.add(
                node, "error", "sample-larger-than-population",
                "sample() with k=%s raises ValueError"
                "('Sample larger than population or is "
                "negative') when it runs; k is a count and "
                "cannot be negative" % k)
        elif pop_len is not None and k > pop_len:
            self.add(
                node, "error", "sample-larger-than-population",
                "sample() asks for k=%s from a population of "
                "%d: sampling is without replacement, so "
                "this raises ValueError('Sample larger than "
                "population or is negative') when it runs. "
                "Use choices() if repeats are acceptable, "
                "or lower k" % (k, pop_len))

    def _is_alphabet(self, node):
        if isinstance(node, ast.Attribute) and \
                node.attr in ALPHABET_ATTRS:
            return True
        name = _expr_name(node)
        if name and set(_tokens(name.rsplit(".", 1)[-1])) & \
                ALPHABET_WORDS:
            return True
        text = _str_literal(node)
        if text is not None and len(text) >= 10 and \
                sum(c.isalnum() for c in text) >= 10:
            return True
        if isinstance(node, ast.BinOp) and \
                isinstance(node.op, ast.Add):
            return self._is_alphabet(node.left) or \
                self._is_alphabet(node.right)
        return False

    def _check_alphabet_string(self, node, method, pop):
        if not self._is_alphabet(pop):
            return
        joined = any(isinstance(anc, ast.Call) and
                     _short_name(anc) == "join"
                     for anc in self.ancestors(node))
        if method == "choice" and not joined:
            return
        if self.is_security_context(node):
            return  # insecure-random-for-security covers it
        self.add(
            node, "warning", "random-string-from-alphabet",
            "building a string by picking characters from "
            "an alphabet with the random module: this is "
            "the shape of a generated password/token, and "
            "random is a predictable Mersenne Twister, so "
            "the string is only as secret as the generator "
            "state. If this is a credential, build it with "
            "secrets.choice; if it is throwaway test data, "
            "this warning is safe to ignore")

    # ----------------------------------------------------------
    # Integer ranges, weights, distributions.
    # ----------------------------------------------------------

    def _check_int_range(self, node, method, source):
        values = [_num_literal(arg) for arg in node.args]
        # randint(0, len(items)) includes len(items).
        if len(node.args) >= 2:
            upper = node.args[1]
            if source in ("module", "instance", "system") and \
                    isinstance(upper, ast.Call) and \
                    _short_name(upper) == "len":
                lower = values[0]
                if method == "randint" and lower in (0, 1):
                    self.add(
                        node, "warning",
                        "randint-upper-bound-is-length",
                        "randint(%s, len(...)) can return "
                        "len(...) itself: randint includes "
                        "both endpoints, unlike randrange, so "
                        "using the result as an index raises "
                        "IndexError roughly one time in "
                        "len+1 -- rarely enough to survive "
                        "testing. Use randrange(len(items)) "
                        "or randint(0, len(items) - 1), or "
                        "just random.choice(items)" % lower)
                    return
            if method == "randrange" and isinstance(
                    upper, ast.BinOp) and \
                    isinstance(upper.op, ast.Add) and \
                    isinstance(upper.left, ast.Call) and \
                    _short_name(upper.left) == "len" and \
                    _num_literal(upper.right) == 1:
                self.add(
                    node, "warning",
                    "randint-upper-bound-is-length",
                    "randrange(..., len(...) + 1) can return "
                    "len(...) itself, one past the last valid "
                    "index. randrange already excludes its "
                    "upper bound: randrange(len(items)) is "
                    "the index range")
                return
        if any(isinstance(v, float) for v in values
               if v is not None):
            self.add(
                node, "error", "invalid-random-range",
                "%s() with a float bound raises TypeError: "
                "randint/randrange bounds must be integers. "
                "Use uniform() for a float range, or int() "
                "the bound deliberately" % method)
            return
        if method == "randint" and len(values) >= 2 and \
                values[0] is not None and values[1] is not None:
            if values[0] > values[1]:
                self.add(
                    node, "error", "invalid-random-range",
                    "randint(%s, %s) has its bounds reversed "
                    "and raises ValueError('empty range') "
                    "when it runs: randint(a, b) requires "
                    "a <= b and includes both ends"
                    % (values[0], values[1]))
            elif values[0] == values[1]:
                if source in ("numpy-legacy", "generator",
                              "legacy-state"):
                    self.add(
                        node, "error", "invalid-random-range",
                        "numpy randint(%s, %s) raises "
                        "ValueError: numpy's upper bound is "
                        "exclusive (unlike random.randint), "
                        "so equal bounds are an empty range"
                        % (values[0], values[1]))
                else:
                    self.add(
                        node, "warning", "invalid-random-range",
                        "randint(%s, %s) always returns %s: "
                        "both endpoints are included and they "
                        "are the same value. If a range was "
                        "intended, one bound is wrong"
                        % (values[0], values[1], values[0]))
        if method == "randrange" and values and \
                values[0] is not None:
            stop = values[0] if len(values) == 1 else \
                values[1] if len(values) > 1 else None
            start = 0 if len(values) == 1 else values[0]
            step = values[2] if len(values) > 2 else None
            if step == 0:
                self.add(
                    node, "error", "invalid-random-range",
                    "randrange() with step=0 raises "
                    "ValueError when it runs")
            elif stop is not None and start is not None and \
                    ((step or 1) > 0 and start >= stop or
                     (step or 1) < 0 and start <= stop):
                self.add(
                    node, "error", "invalid-random-range",
                    "randrange() over an empty range raises "
                    "ValueError('empty range for randrange()')"
                    " when it runs: the stop bound is "
                    "excluded, so randrange(n) needs n >= 1 "
                    "and randrange(a, b) needs a < b")

    def _check_choices_weights(self, node):
        weights_node = _keyword(node, "weights")
        cum_node = _keyword(node, "cum_weights")
        if weights_node is not None and cum_node is not None:
            self.add(
                node, "error", "choices-weights-invalid",
                "choices() given both weights and "
                "cum_weights raises TypeError('Cannot "
                "specify both weights and cumulative "
                "weights') when it runs. Pass one or the "
                "other")
            return
        chosen = weights_node if weights_node is not None \
            else cum_node
        if chosen is None:
            return
        values = _num_list_literal(chosen)
        if values is None:
            return
        pop_len = _seq_literal_len(node.args[0]) if node.args \
            else None
        label = "weights" if weights_node is not None \
            else "cum_weights"
        if pop_len is not None and len(values) != pop_len:
            self.add(
                node, "error", "choices-weights-invalid",
                "choices() %s has %d entries for a "
                "population of %d: there is one weight per "
                "element, so this raises ValueError('The "
                "number of weights does not match the "
                "population')" % (label, len(values), pop_len))
        elif any(v < 0 for v in values):
            self.add(
                node, "error", "choices-weights-invalid",
                "choices() %s contains a negative value: "
                "weights are relative probabilities and "
                "cumulative weights must not decrease, so "
                "a negative entry silently makes some "
                "elements unreachable or over-weighted "
                "instead of meaning what it looks like"
                % label)
        elif label == "weights" and sum(values) <= 0:
            self.add(
                node, "error", "choices-weights-invalid",
                "choices() weights sum to zero: this raises "
                "ValueError('Total of weights must be "
                "greater than zero') when it runs")
        elif label == "cum_weights" and (
                not values or values[-1] <= 0 or
                any(b < a for a, b in zip(values, values[1:]))):
            self.add(
                node, "error", "choices-weights-invalid",
                "choices() cum_weights must be non-decreasing "
                "and end above zero: a decreasing or "
                "all-zero cumulative sequence makes elements "
                "unreachable or raises ValueError")

    def _check_distribution(self, node, method):
        values = [_num_literal(arg) for arg in node.args]
        keywords = {}
        for kw in node.keywords:
            if kw.arg:
                keywords[kw.arg] = _num_literal(kw.value)

        def arg(index, *names):
            if index < len(values) and values[index] is not None:
                return values[index]
            for name in names:
                if keywords.get(name) is not None:
                    return keywords[name]
            return None

        def bad(severity, detail):
            self.add(node, severity,
                     "invalid-distribution-parameter",
                     "%s() %s" % (method, detail))

        if method in ("gauss", "normalvariate",
                      "lognormvariate"):
            sigma = arg(1, "sigma")
            if sigma is not None and sigma < 0:
                bad("warning",
                    "with sigma=%s: sigma is a standard "
                    "deviation and cannot be negative -- the "
                    "sign is silently absorbed, which "
                    "usually means the arguments are swapped "
                    "or a difference was taken in the wrong "
                    "order. Pass abs(sigma) deliberately if "
                    "that is really the intent" % sigma)
            elif sigma == 0:
                bad("warning",
                    "with sigma=0 always returns the mean: "
                    "no randomness is happening. Check the "
                    "argument order (mu, sigma)")
        elif method == "triangular":
            low, high, mode = arg(0, "low"), arg(1, "high"), \
                arg(2, "mode")
            if low is not None and high is not None and \
                    low > high:
                bad("warning",
                    "with low=%s above high=%s: the bounds "
                    "look swapped, and results land outside "
                    "the range the names promise"
                    % (low, high))
            elif mode is not None and low is not None and \
                    high is not None and \
                    not low <= mode <= high:
                bad("warning",
                    "with mode=%s outside [%s, %s]: "
                    "triangular() does not validate the "
                    "mode, it just returns values outside "
                    "the low/high range, so downstream code "
                    "that trusts the bounds breaks quietly"
                    % (mode, low, high))
        elif method in ("betavariate", "gammavariate"):
            first = arg(0, "alpha")
            second = arg(1, "beta")
            if (first is not None and first <= 0) or \
                    (second is not None and second <= 0):
                bad("error",
                    "requires alpha and beta above zero and "
                    "raises ValueError otherwise; a literal "
                    "zero/negative parameter here means the "
                    "shape arguments are wrong, not that the "
                    "distribution is degenerate")
        elif method == "expovariate":
            lambd = arg(0, "lambd", "lambda_")
            if lambd is not None and lambd == 0:
                bad("error",
                    "with lambd=0 raises ZeroDivisionError: "
                    "lambd is 1/mean, so a mean of infinity "
                    "is not expressible this way")
            elif lambd is not None and lambd < 0:
                bad("warning",
                    "with lambd=%s returns negative "
                    "durations: lambd is 1/mean and must be "
                    "positive (note it is the rate, not the "
                    "mean -- expovariate(1/mean))" % lambd)
        elif method == "weibullvariate":
            alpha, beta = arg(0, "alpha"), arg(1, "beta")
            if beta is not None and beta <= 0:
                bad("error",
                    "with beta=%s raises or degenerates: "
                    "beta is the shape parameter and must be "
                    "positive" % beta)
            elif alpha is not None and alpha <= 0:
                bad("warning",
                    "with alpha=%s: alpha is the scale "
                    "parameter and a non-positive scale "
                    "produces a degenerate distribution"
                    % alpha)
        elif method == "paretovariate":
            alpha = arg(0, "alpha")
            if alpha is not None and alpha <= 0:
                bad("error",
                    "with alpha=%s raises ZeroDivisionError: "
                    "the shape parameter must be positive"
                    % alpha)
        elif method == "vonmisesvariate":
            kappa = arg(1, "kappa")
            if kappa is not None and kappa < 0:
                bad("warning",
                    "with kappa=%s: kappa is a concentration "
                    "parameter and cannot be negative; the "
                    "sign flips the mean direction instead "
                    "of meaning 'less concentrated'" % kappa)
        elif method == "uniform":
            first, second = arg(0, "a"), arg(1, "b")
            if first is not None and second is not None and \
                    first > second:
                bad("warning",
                    "with a=%s above b=%s: uniform() still "
                    "returns values between them, so this "
                    "works by accident, but the swapped "
                    "bounds usually mean the caller's "
                    "low/high are reversed somewhere upstream"
                    % (first, second))

    # ----------------------------------------------------------
    # numpy.
    # ----------------------------------------------------------

    def _check_numpy_legacy(self, node, method):
        if method in ("default_rng",):
            return
        if method == "RandomState":
            detail = ("numpy.random.RandomState is the "
                      "legacy generator")
        elif method in NUMPY_LEGACY_METHODS:
            detail = ("np.random.%s uses the legacy global "
                      "RandomState" % method)
        else:
            return
        self.add(
            node, "info", "numpy-legacy-random",
            "%s: numpy's modern API is "
            "rng = np.random.default_rng(seed) with methods "
            "like rng.integers / rng.random / rng.choice on "
            "the Generator. The legacy global state is "
            "shared process-wide (any library seeding it "
            "changes your draws), several legacy methods "
            "have different endpoint semantics from their "
            "Generator counterparts, and new distributions "
            "only land on Generator. Legacy code that must "
            "reproduce old streams exactly is the reason to "
            "keep it" % detail)
        if method == "choice":
            self._check_numpy_choice(node)

    def _check_numpy_choice(self, node):
        # Also reached for Generator.choice via _check_call?
        # No: Generator receivers classify as "generator" and
        # go through _check_random_call; p= is numpy-only, so
        # check it there by shape.
        self._check_numpy_choice_shape(node)

    def _check_numpy_choice_shape(self, node):
        pop_len = _seq_literal_len(node.args[0]) if node.args \
            else None
        p_node = _keyword(node, "p")
        if p_node is not None:
            values = _num_list_literal(p_node)
            if values is not None:
                if pop_len is not None and \
                        len(values) != pop_len:
                    self.add(
                        node, "error",
                        "numpy-choice-probabilities-invalid",
                        "np.random.choice p has %d entries "
                        "for a population of %d: numpy "
                        "raises ValueError('a' and 'p' must "
                        "have same size)"
                        % (len(values), pop_len))
                elif any(v < 0 for v in values):
                    self.add(
                        node, "error",
                        "numpy-choice-probabilities-invalid",
                        "np.random.choice p contains a "
                        "negative probability, which numpy "
                        "rejects with ValueError")
                elif abs(sum(values) - 1.0) > 1e-6:
                    self.add(
                        node, "error",
                        "numpy-choice-probabilities-invalid",
                        "np.random.choice p sums to %s, not "
                        "1: unlike random.choices weights, "
                        "numpy probabilities must already sum "
                        "to 1 and numpy raises ValueError"
                        "('probabilities do not sum to 1') "
                        "otherwise. Normalize the list first"
                        % round(sum(values), 6))
        replace = _keyword(node, "replace")
        size_node = node.args[1] if len(node.args) > 1 else \
            _keyword(node, "size")
        size = _num_literal(size_node) if size_node is not None \
            else None
        if replace is not None and isinstance(
                replace, ast.Constant) and \
                replace.value is False and size is not None \
                and pop_len is not None and size > pop_len:
            self.add(
                node, "error",
                "numpy-choice-probabilities-invalid",
                "np.random.choice with replace=False asks "
                "for size=%s from a population of %d: "
                "sampling without replacement cannot exceed "
                "the population and numpy raises ValueError. "
                "Lower size or allow replacement"
                % (size, pop_len))

    # ----------------------------------------------------------
    # Comparisons, modulo, scaling, truncation.
    # ----------------------------------------------------------

    def _random_float_call(self, node):
        """Method name if node is a random float draw."""
        if not isinstance(node, ast.Call):
            return None
        source, method = self.classify(node)
        if source in ("module", "instance", "system",
                       "generator", "legacy-state",
                       "numpy-legacy") and method in FLOAT_METHODS:
            return method
        return None

    def _check_compare(self, node):
        operands = [node.left] + list(node.comparators)
        for op, left, right in zip(node.ops, operands,
                                   operands[1:]):
            self._check_compare_pair(node, op, left, right)
            self._check_compare_pair(node, op, right, left,
                                     flipped=True)

    def _check_compare_pair(self, node, op, left, right,
                            flipped=False):
        # Token comparison with ==.
        if not flipped and isinstance(op, (ast.Eq, ast.NotEq)):
            self._check_token_compare(node, left, right)
        method = self._random_float_call(left)
        if method is None:
            return
        if isinstance(op, (ast.Eq, ast.NotEq)):
            self.add(
                node, "warning", "random-float-equality",
                "%s() compared with %s: a continuous random "
                "float essentially never equals any specific "
                "value, so this branch is dead (or, with !=, "
                "always taken). For a probability check use "
                "random.random() < p; for a discrete outcome "
                "use randint/randrange/choice and compare "
                "that" % (method, "==" if isinstance(
                    op, ast.Eq) else "!="))
            return
        if method != "random":
            return
        bound = _num_literal(right)
        if bound is None:
            return
        # random() draws from [0.0, 1.0). Normalize to
        # random() <op> bound.
        effective = op
        if flipped:
            effective = {ast.Lt: ast.Gt, ast.LtE: ast.GtE,
                         ast.Gt: ast.Lt, ast.GtE: ast.LtE}.get(
                             type(op), type(op))()
        always = never = False
        if isinstance(effective, ast.Lt):
            always, never = bound >= 1, bound <= 0
        elif isinstance(effective, ast.LtE):
            always, never = bound >= 1, bound < 0
        elif isinstance(effective, ast.Gt):
            always, never = bound < 0, bound >= 1
        elif isinstance(effective, ast.GtE):
            always, never = bound <= 0, bound >= 1
        if always or never:
            self.add(
                node, "warning", "impossible-probability-check",
                "random.random() draws from [0.0, 1.0), so "
                "this comparison against %s is %s: %s. If a "
                "percentage was meant, compare against a "
                "fraction (random.random() < 0.25 for 25%%)"
                % (bound, "always true" if always
                   else "never true",
                   "the guarded branch always runs" if always
                   else "the guarded branch is dead code"))

    def _check_token_compare(self, node, left, right):
        for side, other in ((left, right), (right, left)):
            name = _expr_name(side)
            if not name:
                continue
            words = set(_tokens(name.rsplit(".", 1)[-1]))
            if not words & SECURITY_WORDS:
                continue
            # token is None / token == "" are presence checks,
            # not secret comparisons.
            if isinstance(other, ast.Constant) and \
                    other.value in (None, "", True, False):
                return
            other_name = _expr_name(other)
            if other_name and "confirm" in _tokens(
                    other_name.rsplit(".", 1)[-1]):
                return
            self.add(
                node, "warning",
                "token-compare-not-constant-time",
                "comparing %s with ==: string equality "
                "returns at the first differing character, "
                "so response timing leaks how many leading "
                "characters of the secret were guessed "
                "correctly. Compare secrets with "
                "hmac.compare_digest(provided, expected) "
                "(or secrets.compare_digest), which takes "
                "the same time regardless of where they "
                "differ" % name.rsplit(".", 1)[-1])
            return

    def _check_modulo(self, node):
        left = node.left
        if isinstance(left, ast.Attribute) and \
                left.attr == "int":
            source, _method = self.classify(left.value)
            if source == "uuid":
                self._uuid_truncated(node)
                return
        # hash() % n is hash-not-stable's territory.
        if isinstance(left, ast.Call) and \
                _short_name(left) == "hash" and \
                _call_name(left) == "hash":
            return
        source = method = None
        if isinstance(left, ast.Call):
            source, method = self.classify(left)
            if source is None and _short_name(left) in (
                    "randbelow", "getrandbits"):
                source, method = "secrets", _short_name(left)
            if source is None and _call_name(left) in (
                    "int.from_bytes",):
                source, method = "bytes", "from_bytes"
        if source is None or method not in (
                "getrandbits", "randint", "randrange",
                "randbelow", "randbytes", "from_bytes",
                "integers"):
            return
        modulus = _num_literal(node.right)
        if modulus is not None and _is_power_of_two(
                int(modulus)):
            return  # unbiased when the modulus divides 2^k
        self.add(
            node, "warning", "modulo-bias",
            "%s() %% n is biased unless n is a power of "
            "two: the low residues get one extra share of "
            "the range, so some outcomes are measurably "
            "more likely -- exactly the kind of skew that "
            "matters for tokens, raffles and sharding. Use "
            "randrange(n) / secrets.randbelow(n), which "
            "reject and redraw to stay uniform" % method)

    def _check_int_scaling(self, node, wrapper):
        arg = node.args[0]
        if not isinstance(arg, ast.BinOp) or \
                not isinstance(arg.op, ast.Mult):
            return
        sides = (arg.left, arg.right)
        if not any(self._random_float_call(side) == "random"
                   for side in sides):
            return
        if wrapper == "round":
            detail = ("round(random() * n) also gives the "
                      "two endpoints half the probability of "
                      "every interior value, so 0 and n are "
                      "systematically under-drawn")
        else:
            detail = ("the float has 53 bits of granularity, "
                      "so the buckets are not quite equal "
                      "and large n values are unreachable "
                      "or skewed")
        self.add(
            node, "info", "int-random-scaling",
            "%s(random() * n) hand-rolls an integer draw: "
            "%s. randrange(n) / randint(a, b) / choice(seq) "
            "say what is meant and draw uniformly"
            % (wrapper, detail))

    def _check_subscript(self, node):
        # str(uuid4())[:8], uuid4().hex[:8], split('-')[0]
        value = node.value
        uuid_call = None
        if isinstance(value, ast.Call) and \
                _short_name(value) == "str" and value.args:
            inner = value.args[0]
            source, method = self.classify(inner)
            if source == "uuid":
                uuid_call = inner
        elif isinstance(value, ast.Attribute) and \
                value.attr in ("hex", "bytes", "int"):
            source, method = self.classify(value.value)
            if source == "uuid":
                uuid_call = value.value
        elif isinstance(value, ast.Call) and \
                _short_name(value) == "split":
            recv = _receiver(value)
            if isinstance(recv, ast.Call) and \
                    _short_name(recv) == "str" and recv.args:
                source, method = self.classify(recv.args[0])
                if source == "uuid" and \
                        _num_literal(node.slice) == 0:
                    self._uuid_truncated(node)
                    return
        if uuid_call is None:
            return
        if not isinstance(node.slice, ast.Slice):
            return
        stop = _num_literal(node.slice.upper) \
            if node.slice.upper is not None else None
        if stop is not None and stop < 32:
            self._uuid_truncated(node)

    def _uuid_truncated(self, node):
        self.add(
            node, "warning", "uuid-truncated",
            "a uuid cut down to a short prefix: the whole "
            "point of a uuid is 122 bits of uniqueness, and "
            "an 8-hex-digit prefix keeps 32 of them, so "
            "collisions arrive by the birthday bound after "
            "tens of thousands of ids -- and if this is "
            "used as a token or reset code it is simply "
            "brute-forceable. Keep the full uuid, or use "
            "secrets.token_urlsafe() sized for the job")

    def _check_fork(self):
        if not self.fork_calls or not self.uses_random_module:
            return
        if self.has_register_at_fork:
            return
        for fork in self.fork_calls:
            line = getattr(fork, "lineno", 0)
            fork_func = self.enclosing_function(fork)
            if any(getattr(seed, "lineno", 0) > line and
                   self.enclosing_function(seed) == fork_func
                   for seed in self.seed_calls):
                continue
            self.add(
                fork, "warning", "fork-shared-random-state",
                "os.fork() (or a fork start method) in a "
                "file that uses the random module, with no "
                "reseeding after the fork: the child "
                "inherits the generator state, so parent "
                "and child -- and every sibling worker -- "
                "draw the identical 'random' sequence, "
                "which shows up as duplicate ids, identical "
                "shuffles and correlated retries. Reseed in "
                "the child (random.seed() from OS entropy), "
                "register os.register_at_fork, or use "
                "secrets/SystemRandom, which draw from the "
                "OS and have no inherited state")


def scan_text(text, filename="<stdin>"):
    """Scan Python source *text* and return a list of Finding.

    A file that does not parse yields one ``syntax-error``
    finding rather than an exception or a silent skip.
    """
    return _Scanner(text, filename).run()


def scan_file(path):
    """Read and scan one file. Raises OSError if unreadable."""
    with open(path, "rb") as fh:
        raw = fh.read()
    return scan_text(raw.decode("utf-8", errors="replace"),
                     filename=path)


def _collect_paths(paths):
    """Expand directories to their *.py files, recursively."""
    files = []
    errors = []
    for path in paths:
        if path == "-":
            files.append(path)
        elif os.path.isdir(path):
            found = []
            for root, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs
                                 if d not in SKIP_DIRS)
                for name in sorted(names):
                    if name.endswith(".py"):
                        found.append(os.path.join(root, name))
            if not found:
                errors.append("random-traps: no *.py files "
                              "under %s" % path)
            files.extend(found)
        elif os.path.isfile(path):
            files.append(path)
        else:
            errors.append(
                "random-traps: %s: no such file or directory"
                % path)
    return files, errors


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="random-traps",
        description="Scan Python for randomness mistakes, "
                    "insecure and broken: the random module "
                    "generating tokens and passwords, "
                    "constant/time/pid seeds, global seeding "
                    "from library code, shuffle() return "
                    "values, randint including len(), choice "
                    "and sample on sets and dicts, modulo "
                    "bias, uuid1 leaking the MAC address, "
                    "truncated uuids, hash() used for "
                    "security or cross-process sharding, "
                    "short secrets tokens, == on tokens, "
                    "invalid distribution parameters, numpy "
                    "legacy randomness, forked workers "
                    "sharing generator state. Exit code: 0 "
                    "clean (info findings don't count), 1 "
                    "findings, 2 usage problems or unreadable "
                    "files.")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="Python files to scan; a directory "
                             "is scanned recursively for *.py, "
                             "and - reads standard input")
    parser.add_argument("--format", choices=("text", "json"),
                        default="text", help="output format")
    parser.add_argument("--version", action="version",
                        version="random-traps " + __version__)
    args = parser.parse_args(argv)
    if not args.paths:
        parser.error("give at least one Python file, directory, "
                     "or - for stdin")

    files, errors = _collect_paths(args.paths)
    for message in errors:
        print(message, file=sys.stderr)
    unreadable = bool(errors)

    all_findings = []
    scanned = 0
    for path in files:
        try:
            if path == "-":
                found = scan_text(sys.stdin.read(),
                                  filename="<stdin>")
            else:
                found = scan_file(path)
        except OSError as exc:
            print("random-traps: %s: %s"
                  % (path, exc.strerror or exc), file=sys.stderr)
            unreadable = True
            continue
        scanned += 1
        all_findings.extend(found)

    counts = {"error": 0, "warning": 0, "info": 0}
    for finding in all_findings:
        counts[finding.severity] += 1

    if args.format == "json":
        print(json.dumps({
            "files": scanned,
            "findings": [f.as_dict() for f in all_findings],
            "summary": counts,
        }, indent=2, ensure_ascii=True))
    else:
        for finding in all_findings:
            print(finding)
        print("random-traps: %d file(s), %d error(s), %d "
              "warning(s), %d info"
              % (scanned, counts["error"], counts["warning"],
                 counts["info"]))

    if unreadable:
        return 2
    if counts["error"] or counts["warning"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
