# random-traps

The session tokens looked random. That was the problem: they
only looked random. They were built with `random.choice`
over `string.ascii_letters`, and the `random` module is a
Mersenne Twister, a deterministic generator built for
simulation whose future output can be reconstructed from
enough observed output and which Python's own documentation
says must not be used for security. Worse, a library the app
imported called `random.seed(42)` at import time to make its
own tests reproducible, so after a restart the "random"
tokens, password reset codes and shuffled raffle entries
replayed in exactly the same order as last time. Nobody
noticed, because every individual value looked fine.

The quieter versions are everywhere once you look.
`x = random.shuffle(items)` assigns `None`, because shuffle
works in place. `random.randint(0, len(items))` can return
`len(items)`, because randint includes both endpoints, unlike
`randrange`. `random.choice(some_set)` raises `TypeError`
because sets are not subscriptable, and `random.sample` wants
a sequence, not a set or dict. `hash(user_id) % 8` shards
beautifully in one process and differently in the next,
because string hashing is randomized per process unless
`PYTHONHASHSEED` is pinned. `uuid1()` embeds the machine's
MAC address and a timestamp. `secrets.token_hex(4)` is a real
CSPRNG producing a token with 32 bits of entropy, which is a
guessable token with extra steps. `provided_token ==
expected_token` leaks how many leading characters were right
through timing. `random.seed(time.time())` seeds a
predictable generator from a predictable number. Forked
workers that inherit the generator state draw the same
"random" values in lockstep.

random-traps parses Python source with the standard library
`ast` module and flags the shapes that produce those bugs,
explaining in plain English what the `random`, `secrets`,
`uuid` and `hash` machinery actually does and what to use
instead: usually `secrets` for anything an attacker would
like to guess, a private `random.Random` instance (seeded
deliberately, or not at all) for simulation, `randrange` /
`choice` instead of hand-rolled scaling and modulo, and a
stable digest (`hashlib`) instead of `hash()` for anything
that must agree across processes. Point it at files, a
directory, or stdin. Standard-library Python 3.9+, no
dependencies, and it never imports or executes the code it
scans.

It is a focused trap-finder, not a type checker or a linter.
It does not know your types or where your values came from;
it knows names and literal shapes. That matters most for the
security rules: a value assigned to `session_token`, stored
under a `"csrf_token"` key, or returned from
`make_password_reset_code` is treated as security material,
and a value assigned to `dice_roll` is not. A token hiding
behind a name like `x` is invisible, and a simulation
variable that happens to be called `token` (a parser token,
say) will draw a finding you dismiss by eye. The alternative,
flagging every `random` call, would make the tool useless
for the simulation code where `random` is exactly right, so
the heuristic is deliberate and documented rather than
hidden. `secrets.token_urlsafe()`, `random.shuffle(items)` on
its own line, `random.randrange(len(items))` and
`rng = np.random.default_rng()` are left alone because all
four are fine.

It's not on PyPI. Install it from GitHub:

```bash
pip install git+https://github.com/Doooo4love/random-traps
random-traps session_service.py
```

Or clone it and run from the checkout:

```bash
git clone https://github.com/Doooo4love/random-traps
cd random-traps
python3 -m random_traps session_service.py
```

## What it looks like

There's a deliberately trap-laden session service in
`examples/`. Checking it (output trimmed) gives:

```console
$ random-traps examples/session_service.py
...
examples/session_service.py:31: error insecure-random-for-security: choice() feeding a security-named value (token, password, session, code...): the random module is a Mersenne Twister built for simulation, not security -- its output is deterministic from its state, the state can be reconstructed from enough observed output, and a stray seed() anywhere in the process makes it replay exactly. Use the secrets module (secrets.token_urlsafe, secrets.choice, secrets.randbelow) or random.SystemRandom for anything an attacker would like to guess
...
examples/session_service.py:70: error shuffle-return-value-used: the return value of shuffle() is used, but shuffle() shuffles in place and returns None: this assigns/passes/returns None and the shuffled list is the argument, mutated. Write shuffle(items) on its own line and use items, or use random.sample(items, len(items)) for a shuffled copy
...
examples/session_service.py:64: warning hash-not-stable-across-processes: hash() used to place a value (shard, bucket, partition): string and bytes hashing is randomized per process unless PYTHONHASHSEED is pinned, so different processes -- and the same process after a restart -- assign the same key to different shards, quietly splitting data that was supposed to co-locate. Use a stable digest instead: int.from_bytes(hashlib.sha256(key).digest()[:8]) % n, or zlib.crc32 for a cheap one
...
random-traps: 1 file(s), 19 error(s), 27 warning(s), 6 info
```

## Usage

```bash
random-traps session_service.py           # one file
random-traps a.py b.py                    # several
random-traps src/                         # a directory: *.py, recursively
random-traps - < session_service.py       # stdin
random-traps --format json session_service.py  # machine-readable findings
```

Findings print as `file:line: severity rule-id: explanation`,
followed by a one-line summary. Exit codes: 0 if everything is
clean (info findings don't count), 1 if any warning or error
trap was found, 2 for usage problems and unreadable files.
That makes it easy to drop into CI or a pre-commit hook. A
file that does not parse is reported as a `syntax-error`
finding rather than silently skipped. Directory scans skip
`.git`, `__pycache__`, `venv`/`.venv` and friends.

## What it checks

| Rule | Severity | What it catches |
| --- | --- | --- |
| `syntax-error` | error | The file does not parse, so nothing in it was scanned; reported instead of skipped |
| `insecure-random-for-security` | error | `random` (or a `Random` instance, or a numpy generator) feeding a security-named value: token, password, session, otp, csrf, api key, reset code, salt, and friends, by assignment target, dict key, keyword, or enclosing function name. Mersenne Twister output is deterministic from its state and replayable after any `seed()`; `secrets` or `SystemRandom` is the fix. Test functions are exempt |
| `random-string-from-alphabet` | warning | Building a string by picking characters from `string.ascii_letters` / `digits` / an alphabet-named variable with `random.choice`/`choices`, with no security name to trigger the rule above. This is the shape of a generated password; `secrets.choice` if it is a credential |
| `random-value-for-id` | warning | `randint`/`getrandbits`/`choice` assigned to a `*_id`: random ids collide by the birthday bound, are guessable in sequence, and nothing enforces uniqueness. Database sequence or `uuid4()` |
| `predictable-id-from-time` | error/warning | A token or id built from `time.time()`, `datetime.now()` or `os.getpid()`: enumerable by anyone who knows roughly when it was created, and colliding within the same tick |
| `seed-with-constant` | warning | `seed(42)` / `seed("...")` (including `np.random.seed`): every draw becomes a deterministic replay. Right for reproducible simulation, a hole anywhere values must be unpredictable; seed a private `Random(42)` instead of the global generator. Exempt in tests |
| `seed-from-predictable-source` | warning | `seed(time.time())`, `seed(os.getpid())`: the seed space is the number of seconds or pids in the plausible window, and processes started together draw identical sequences. `seed()` with no argument already uses OS entropy |
| `seed-from-hash` | warning | `seed(hash(name))` is not reproducible across runs, because string hashing is randomized per process. Derive the seed with `hashlib` |
| `global-seed-in-library-code` | warning/info | `random.seed()` inside a function (warning) or at module level (info) reseeds the process-global generator for every importer, making unrelated randomness deterministic. Fine under `if __name__ == "__main__":`; otherwise use a private `Random` instance |
| `seed-in-loop` | warning | `seed()` or a constant-seeded generator created inside a loop: each iteration restarts the same sequence. Seed once, before the loop |
| `fixed-seed-every-call` | info | `random.Random(42)` / `default_rng(42)` created inside a function: every call replays the identical sequence. Right for a fixture, wrong if callers expect fresh draws |
| `shuffle-return-value-used` | error | `x = random.shuffle(items)`, `return shuffle(...)`, `print(shuffle(...))`: shuffle works in place and returns `None`, so this assigns/passes/returns `None` |
| `shuffle-immutable-sequence` | error/warning | `shuffle((1, 2, 3))` / `shuffle("abc")` raises `TypeError`; `shuffle(sorted(items))` shuffles a temporary copy and throws it away. Convert and bind first, or `sample(seq, len(seq))` |
| `choice-on-set-or-dict` | error | `choice({1, 2})`, `choice({...})`, `choice(d.keys())`: choice indexes by position and sets/dicts/views are not subscriptable sequences. `choice(sorted(population))` |
| `choice-from-empty-sequence` | error | `choice([])` / `choices(())` raises `IndexError` when it runs |
| `sample-on-set-or-dict` | error | `sample({1, 2}, k)`: sample requires a sequence and raises `TypeError`. `sample(sorted(population), k)` |
| `sample-larger-than-population` | error | Literal `sample([1, 2], 3)`, negative `k`, or `counts` summing below `k`: sampling without replacement raises `ValueError`. `choices()` if repeats are fine |
| `sample-counts-mismatch` | error | `counts` with the wrong number of entries for the population, or a negative count |
| `randint-upper-bound-is-length` | warning | `randint(0, len(items))` can return `len(items)` because randint includes both endpoints (numpy's randint does not, and is not flagged); also `randrange(0, len(items) + 1)`. Use `randrange(len(items))` or `choice(items)` |
| `invalid-random-range` | error/warning | Reversed or float bounds, `randrange(0)`, step 0, `randint(5, 5)` (always 5), `getrandbits(0)`, `secrets.randbelow(1)`: empty ranges and constants wearing a random costume |
| `int-random-scaling` | info | `int(random() * n)` hand-rolls an integer draw with 53-bit float granularity; `round(random() * n)` also gives the endpoints half probability. `randrange(n)` says it plainly |
| `modulo-bias` | warning | `getrandbits(8) % 100`, `randbelow(256) % 100`: biased unless the modulus is a power of two (which is not flagged). `randrange(n)` / `secrets.randbelow(n)` reject and redraw to stay uniform |
| `uuid1-leaks-host-and-time` | warning | `uuid1()` embeds a timestamp and the host MAC address in every id: creation time, machine, and enumeration order leak. `uuid4()`, or UUIDv6/v7 for time-ordered ids |
| `uuid-truncated` | warning | `str(uuid4())[:8]`, `uuid4().hex[:6]`, `split("-")[0]`, `uuid4().int % 100000`: 32 bits of a 122-bit id, colliding by the birthday bound and brute-forceable as a code |
| `hash-for-security` | error | `hash()` for a password/token/digest value: fast, unsalted, and process-randomized, so a stored value does not even match after a restart. `hashlib`/`hmac`, or a password KDF |
| `hash-not-stable-across-processes` | warning | `hash(key) % n` or a shard/bucket/partition assigned from `hash()`: per-process hash randomization makes workers disagree about placement. Stable digest or `zlib.crc32` |
| `random-bits-too-small-for-token` | error/warning | `getrandbits(32)` / `randbytes(4)` feeding a security value: under 64 bits is brute-forceable however good the generator. At least 128 bits for a token |
| `secrets-token-too-short` | warning | `secrets.token_hex(4)` / `token_urlsafe(8)`: right generator, too little of it; the argument is a byte count. 16 bytes is the floor, 32 the default |
| `token-compare-not-constant-time` | warning | `provided_token == expected_token`: equality stops at the first differing character and timing leaks the matching prefix. `hmac.compare_digest`. Presence checks (`token == None`) are fine |
| `choices-weights-invalid` | error | `choices` weights whose length disagrees with a literal population, negative weights, all-zero weights, decreasing `cum_weights`, or both `weights` and `cum_weights` (a `TypeError`) |
| `invalid-distribution-parameter` | error/warning | Literal parameters the distributions reject or silently absorb: negative `sigma`, `triangular` mode outside `[low, high]` (returns out-of-range values), `betavariate`/`gammavariate` shape at or below zero, negative `expovariate` rate (negative durations), swapped `uniform` bounds, and friends |
| `numpy-legacy-random` | info | `np.random.seed/rand/choice/...` and `RandomState`: the legacy global state is shared process-wide and new work belongs on `default_rng()` Generators. Keeping it to reproduce old streams exactly is legitimate |
| `numpy-choice-probabilities-invalid` | error | `np.random.choice(..., p=[...])` where `p` does not sum to 1, has the wrong length, or contains a negative, and `replace=False` with `size` above the population. Unlike `random.choices` weights, numpy probabilities must already sum to 1 |
| `fork-shared-random-state` | warning | `os.fork()` (or a fork start method) in a file that uses `random`, with no reseeding in the same scope and no `os.register_at_fork`: children inherit the state and draw in lockstep. Reseed in the child, or use `secrets`/`SystemRandom` |
| `systemrandom-state-misuse` | warning | `SystemRandom().seed(x)` is a silent no-op stub and `getstate()`/`setstate()` raise `NotImplementedError`: the OS CSPRNG has no seedable state |
| `random-float-equality` | warning | `random.random() == 0.5`: a continuous float essentially never equals a specific value, so the branch is dead. `random() < p` for a probability, `randint`/`choice` for a discrete outcome |
| `impossible-probability-check` | warning | `random.random() < 25` (always true, probably meant 25%), `random() > 1` (never): `random()` draws from `[0.0, 1.0)` |

## What it is not

It is not a cryptographic audit, a statistical test suite, or
a substitute for reading the `random` and `secrets` docs. It
will not tell you whether your simulation's distributions
match the phenomenon, whether your shuffle is uniform enough
for a casino, or whether the token you generated with
`secrets` is stored hashed. It finds the places where the
code is predictable when it meant to be secret, deterministic
when it meant to be fresh, biased when it meant to be
uniform, or crashing on a shape that looks fine, and
explains what each one costs.

## Limitations

Honest ones, so you know where the edges are:

- Detection is name- and shape-based only. It never imports
  or executes scanned code, has no types and no dataflow,
  and follows no imports into other files. The security rules
  are the sharpest example: they fire when a `random` value
  flows into a name that sounds like security material
  (assignment target, dict key, keyword argument, enclosing
  function), and they cannot see a token named `x`, a value
  laundered through three helper functions, or a parser token
  that is not a secret at all. Receivers named `rng`/`prng`
  and variables assigned from `random.Random(...)` /
  `SystemRandom(...)` / `np.random.default_rng(...)` in the
  same file get generator rules; a generator hiding behind an
  unhelpful name or a wrapper is invisible. The literal names
  `random`, `secrets`, `uuid`, `np`/`numpy` are recognized
  even without the import, which is convenient for snippets
  and occasionally wrong for a local variable that shadows
  them.
- Only literal shapes are second-guessed. A seed, weight
  list, population or distribution parameter arriving via a
  variable or `**kwargs` is accepted as deliberate, even if
  the value is wrong in another file. `sample(items, k)` with
  unknown lengths, `choices` with computed weights, and
  `gauss(mu, sigma)` with computed parameters are all left
  alone.
- Context heuristics have edges. Test-named functions and
  `test_*.py` files are exempt from the security and
  constant-seed rules, because fake tokens and reproducible
  draws are the point there; a production function named
  `test_something` gets the same pass. A `seed()` under
  `if __name__ == "__main__":` is treated as a script doing
  it deliberately. The fork rule looks at one file: reseeding
  in a child-process entry point in another module is
  invisible, and one `os.register_at_fork` anywhere silences
  it for the file.
- Some traps are not reliably detectable by shape and are not
  attempted: a correct `secrets` token stored in plaintext, a
  Mersenne Twister seeded from `os.urandom` but then used for
  tokens (still reconstructable from output), biased shuffles
  built from sorting with a random comparator, retry jitter
  that synchronizes a fleet, or a `uuid4` used as a database
  primary key where insert locality matters.
  `random-string-from-alphabet`, `numpy-legacy-random` and
  `fixed-seed-every-call` are heuristics: throwaway test
  strings, legacy stream reproduction and deterministic
  fixtures are legitimate, and the rules cannot know.
- Other generators are covered only where they share shapes:
  numpy `Generator`/`RandomState` and the legacy
  `np.random.*` surface get the security, shuffle, choice and
  probability rules, but PyTorch, JAX, TensorFlow and
  `randomgen` generators are not modeled, and their seeding
  rules differ in detail.
- Only `*.py` files are picked up when scanning a directory.
  Notebooks and templates have to be extracted first, or
  piped in through stdin.

## Contributing

Issues and pull requests are welcome. A new rule needs a
positive and a negative test, a stable rule id, and a message
that explains the actual behavior -- what an attacker, a
restart, or a second process does with this code -- plus the
fix. Rules that would fire on ordinary simulation code that
merely mentions `random` will be asked to narrow themselves
by name or shape first; keeping false positives low is the
whole point.

## Development

```bash
python3 -m unittest discover -s tests -v
# or, if you have pytest:
python3 -m pytest tests/
```

MIT licensed.
