"""Session service -- deliberately trap-laden, do not copy.

Every function here generates or uses randomness in a way
that looks fine in testing and bites later: predictable
tokens, a constant seed at import time, a shuffle that
assigns None, hash-based sharding that changes per process.
Run random-traps on this file to see each one explained.
"""

import hashlib
import os
import random
import secrets
import string
import time
import uuid

import numpy as np

# Seeding the global generator at import time: every importer
# now draws a deterministic sequence, tokens included.
random.seed(42)
# Legacy numpy global state, seeded the same way.
np.random.seed(0)


def create_account():
    # Mersenne Twister output as a session token, built from
    # an alphabet one character at a time.
    session_token = "".join(
        random.choice(string.ascii_letters) for _ in range(16))
    # A six-digit "one-time" code from the same generator,
    # with only 20 bits of space even before predictability.
    otp_code = random.getrandbits(20)
    # The clock is not a source of uniqueness or secrecy.
    reset_token = str(int(time.time() * 1000))
    # Right generator, far too little of it: 32 bits.
    csrf_token = secrets.token_hex(4)
    # uuid1 tells the world the MAC address and the time.
    device_id = uuid.uuid1()
    # A uuid cut to 8 hex digits collides by the birthday
    # bound after tens of thousands of sessions.
    short_ref = str(uuid.uuid4())[:8]
    # Random integer as an identifier: collisions, no
    # uniqueness enforcement, guessable in sequence.
    user_id = random.randint(1, 999999)
    return session_token, otp_code, reset_token, csrf_token, \
        device_id, short_ref, user_id


def check_token(provided_token, expected_token, password):
    # Timing leak: == stops at the first differing character.
    if provided_token == expected_token:
        return True
    # hash() is process-randomized and unsalted; this stored
    # value will not even match after a restart.
    password_digest = hash(password)
    return password_digest == 12345


def shard_for(user_key):
    # String hashing is randomized per process, so workers
    # disagree about which shard owns this key.
    bucket = hash(user_key) % 8
    return bucket


def raffle(entries):
    # shuffle works in place and returns None.
    shuffled = random.shuffle(entries)
    # randint includes both endpoints: this can be len().
    winner_index = random.randint(0, len(entries))
    # Sets and dicts are not subscriptable sequences.
    bonus = random.choice({1, 2, 3})
    finalists = random.sample({"ada", "grace", "edsger"}, 2)
    # More finalists than entries, without replacement.
    podium = random.sample(["ada", "grace"], 3)
    # Weights that do not line up with the population.
    weighted = random.choices(["ada", "grace", "edsger"],
                              weights=[1, 2])
    # Both weights and cum_weights: TypeError.
    both = random.choices(entries, weights=[1] * len(entries),
                          cum_weights=[1] * len(entries))
    return shuffled, winner_index, bonus, finalists, podium, \
        weighted, both


def simulate(rounds):
    # Reseeding inside the loop replays the same draws.
    for _ in range(rounds):
        random.seed(7)
        yield random.random()
    # A fresh constant-seeded generator on every call.
    rng = random.Random(1234)
    yield rng.random()


def worker():
    # Children inherit the generator state and draw in
    # lockstep with the parent and each other.
    pid = os.fork()
    return pid, random.random()


def odds():
    # random() is in [0, 1): 25 was probably meant as 25%.
    if random.random() < 25:
        return "always"
    # A continuous float essentially never equals 0.5.
    if random.random() == 0.5:
        return "never"
    # Hand-rolled scaling, and modulo bias.
    die = int(random.random() * 6) + 1
    bucket = random.getrandbits(8) % 100
    return die, bucket


def distributions():
    # Negative sigma, mode outside the range, impossible
    # shape parameters, a negative rate.
    a = random.gauss(0, -1)
    b = random.triangular(0, 1, 5)
    c = random.betavariate(0, 1)
    d = random.expovariate(-2)
    e = random.uniform(10, 1)
    return a, b, c, d, e


def numpy_bits():
    # Probabilities must sum to 1, unlike choices weights.
    pick = np.random.choice([1, 2, 3], p=[0.5, 0.3, 0.1])
    # Without replacement, size cannot exceed the population.
    many = np.random.choice([1, 2], size=5, replace=False)
    return pick, many


def system_random_bits():
    # SystemRandom has no seedable state; seed() is a no-op.
    rng = random.SystemRandom()
    rng.seed(99)
    return rng.random()


def seeded_from_things(name):
    # Clock seeds are searchable; hash seeds are not even
    # reproducible across processes.
    random.seed(time.time())
    random.seed(hash(name))


def slug():
    # Alphabet-string shape with no security name: still
    # worth a look before it becomes a credential.
    return "".join(random.choice(string.ascii_lowercase)
                   for _ in range(10))


def broken_ranges():
    a = random.randint(10, 1)
    b = random.randrange(0)
    c = random.choice([])
    d = random.shuffle((1, 2, 3))
    return a, b, c, d


# hashlib is imported and never used, which is roughly the
# story of this whole file.
_ = hashlib.sha256
