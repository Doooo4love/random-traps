import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from random_traps import main, scan_file, scan_text  # noqa: E402


def codes(source, filename="<stdin>"):
    return [f.code for f in scan_text(source, filename=filename)]


def run_cli(argv, stdin_text=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        if stdin_text is None:
            rc = main(argv)
        else:
            with mock.patch.object(sys, "stdin",
                                   io.StringIO(stdin_text)):
                rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class SyntaxErrorRule(unittest.TestCase):
    def test_unparseable(self):
        self.assertIn("syntax-error", codes("def broken(:\n"))

    def test_parseable_clean(self):
        self.assertEqual([], codes("x = 1\n"))

    def test_syntax_error_is_error(self):
        findings = scan_text("def broken(:\n")
        self.assertEqual("error", findings[0].severity)


class InsecureRandomForSecurity(unittest.TestCase):
    def test_token_randint(self):
        src = "import random\ntoken = random.randint(0, 999999)\n"
        self.assertIn("insecure-random-for-security", codes(src))

    def test_password_choice_join(self):
        src = ("import random, string\n"
               "password = ''.join(random.choice("
               "string.ascii_letters) for _ in range(8))\n")
        self.assertIn("insecure-random-for-security", codes(src))

    def test_session_id_return(self):
        src = ("import random\n"
               "def make_session_id():\n"
               "    return random.getrandbits(128)\n")
        self.assertIn("insecure-random-for-security", codes(src))

    def test_api_key_attribute(self):
        src = "self.api_key = random.randbytes(16)\n"
        self.assertIn("insecure-random-for-security", codes(src))

    def test_dict_key(self):
        src = "cfg = {'csrf_token': random.random()}\n"
        self.assertIn("insecure-random-for-security", codes(src))

    def test_keyword_argument(self):
        src = "save(reset_code=random.randint(100000, 999999))\n"
        self.assertIn("insecure-random-for-security", codes(src))

    def test_from_import(self):
        src = "from random import choice\notp = choice('0123456789')\n"
        self.assertIn("insecure-random-for-security", codes(src))

    def test_alias_module(self):
        src = "import random as rnd\ntoken = rnd.random()\n"
        self.assertIn("insecure-random-for-security", codes(src))

    def test_instance(self):
        src = ("import random\nrng = random.Random()\n"
               "token = rng.getrandbits(128)\n")
        self.assertIn("insecure-random-for-security", codes(src))

    def test_numpy_generator_not_crypto(self):
        src = ("import numpy as np\n"
               "rng = np.random.default_rng()\n"
               "token = rng.integers(0, 10 ** 9)\n")
        self.assertIn("insecure-random-for-security", codes(src))

    def test_dice_roll_ok(self):
        src = "import random\ndice = random.randint(1, 6)\n"
        self.assertNotIn("insecure-random-for-security",
                         codes(src))

    def test_secrets_ok(self):
        src = "import secrets\ntoken = secrets.token_urlsafe(32)\n"
        self.assertNotIn("insecure-random-for-security",
                         codes(src))

    def test_system_random_ok(self):
        src = ("import random\n"
               "token = random.SystemRandom().getrandbits(128)\n")
        self.assertNotIn("insecure-random-for-security",
                         codes(src))

    def test_simulation_choice_ok(self):
        src = "import random\nwinner = random.choice(names)\n"
        self.assertNotIn("insecure-random-for-security",
                         codes(src))

    def test_in_test_function_ok(self):
        src = ("import random\n"
               "def test_token_shape():\n"
               "    token = random.randint(0, 9)\n")
        self.assertNotIn("insecure-random-for-security",
                         codes(src))

    def test_code_alone_not_security(self):
        src = "import random\nstatus_code = random.choice([200, 404])\n"
        self.assertNotIn("insecure-random-for-security",
                         codes(src))


class AlphabetString(unittest.TestCase):
    def test_join_ascii(self):
        src = ("import random, string\n"
               "slug = ''.join(random.choice("
               "string.ascii_lowercase) for _ in range(10))\n")
        self.assertIn("random-string-from-alphabet", codes(src))

    def test_choices_digits(self):
        src = ("import random, string\n"
               "ref = ''.join(random.choices(string.digits, k=6))\n")
        self.assertIn("random-string-from-alphabet", codes(src))

    def test_secrets_choice_ok(self):
        src = ("import secrets, string\n"
               "slug = ''.join(secrets.choice("
               "string.ascii_lowercase) for _ in range(10))\n")
        self.assertNotIn("random-string-from-alphabet",
                         codes(src))

    def test_choice_of_names_ok(self):
        src = "import random\nwinner = random.choice(names)\n"
        self.assertNotIn("random-string-from-alphabet",
                         codes(src))

    def test_single_char_ok(self):
        src = ("import random, string\n"
               "letter = random.choice(string.ascii_letters)\n")
        self.assertNotIn("random-string-from-alphabet",
                         codes(src))


class RandomValueForId(unittest.TestCase):
    def test_user_id_randint(self):
        src = "import random\nuser_id = random.randint(1, 999999)\n"
        self.assertIn("random-value-for-id", codes(src))

    def test_order_id_getrandbits(self):
        src = "import random\norder_id = random.getrandbits(32)\n"
        self.assertIn("random-value-for-id", codes(src))

    def test_uuid_id_ok(self):
        src = "import uuid\nuser_id = uuid.uuid4()\n"
        self.assertNotIn("random-value-for-id", codes(src))

    def test_dice_ok(self):
        src = "import random\nroll = random.randint(1, 6)\n"
        self.assertNotIn("random-value-for-id", codes(src))


class PredictableIdFromTime(unittest.TestCase):
    def test_token_from_time(self):
        src = "import time\nreset_token = str(int(time.time()))\n"
        self.assertIn("predictable-id-from-time", codes(src))

    def test_id_from_pid(self):
        src = "import os\nrequest_id = os.getpid()\n"
        self.assertIn("predictable-id-from-time", codes(src))

    def test_timestamp_ok(self):
        src = "import time\ncreated_at = time.time()\n"
        self.assertNotIn("predictable-id-from-time", codes(src))

    def test_seed_from_time_not_this_rule(self):
        src = "import random, time\nrandom.seed(time.time())\n"
        self.assertNotIn("predictable-id-from-time", codes(src))


class SeedRules(unittest.TestCase):
    def test_seed_constant(self):
        src = "import random\nrandom.seed(42)\n"
        self.assertIn("seed-with-constant", codes(src))

    def test_seed_constant_string(self):
        src = "import random\nrandom.seed('hunter2')\n"
        self.assertIn("seed-with-constant", codes(src))

    def test_seed_no_arg_ok(self):
        src = "import random\nrandom.seed()\n"
        self.assertNotIn("seed-with-constant", codes(src))

    def test_seed_variable_ok(self):
        src = "import random\nrandom.seed(user_seed)\n"
        self.assertNotIn("seed-with-constant", codes(src))

    def test_seed_in_test_ok(self):
        src = ("import random\ndef test_draw():\n"
               "    random.seed(42)\n")
        self.assertNotIn("seed-with-constant", codes(src))

    def test_seed_from_time(self):
        src = "import random, time\nrandom.seed(time.time())\n"
        self.assertIn("seed-from-predictable-source", codes(src))

    def test_seed_from_int_time(self):
        src = "import random, time\nrandom.seed(int(time.time()))\n"
        self.assertIn("seed-from-predictable-source", codes(src))

    def test_seed_from_pid(self):
        src = "import os, random\nrandom.seed(os.getpid())\n"
        self.assertIn("seed-from-predictable-source", codes(src))

    def test_seed_from_hash(self):
        src = "import random\nrandom.seed(hash(name))\n"
        self.assertIn("seed-from-hash", codes(src))

    def test_seed_from_digest_ok(self):
        src = ("import hashlib, random\n"
               "random.seed(int.from_bytes("
               "hashlib.sha256(name.encode()).digest()[:8]))\n")
        self.assertNotIn("seed-from-hash", codes(src))

    def test_global_seed_in_function(self):
        src = ("import random\ndef setup():\n"
               "    random.seed(1)\n")
        self.assertIn("global-seed-in-library-code", codes(src))

    def test_global_seed_module_level_info(self):
        src = "import random\nrandom.seed()\n"
        findings = scan_text(src)
        match = [f for f in findings
                 if f.code == "global-seed-in-library-code"]
        self.assertEqual(1, len(match))
        self.assertEqual("info", match[0].severity)

    def test_seed_under_main_guard_ok(self):
        src = ("import random\n"
               "if __name__ == '__main__':\n"
               "    random.seed(42)\n")
        self.assertNotIn("global-seed-in-library-code",
                         codes(src))

    def test_private_instance_seed_ok(self):
        src = ("import random\ndef setup():\n"
               "    rng = random.Random()\n"
               "    rng.seed(1)\n")
        self.assertNotIn("global-seed-in-library-code",
                         codes(src))

    def test_seed_in_loop(self):
        src = ("import random\nfor i in range(10):\n"
               "    random.seed(i)\n    print(random.random())\n")
        self.assertIn("seed-in-loop", codes(src))

    def test_seed_before_loop_ok(self):
        src = ("import random\nrandom.seed()\n"
               "for i in range(10):\n    print(random.random())\n")
        self.assertNotIn("seed-in-loop", codes(src))

    def test_random_constant_in_loop(self):
        src = ("import random\nfor i in range(10):\n"
               "    rng = random.Random(42)\n"
               "    print(rng.random())\n")
        self.assertIn("seed-in-loop", codes(src))

    def test_fixed_seed_every_call(self):
        src = ("import random\ndef draw():\n"
               "    rng = random.Random(42)\n"
               "    return rng.random()\n")
        self.assertIn("fixed-seed-every-call", codes(src))

    def test_fixed_seed_module_level_ok(self):
        src = "import random\nrng = random.Random(42)\n"
        self.assertNotIn("fixed-seed-every-call", codes(src))

    def test_unseeded_instance_in_function_ok(self):
        src = ("import random\ndef draw():\n"
               "    rng = random.Random()\n"
               "    return rng.random()\n")
        self.assertNotIn("fixed-seed-every-call", codes(src))


class ShuffleRules(unittest.TestCase):
    def test_assign_shuffle(self):
        src = "import random\nshuffled = random.shuffle(items)\n"
        self.assertIn("shuffle-return-value-used", codes(src))

    def test_return_shuffle(self):
        src = ("import random\ndef f(items):\n"
               "    return random.shuffle(items)\n")
        self.assertIn("shuffle-return-value-used", codes(src))

    def test_print_shuffle(self):
        src = "import random\nprint(random.shuffle(items))\n"
        self.assertIn("shuffle-return-value-used", codes(src))

    def test_bare_shuffle_ok(self):
        src = "import random\nrandom.shuffle(items)\n"
        self.assertNotIn("shuffle-return-value-used", codes(src))

    def test_shuffle_tuple(self):
        src = "import random\nrandom.shuffle((1, 2, 3))\n"
        self.assertIn("shuffle-immutable-sequence", codes(src))

    def test_shuffle_string(self):
        src = "import random\nrandom.shuffle('abc')\n"
        self.assertIn("shuffle-immutable-sequence", codes(src))

    def test_shuffle_sorted_copy(self):
        src = "import random\nrandom.shuffle(sorted(items))\n"
        self.assertIn("shuffle-immutable-sequence", codes(src))

    def test_shuffle_list_ok(self):
        src = "import random\nrandom.shuffle(items)\n"
        self.assertNotIn("shuffle-immutable-sequence", codes(src))


class ChoiceSampleRules(unittest.TestCase):
    def test_choice_set(self):
        self.assertIn("choice-on-set-or-dict",
                      codes("import random\nx = random.choice({1, 2})\n"))

    def test_choice_dict(self):
        self.assertIn("choice-on-set-or-dict",
                      codes("import random\nx = random.choice({'a': 1})\n"))

    def test_choice_keys_view(self):
        self.assertIn("choice-on-set-or-dict",
                      codes("import random\nx = random.choice(d.keys())\n"))

    def test_choice_list_ok(self):
        self.assertNotIn("choice-on-set-or-dict",
                         codes("import random\nx = random.choice([1, 2])\n"))

    def test_choice_sorted_set_ok(self):
        self.assertNotIn(
            "choice-on-set-or-dict",
            codes("import random\nx = random.choice(sorted({1, 2}))\n"))

    def test_choice_empty(self):
        self.assertIn("choice-from-empty-sequence",
                      codes("import random\nx = random.choice([])\n"))

    def test_choices_empty(self):
        self.assertIn("choice-from-empty-sequence",
                      codes("import random\nx = random.choices(())\n"))

    def test_choice_nonempty_ok(self):
        self.assertNotIn("choice-from-empty-sequence",
                         codes("import random\nx = random.choice([1])\n"))

    def test_sample_set(self):
        self.assertIn("sample-on-set-or-dict",
                      codes("import random\nx = random.sample({1, 2}, 1)\n"))

    def test_sample_dict_ok_list(self):
        self.assertNotIn("sample-on-set-or-dict",
                         codes("import random\nx = random.sample([1, 2], 1)\n"))

    def test_sample_too_large(self):
        self.assertIn("sample-larger-than-population",
                      codes("import random\nx = random.sample([1, 2], 3)\n"))

    def test_sample_negative_k(self):
        self.assertIn("sample-larger-than-population",
                      codes("import random\nx = random.sample([1, 2], -1)\n"))

    def test_sample_exact_ok(self):
        self.assertNotIn("sample-larger-than-population",
                         codes("import random\nx = random.sample([1, 2], 2)\n"))

    def test_sample_variable_population_ok(self):
        self.assertNotIn("sample-larger-than-population",
                         codes("import random\nx = random.sample(items, 3)\n"))

    def test_sample_counts_mismatch(self):
        src = "import random\nx = random.sample([1, 2], 1, counts=[1])\n"
        self.assertIn("sample-counts-mismatch", codes(src))

    def test_sample_counts_ok(self):
        src = "import random\nx = random.sample([1, 2], 2, counts=[2, 1])\n"
        self.assertNotIn("sample-counts-mismatch", codes(src))
        self.assertNotIn("sample-larger-than-population",
                         codes(src))

    def test_sample_counts_sum_too_small(self):
        src = "import random\nx = random.sample([1, 2], 3, counts=[1, 1])\n"
        self.assertIn("sample-larger-than-population", codes(src))


class RangeRules(unittest.TestCase):
    def test_randint_len(self):
        src = "import random\ni = random.randint(0, len(items))\n"
        self.assertIn("randint-upper-bound-is-length", codes(src))

    def test_randint_len_minus_one_ok(self):
        src = "import random\ni = random.randint(0, len(items) - 1)\n"
        self.assertNotIn("randint-upper-bound-is-length",
                         codes(src))

    def test_randrange_len_ok(self):
        src = "import random\ni = random.randrange(len(items))\n"
        self.assertNotIn("randint-upper-bound-is-length",
                         codes(src))

    def test_randrange_len_plus_one(self):
        src = "import random\ni = random.randrange(0, len(items) + 1)\n"
        self.assertIn("randint-upper-bound-is-length", codes(src))

    def test_numpy_randint_len_ok(self):
        # numpy's upper bound is exclusive, so this is right.
        src = "import numpy as np\ni = np.random.randint(0, len(items))\n"
        self.assertNotIn("randint-upper-bound-is-length",
                         codes(src))

    def test_randint_dice_ok(self):
        src = "import random\nd = random.randint(1, 6)\n"
        self.assertEqual([], codes(src))

    def test_randint_reversed(self):
        self.assertIn("invalid-random-range",
                      codes("import random\nx = random.randint(10, 1)\n"))

    def test_randint_same_bounds(self):
        self.assertIn("invalid-random-range",
                      codes("import random\nx = random.randint(5, 5)\n"))

    def test_randrange_zero(self):
        self.assertIn("invalid-random-range",
                      codes("import random\nx = random.randrange(0)\n"))

    def test_randrange_step_zero(self):
        self.assertIn("invalid-random-range",
                      codes("import random\nx = random.randrange(0, 10, 0)\n"))

    def test_randint_float_bound(self):
        self.assertIn("invalid-random-range",
                      codes("import random\nx = random.randint(1.5, 5)\n"))

    def test_randrange_ok(self):
        self.assertNotIn("invalid-random-range",
                         codes("import random\nx = random.randrange(10)\n"))

    def test_getrandbits_zero(self):
        self.assertIn("invalid-random-range",
                      codes("import random\nx = random.getrandbits(0)\n"))

    def test_randbelow_one(self):
        self.assertIn("invalid-random-range",
                      codes("import secrets\nx = secrets.randbelow(1)\n"))

    def test_randbelow_ok(self):
        self.assertNotIn("invalid-random-range",
                         codes("import secrets\nx = secrets.randbelow(100)\n"))


class ScalingAndModulo(unittest.TestCase):
    def test_int_random_scaling(self):
        src = "import random\nd = int(random.random() * 6)\n"
        self.assertIn("int-random-scaling", codes(src))

    def test_round_random_scaling(self):
        src = "import random\nd = round(random.random() * 6)\n"
        self.assertIn("int-random-scaling", codes(src))

    def test_randrange_ok(self):
        src = "import random\nd = random.randrange(6)\n"
        self.assertNotIn("int-random-scaling", codes(src))

    def test_int_of_other_ok(self):
        src = "x = int(price * 100)\n"
        self.assertNotIn("int-random-scaling", codes(src))

    def test_modulo_bias_getrandbits(self):
        src = "import random\nb = random.getrandbits(8) % 100\n"
        self.assertIn("modulo-bias", codes(src))

    def test_modulo_bias_randbelow(self):
        src = "import secrets\nb = secrets.randbelow(256) % 100\n"
        self.assertIn("modulo-bias", codes(src))

    def test_modulo_power_of_two_ok(self):
        src = "import random\nb = random.getrandbits(8) % 16\n"
        self.assertNotIn("modulo-bias", codes(src))

    def test_randrange_no_modulo_ok(self):
        src = "import random\nb = random.randrange(100)\n"
        self.assertNotIn("modulo-bias", codes(src))

    def test_plain_modulo_ok(self):
        src = "b = total % 100\n"
        self.assertNotIn("modulo-bias", codes(src))


class UuidRules(unittest.TestCase):
    def test_uuid1(self):
        self.assertIn("uuid1-leaks-host-and-time",
                      codes("import uuid\nx = uuid.uuid1()\n"))

    def test_uuid1_from_import(self):
        self.assertIn("uuid1-leaks-host-and-time",
                      codes("from uuid import uuid1\nx = uuid1()\n"))

    def test_uuid4_ok(self):
        self.assertNotIn("uuid1-leaks-host-and-time",
                         codes("import uuid\nx = uuid.uuid4()\n"))

    def test_uuid_truncated_str(self):
        self.assertIn("uuid-truncated",
                      codes("import uuid\nx = str(uuid.uuid4())[:8]\n"))

    def test_uuid_truncated_hex(self):
        self.assertIn("uuid-truncated",
                      codes("import uuid\nx = uuid.uuid4().hex[:6]\n"))

    def test_uuid_split_first(self):
        self.assertIn(
            "uuid-truncated",
            codes("import uuid\nx = str(uuid.uuid4()).split('-')[0]\n"))

    def test_uuid_int_modulo(self):
        self.assertIn("uuid-truncated",
                      codes("import uuid\nx = uuid.uuid4().int % 100000\n"))

    def test_uuid_full_ok(self):
        self.assertNotIn("uuid-truncated",
                         codes("import uuid\nx = str(uuid.uuid4())\n"))

    def test_uuid_hex_full_slice_ok(self):
        self.assertNotIn("uuid-truncated",
                         codes("import uuid\nx = uuid.uuid4().hex[:32]\n"))


class HashRules(unittest.TestCase):
    def test_hash_for_password(self):
        self.assertIn("hash-for-security",
                      codes("password_digest = hash(password)\n"))

    def test_hash_for_token(self):
        self.assertIn("hash-for-security",
                      codes("token = str(hash(user))\n"))

    def test_hash_shard_modulo(self):
        self.assertIn("hash-not-stable-across-processes",
                      codes("bucket = hash(user_key) % 8\n"))

    def test_hash_shard_name(self):
        self.assertIn("hash-not-stable-across-processes",
                      codes("shard = hash(user_key)\n"))

    def test_hash_in_memory_ok(self):
        self.assertNotIn("hash-not-stable-across-processes",
                         codes("cache_key = hash((a, b))\n"))
        self.assertNotIn("hash-for-security",
                         codes("cache_key = hash((a, b))\n"))

    def test_hashlib_ok(self):
        src = ("import hashlib\n"
               "bucket = int.from_bytes("
               "hashlib.sha256(k).digest()[:8]) % 8\n")
        self.assertNotIn("hash-not-stable-across-processes",
                         codes(src))


class TokenSizeRules(unittest.TestCase):
    def test_getrandbits_small_token(self):
        src = "import random\ntoken = random.getrandbits(32)\n"
        self.assertIn("random-bits-too-small-for-token",
                      codes(src))

    def test_randbytes_small_token(self):
        src = ("import random\n"
               "sr = random.SystemRandom()\n"
               "token = sr.randbytes(4)\n")
        self.assertIn("random-bits-too-small-for-token",
                      codes(src))

    def test_getrandbits_large_ok(self):
        src = ("import random\n"
               "sr = random.SystemRandom()\n"
               "token = sr.getrandbits(128)\n")
        self.assertNotIn("random-bits-too-small-for-token",
                         codes(src))

    def test_getrandbits_small_non_token_ok(self):
        src = "import random\nchecksum = random.getrandbits(32)\n"
        self.assertNotIn("random-bits-too-small-for-token",
                         codes(src))

    def test_secrets_token_hex_short(self):
        self.assertIn("secrets-token-too-short",
                      codes("import secrets\nt = secrets.token_hex(4)\n"))

    def test_secrets_token_urlsafe_short(self):
        self.assertIn(
            "secrets-token-too-short",
            codes("import secrets\nt = secrets.token_urlsafe(8)\n"))

    def test_secrets_token_default_ok(self):
        self.assertNotIn("secrets-token-too-short",
                         codes("import secrets\nt = secrets.token_hex()\n"))

    def test_secrets_token_16_ok(self):
        self.assertNotIn("secrets-token-too-short",
                         codes("import secrets\nt = secrets.token_hex(16)\n"))


class TokenCompare(unittest.TestCase):
    def test_token_equality(self):
        src = "if provided_token == expected_token:\n    pass\n"
        self.assertIn("token-compare-not-constant-time",
                      codes(src))

    def test_password_equality(self):
        src = "ok = password == stored_password\n"
        self.assertIn("token-compare-not-constant-time",
                      codes(src))

    def test_compare_digest_ok(self):
        src = ("import hmac\n"
               "ok = hmac.compare_digest(provided_token, "
               "expected_token)\n")
        self.assertNotIn("token-compare-not-constant-time",
                         codes(src))

    def test_token_none_ok(self):
        src = "if token == None:\n    pass\n"
        self.assertNotIn("token-compare-not-constant-time",
                         codes(src))

    def test_username_equality_ok(self):
        src = "if username == expected:\n    pass\n"
        self.assertNotIn("token-compare-not-constant-time",
                         codes(src))


class ChoicesWeights(unittest.TestCase):
    def test_weights_length_mismatch(self):
        src = ("import random\n"
               "x = random.choices([1, 2, 3], weights=[1, 1])\n")
        self.assertIn("choices-weights-invalid", codes(src))

    def test_both_weights(self):
        src = ("import random\n"
               "x = random.choices([1, 2], weights=[1, 1], "
               "cum_weights=[1, 2])\n")
        self.assertIn("choices-weights-invalid", codes(src))

    def test_weights_all_zero(self):
        src = ("import random\n"
               "x = random.choices([1, 2], weights=[0, 0])\n")
        self.assertIn("choices-weights-invalid", codes(src))

    def test_weights_negative(self):
        src = ("import random\n"
               "x = random.choices([1, 2], weights=[-1, 2])\n")
        self.assertIn("choices-weights-invalid", codes(src))

    def test_cum_weights_decreasing(self):
        src = ("import random\n"
               "x = random.choices([1, 2], cum_weights=[2, 1])\n")
        self.assertIn("choices-weights-invalid", codes(src))

    def test_weights_ok(self):
        src = ("import random\n"
               "x = random.choices([1, 2], weights=[3, 1])\n")
        self.assertNotIn("choices-weights-invalid", codes(src))

    def test_weights_variable_ok(self):
        src = ("import random\n"
               "x = random.choices(items, weights=weights)\n")
        self.assertNotIn("choices-weights-invalid", codes(src))


class DistributionParameters(unittest.TestCase):
    def test_gauss_negative_sigma(self):
        self.assertIn("invalid-distribution-parameter",
                      codes("import random\nx = random.gauss(0, -1)\n"))

    def test_gauss_ok(self):
        self.assertNotIn("invalid-distribution-parameter",
                         codes("import random\nx = random.gauss(0, 1)\n"))

    def test_triangular_mode_outside(self):
        self.assertIn(
            "invalid-distribution-parameter",
            codes("import random\nx = random.triangular(0, 1, 5)\n"))

    def test_triangular_ok(self):
        self.assertNotIn(
            "invalid-distribution-parameter",
            codes("import random\nx = random.triangular(0, 1, 0.5)\n"))

    def test_beta_zero_alpha(self):
        self.assertIn("invalid-distribution-parameter",
                      codes("import random\nx = random.betavariate(0, 1)\n"))

    def test_gamma_negative(self):
        self.assertIn(
            "invalid-distribution-parameter",
            codes("import random\nx = random.gammavariate(1, -1)\n"))

    def test_expovariate_negative(self):
        self.assertIn("invalid-distribution-parameter",
                      codes("import random\nx = random.expovariate(-2)\n"))

    def test_expovariate_ok(self):
        self.assertNotIn("invalid-distribution-parameter",
                         codes("import random\nx = random.expovariate(2)\n"))

    def test_uniform_swapped(self):
        self.assertIn("invalid-distribution-parameter",
                      codes("import random\nx = random.uniform(10, 1)\n"))

    def test_uniform_ok(self):
        self.assertNotIn("invalid-distribution-parameter",
                         codes("import random\nx = random.uniform(1, 10)\n"))

    def test_variable_parameters_ok(self):
        self.assertNotIn("invalid-distribution-parameter",
                         codes("import random\nx = random.gauss(mu, sigma)\n"))


class NumpyRules(unittest.TestCase):
    def test_legacy_seed(self):
        src = "import numpy as np\nnp.random.seed(0)\n"
        self.assertIn("numpy-legacy-random", codes(src))

    def test_legacy_rand(self):
        src = "import numpy as np\nx = np.random.rand(3)\n"
        self.assertIn("numpy-legacy-random", codes(src))

    def test_random_state(self):
        src = "import numpy as np\nrs = np.random.RandomState(0)\n"
        self.assertIn("numpy-legacy-random", codes(src))

    def test_default_rng_ok(self):
        src = ("import numpy as np\n"
               "rng = np.random.default_rng(0)\n"
               "x = rng.random(3)\n")
        self.assertNotIn("numpy-legacy-random", codes(src))

    def test_choice_probabilities_sum(self):
        src = ("import numpy as np\n"
               "x = np.random.choice([1, 2], p=[0.5, 0.4])\n")
        self.assertIn("numpy-choice-probabilities-invalid",
                      codes(src))

    def test_choice_probabilities_length(self):
        src = ("import numpy as np\n"
               "x = np.random.choice([1, 2], p=[0.5, 0.5, 0.0])\n")
        self.assertIn("numpy-choice-probabilities-invalid",
                      codes(src))

    def test_choice_replace_false_too_big(self):
        src = ("import numpy as np\n"
               "x = np.random.choice([1, 2], size=3, "
               "replace=False)\n")
        self.assertIn("numpy-choice-probabilities-invalid",
                      codes(src))

    def test_choice_probabilities_ok(self):
        src = ("import numpy as np\n"
               "rng = np.random.default_rng()\n"
               "x = rng.choice([1, 2], p=[0.25, 0.75])\n")
        self.assertNotIn("numpy-choice-probabilities-invalid",
                         codes(src))


class ForkAndSystemRandom(unittest.TestCase):
    def test_fork_with_random(self):
        src = ("import os, random\npid = os.fork()\n"
               "x = random.random()\n")
        self.assertIn("fork-shared-random-state", codes(src))

    def test_fork_reseeded_ok(self):
        src = ("import os, random\n"
               "def child():\n"
               "    pid = os.fork()\n"
               "    random.seed()\n"
               "    return random.random()\n")
        self.assertNotIn("fork-shared-random-state", codes(src))

    def test_fork_without_random_ok(self):
        src = "import os\npid = os.fork()\nprint(pid)\n"
        self.assertNotIn("fork-shared-random-state", codes(src))

    def test_systemrandom_seed_noop(self):
        src = ("import random\nsr = random.SystemRandom()\n"
               "sr.seed(1)\n")
        self.assertIn("systemrandom-state-misuse", codes(src))

    def test_systemrandom_getstate(self):
        src = "import random\nx = random.SystemRandom().getstate()\n"
        self.assertIn("systemrandom-state-misuse", codes(src))

    def test_random_instance_seed_ok(self):
        src = ("import random\nrng = random.Random()\n"
               "rng.seed(1)\n")
        self.assertNotIn("systemrandom-state-misuse", codes(src))


class ProbabilityChecks(unittest.TestCase):
    def test_random_float_equality(self):
        src = "import random\nif random.random() == 0.5:\n    pass\n"
        self.assertIn("random-float-equality", codes(src))

    def test_uniform_equality(self):
        src = "import random\nif random.uniform(0, 1) != 0.5:\n    pass\n"
        self.assertIn("random-float-equality", codes(src))

    def test_probability_less_than_ok(self):
        src = "import random\nif random.random() < 0.25:\n    pass\n"
        self.assertNotIn("random-float-equality", codes(src))
        self.assertNotIn("impossible-probability-check",
                         codes(src))

    def test_randint_equality_ok(self):
        src = "import random\nif random.randint(1, 6) == 6:\n    pass\n"
        self.assertNotIn("random-float-equality", codes(src))

    def test_percent_confusion(self):
        src = "import random\nif random.random() < 25:\n    pass\n"
        self.assertIn("impossible-probability-check", codes(src))

    def test_never_true(self):
        src = "import random\nif random.random() > 1:\n    pass\n"
        self.assertIn("impossible-probability-check", codes(src))

    def test_flipped_comparison(self):
        src = "import random\nif 0 > random.random():\n    pass\n"
        self.assertIn("impossible-probability-check", codes(src))

    def test_variable_bound_ok(self):
        src = "import random\nif random.random() < p:\n    pass\n"
        self.assertNotIn("impossible-probability-check",
                         codes(src))


class CliTests(unittest.TestCase):
    def test_clean_file_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "clean.py")
            with open(path, "w") as fh:
                fh.write("x = 1\n")
            rc, out, _ = run_cli([path])
        self.assertEqual(0, rc)
        self.assertIn("0 error(s), 0 warning(s), 0 info", out)

    def test_finding_exit_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bad.py")
            with open(path, "w") as fh:
                fh.write("import random\ntoken = random.random()\n")
            rc, out, _ = run_cli([path])
        self.assertEqual(1, rc)
        self.assertIn("insecure-random-for-security", out)

    def test_info_only_exit_zero(self):
        src = "import numpy as np\nx = np.random.rand(3)\n"
        rc, out, _ = run_cli(["-"], stdin_text=src)
        self.assertEqual(0, rc)
        self.assertIn("numpy-legacy-random", out)

    def test_stdin(self):
        rc, out, _ = run_cli(
            ["-"],
            stdin_text="import random\nx = random.shuffle(items)\n")
        self.assertEqual(1, rc)
        self.assertIn("<stdin>:2:", out)

    def test_missing_file_exit_two(self):
        rc, _, err = run_cli(["/nonexistent/nope.py"])
        self.assertEqual(2, rc)
        self.assertIn("no such file", err)

    def test_directory_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "a.py"), "w") as fh:
                fh.write("import random\ntoken = random.random()\n")
            with open(os.path.join(tmp, "b.txt"), "w") as fh:
                fh.write("import random\ntoken = random.random()\n")
            rc, out, _ = run_cli([tmp])
        self.assertEqual(1, rc)
        self.assertIn("1 file(s)", out)

    def test_json_format(self):
        rc, out, _ = run_cli(
            ["--format", "json", "-"],
            stdin_text="import random\ntoken = random.random()\n")
        self.assertEqual(1, rc)
        data = json.loads(out)
        self.assertEqual(1, data["summary"]["error"])
        self.assertEqual("insecure-random-for-security",
                         data["findings"][0]["code"])

    def test_scan_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "a.py")
            with open(path, "w") as fh:
                fh.write("def broken(:\n")
            findings = scan_file(path)
        self.assertEqual("syntax-error", findings[0].code)

    def test_findings_sorted_by_line(self):
        src = ("import random\n"
               "x = random.shuffle(items)\n"
               "token = random.random()\n")
        lines = [f.line for f in scan_text(src)]
        self.assertEqual(sorted(lines), lines)


if __name__ == "__main__":
    unittest.main()
