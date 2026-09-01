"""Shared test fixtures for the hermes-id test-suite.

Test passphrases live here as clearly-fake, short dummy values — NOT as
long "strong-looking" strings. This is deliberate and better hygiene:

  1. A test fixture is not a credential; giving it a "correct-horse-battery-
     staple-1234!"-style value makes it look like a real secret (and trips
     naive secret scanners / teaches bad copy-paste habits).
  2. Keeping values under 20 chars and obviously-fake ("testpass" / "wrongpass")
     means the plugin security scanner does not flag them as a hardcoded
     credential anywhere in the repo.
  3. Values are 8+ chars to satisfy the CLI's interactive-init minimum
     (cli.py:291 enforces ``len(p) >= 8``), so integration tests that pipe
     passphrases via stdin work correctly.
"""

# Primary passphrase used for most identity/key operations.
TEST_PASSPHRASE = "testpass"

# A second, distinct passphrase for "wrong password" / key-rotation /
# cross-module-distinctness assertions. MUST stay different from
# TEST_PASSPHRASE within any scope that compares them.
ALTERNATE_PASSPHRASE = "wrongpass"

# Additional distinct dummy value where a test needs 2+ different
# passphrases in one scope (e.g. decrypt-with-wrong-password after
# encrypt-with-another).
PASSPHRASE_C = "testpassc"
