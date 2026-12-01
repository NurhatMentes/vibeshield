"""
Passphrases and sentences that are published so widely that they are no secret at all:
the xkcd passphrase, pangrams, quotations, song lines, sayings, and the sentences people
type when asked for a "long" password. They are matched on the folded text without
separators, so spelling variants (hyphens, capitals, accents, leetspeak) need no entry.

This file is the source of truth. After editing it run scripts/generate_auth_data.py, which
regenerates the TypeScript mirror; test-vectors/password.json pins the SHA-256 of the list.
Keep the list modest: an entry must be public, not merely weak.
"""

PUBLISHED_PHRASES = (
    "correct horse battery staple",
    "the quick brown fox jumps over the lazy dog",
    "the quick brown fox",
    "lorem ipsum dolor sit amet",
    "to be or not to be that is the question",
    "to be or not to be",
    "mary had a little lamb",
    "twinkle twinkle little star",
    "never gonna give you up",
    "never gonna let you down",
    "may the force be with you",
    "all you need is love",
    "winter is coming",
    "once upon a time",
    "hakuna matata",
    "open sesame",
    "let me in please",
    "please let me in",
    "this is my password",
    "this is a password",
    "my password is password",
    "password is password",
    "i love you so much",
    "i love you forever",
    "hello world hello world",
    "trust no one",
    "dont tell anyone",
    "one two three four five",
    "ne mutlu türküm diyene",
    "bir varmış bir yokmuş",
    "damlaya damlaya göl olur",
    "benim şifrem bu",
    "bu benim şifrem",
    "şifremi unuttum",
    "seni çok seviyorum",
    "hayatta en hakiki mürşit ilimdir",
    "yurtta sulh cihanda sulh",
    "bir iki üç dört beş",
)
