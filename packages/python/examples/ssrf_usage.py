"""
VibeShield SSRF URL Validator — Usage Example

Shows the static check (validate_url / enforce_safe_url), its options, and the DNS-aware check
(resolve_and_validate_url). The DNS answers below come from an injected resolver, so the example
prints the same output everywhere and sends nothing to the network.

Run with: python examples/ssrf_usage.py
"""

import asyncio
import os
import sys

# Allow importing from vibeshield/
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from vibeshield import validate_url, enforce_safe_url, resolve_and_validate_url, VibeShieldSSRFError

print("=============================================================")
print("[SECURE] VIBESHIELD SSRF URL VALIDATION DEMO")
print("=============================================================\n")

CYRILLIC_E = chr(0x435)  # looks like a Latin "e"
LOOKALIKE = f"http://googl{CYRILLIC_E}.com"

# A set of URLs to analyze
test_urls = [
    # Safe URLs
    "https://example.com",
    "http://api.github.com/users/octocat",

    # Forbidden protocol
    "file:///etc/passwd",
    "gopher://localhost:70/11",

    # Loopback names and addresses
    "http://localhost/admin",
    "http://foo.localhost./",
    "http://127.0.0.1:8080/dashboard",
    "http://[::1]",

    # Private subnets and cloud metadata
    "http://192.168.1.1/setup",
    "http://10.0.0.1/metadata",
    "http://169.254.169.254/latest/meta-data/",
    "http://metadata.google.internal/computeMetadata/v1/",

    # Bypasses / obfuscated addresses
    "http://2130706433/",          # Decimal equivalent of 127.0.0.1
    "http://0x7f.0.0.1/",          # Hex representation
    "http://0177.0.0.1/",          # Octal representation
    "http://127.1/",               # Shortened representation (fewer parts)
    "http://127.0.0.%31/",         # Percent-encoded digit
    "http://[64:ff9b::7f00:1]/",   # NAT64 form of 127.0.0.1

    # Ambiguous URLs
    "http://user:secret@example.com/",
    "http://example.com\\@127.0.0.1/",

    # Carrier-grade NAT
    "http://100.64.0.1/",
]


def safe_print(label: str, text: str):
    # Encode with backslashreplace for safe printing in terminal environments
    safe_text = text.encode("ascii", errors="backslashreplace").decode("ascii")
    print(f"{label:<10} {safe_text}")


print("--- 1. Using validate_url() (static) ---")
for url in test_urls:
    result = validate_url(url)
    if result["safe"]:
        safe_print("[SAFE]", url)
    else:
        safe_print("[BLOCKED]", url)
        safe_print("  Reason:", f"{result['reason']} ({result['code']})")
    print()

print("\n--- 2. Using enforce_safe_url() ---")
for url in ["https://example.com", "http://192.168.1.1/?token=abc"]:
    try:
        enforce_safe_url(url)
        safe_print("[SAFE]", url)
    except VibeShieldSSRFError as e:
        # The message holds the reason only; the URL stays on e.url for server-side use.
        safe_print("[BLOCKED]", f"Caught Exception: {e}")
        safe_print("", f"e.url is available to your code: {e.url == url}")
    print()

print("\n--- 3. Options ---")
safe_print("default", f"http://localhost:3000/ -> {validate_url('http://localhost:3000/')}")
safe_print("allowed", f"allow_hosts=['localhost'] -> {validate_url('http://localhost:3000/', allow_hosts=['localhost'])}")
safe_print("private", f"http://10.0.0.1/ allow_private_networks=True -> {validate_url('http://10.0.0.1/', allow_private_networks=True)}")
safe_print("metadata", f"http://169.254.169.254/ allow_private_networks=True -> {validate_url('http://169.254.169.254/', allow_private_networks=True)}")
safe_print("IDN", f"{LOOKALIKE} default -> {validate_url(LOOKALIKE)}")
safe_print("IDN", f"{LOOKALIKE} allow_international_hosts=False -> {validate_url(LOOKALIKE, allow_international_hosts=False)}")

print("\n--- 4. DNS-aware check (resolver injected for the demo) ---")
DEMO_DNS = {
    "api.example.com": ["93.184.216.34"],
    "127.0.0.1.nip.io": ["127.0.0.1"],
    "rebind.example.com": ["93.184.216.34", "10.0.0.5"],
}


def lookup(hostname: str):
    return DEMO_DNS[hostname]  # KeyError stands in for "name not found"


async def dns_demo():
    for url in ["https://api.example.com/v1", "http://127.0.0.1.nip.io/", "http://rebind.example.com/", "http://unknown.example.com/"]:
        static = validate_url(url)
        resolved = await resolve_and_validate_url(url, lookup=lookup)
        safe_print("URL", url)
        safe_print("", f"validate_url (static):    {'safe' if static['safe'] else static['reason']}")
        outcome = f"safe -> {', '.join(resolved['addresses'])}" if resolved["safe"] else resolved["reason"]
        safe_print("", f"resolve_and_validate_url: {outcome}")
        print()


asyncio.run(dns_demo())

print("=============================================================")
print("TIP: use vibe_fetch() for outbound requests. It runs the DNS-aware")
print("check on the URL and on every redirect hop and connects to the address")
print("it checked. enforce_safe_url() alone is static.")
print("=============================================================")
