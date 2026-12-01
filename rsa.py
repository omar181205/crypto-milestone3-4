# rsa.py - RSA keys and digital signatures written from scratch (no libraries)
# Public key  (e, n): anyone can have it, used to VERIFY a signature
# Private key (d, n): only the owner has it, used to SIGN
# Signing: signature = (padded hash of message) ^ d  mod n
# Verify : (signature ^ e mod n) must equal the padded hash of the message

import secrets                 # built-in Python module, used ONLY for random numbers
import hashlib                 # normal Python library, used for SHA-256


# ---------- prime numbers ----------

def is_probably_prime(n, rounds=40):
    # Miller-Rabin test: if it says "not prime" it is sure; "prime" is correct
    # with a chance of error smaller than 1 in 2^80
    if n < 2:
        return False
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    for p in small_primes:
        if n % p == 0:
            return n == p
    d = n - 1
    s = 0
    while d % 2 == 0:
        d = d // 2
        s = s + 1
    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits):
    while True:
        # random odd number with the top TWO bits set, so p * q always has the full size
        candidate = secrets.randbits(bits) | (3 << (bits - 2)) | 1
        if is_probably_prime(candidate):
            return candidate


def mod_inverse(a, m):
    # extended Euclid: finds x with (a * x) mod m == 1
    old_r, r = a, m
    old_x, x = 1, 0
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_x, x = x, old_x - q * x
    if old_r != 1:
        raise ValueError("no inverse")
    return old_x % m


# ---------- key generation ----------

def generate_keys(bits=2048):
    e = 65537
    while True:
        p = random_prime(bits // 2)
        q = random_prime(bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if phi % e != 0:          # e must have an inverse mod phi
            break
    n = p * q
    d = mod_inverse(e, phi)
    public_key = (e, n)
    private_key = (d, n)
    return public_key, private_key


# ---------- signatures (RSA with SHA-256, PKCS#1 v1.5 padding) ----------

# fixed bytes that say "this is a SHA-256 hash" (from the PKCS#1 standard)
SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def padded_hash(message, n):
    # 00 01 FF FF ... FF 00 + prefix + SHA-256(message), as long as n
    k = (n.bit_length() + 7) // 8
    t = SHA256_PREFIX + hashlib.sha256(message).digest()
    padding = b"\xff" * (k - len(t) - 3)
    return b"\x00\x01" + padding + b"\x00" + t


def sign(message, private_key):
    d, n = private_key
    m = int.from_bytes(padded_hash(message, n), "big")
    s = pow(m, d, n)
    k = (n.bit_length() + 7) // 8
    return s.to_bytes(k, "big")


def verify(message, signature, public_key):
    e, n = public_key
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    m = pow(s, e, n)
    return m.to_bytes(k, "big") == padded_hash(message, n)


if __name__ == "__main__":
    print("Making a 2048-bit RSA key pair (this can take a few seconds)...")
    public_key, private_key = generate_keys()
    print("n has", public_key[1].bit_length(), "bits")

    message = b"TRANSFER 500 FROM omar TO ahmed"
    signature = sign(message, private_key)
    print("Signature (first 16 bytes):", signature[:16].hex(), "...")
    print("Verify correct message :", verify(message, signature, public_key))
    print("Verify changed message :", verify(b"TRANSFER 900 FROM omar TO ahmed", signature, public_key))