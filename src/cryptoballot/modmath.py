"""Week 10: Cryptographic math (implemented from scratch).
Modular arithmetic, GCD, extended Euclid, modular inverse,
square-and-multiply, Miller-Rabin, Fermat test, Euler totient,
prime and safe-prime generation."""
import secrets

SMALL_PRIMES = [p for p in range(2, 2000) if all(p % d for d in range(2, int(p ** 0.5) + 1))]


def gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return abs(a)


def egcd(a: int, b: int):
    """Extended Euclid: returns (g, x, y) with a*x + b*y = g."""
    x0, y0, x1, y1 = 1, 0, 0, 1
    while b:
        q = a // b
        a, b = b, a - q * b
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    return a, x0, y0


def modinv(a: int, m: int) -> int:
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError("modular inverse does not exist")
    return x % m


def mod_exp(base: int, exp: int, mod: int) -> int:
    """Square-and-multiply (left-to-right)."""
    if mod == 1:
        return 0
    result, base = 1, base % mod
    for bit in bin(exp)[2:]:
        result = (result * result) % mod
        if bit == "1":
            result = (result * base) % mod
    return result


def fermat_test(n: int, rounds: int = 20) -> bool:
    """Fermat's Little Theorem: a^(n-1) = 1 (mod n). Fooled by Carmichael numbers."""
    if n < 4:
        return n in (2, 3)
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        if mod_exp(a, n - 1, n) != 1:
            return False
    return True


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin (not fooled by Carmichael numbers)."""
    if n < 2:
        return False
    for p in SMALL_PRIMES[:50]:
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = mod_exp(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def euler_totient(n: int) -> int:
    """phi(n) by trial factorisation (small n, for teaching/demo)."""
    result, m, p = n, n, 2
    while p * p <= m:
        if m % p == 0:
            while m % p == 0:
                m //= p
            result -= result // p
        p += 1
    if m > 1:
        result -= result // m
    return result


def gen_prime(bits: int) -> int:
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if any(c % p == 0 for p in SMALL_PRIMES):
            continue
        if is_probable_prime(c):
            return c


def gen_safe_prime(bits: int):
    """Return (p, q) with p = 2q + 1, both prime."""
    while True:
        q = secrets.randbits(bits - 1) | (1 << (bits - 2)) | 1
        p = 2 * q + 1
        if any(q % s == 0 or p % s == 0 for s in SMALL_PRIMES):
            continue
        if is_probable_prime(q, 8) and is_probable_prime(p, 8) \
                and is_probable_prime(q) and is_probable_prime(p):
            return p, q
