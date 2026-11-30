import hashlib
import secrets

from curve import EllipticCurve, Point

P: int = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
A: int = 0
B: int = 7
GX: int = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY: int = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
N: int = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

SECP256K1: EllipticCurve = EllipticCurve(A, B, P)
G: Point = Point(SECP256K1, GX, GY)


def generate_keypair() -> tuple[int, Point]:
    private_key = secrets.randbelow(N - 1) + 1
    public_key = private_key * G
    return private_key, public_key


def sign(private_key: int, message: str) -> tuple[int, int]:
    z = int.from_bytes(hashlib.sha256(message.encode("utf-8")).digest(), "big")

    while True:
        k = secrets.randbelow(N - 1) + 1 #Egyszer használatos kulcs
        r_point = k * G
        assert r_point.x is not None
        r = r_point.x % N
        if r == 0:
            continue

        s = pow(k, -1, N) * (z + r * private_key) % N
        if s == 0:
            continue

        return r, s


def verify(public_key: Point, message: str, signature: tuple[int, int]) -> bool:
    r, s = signature
    if not (1 <= r < N and 1 <= s < N):
        return False

    z = int.from_bytes(hashlib.sha256(message.encode("utf-8")).digest(), "big")
    w = pow(s, -1, N)
    u1 = (z * w) % N
    u2 = (r * w) % N

    check_point = (u1 * G) + (u2 * public_key)
    if check_point.x is None:
        return False

    return (check_point.x % N) == r
