class EllipticCurve:
    def __init__(self, a: int, b: int, p: int) -> None:
        if p <= 3:
            raise ValueError("A modulusnak (p) 3-nál nagyobb prímszámnak kell lennie.")
        if (4 * a**3 + 27 * b**2) % p == 0:
            raise ValueError("A görbe szinguláris (4a^3 + 27b^2 ≡ 0 mod p).")
        self.a: int = a % p
        self.b: int = b % p
        self.p: int = p

    def is_on_curve(self, x: int | None, y: int | None) -> bool:
        if x is None and y is None:
            return True
        if x is None or y is None:
            return False
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, EllipticCurve):
            return False
        return self.a == other.a and self.b == other.b and self.p == other.p

    def __repr__(self) -> str:
        return f"EllipticCurve(y^2 = x^3 + {self.a}x + {self.b} mod {self.p})"


class Point:
    def __init__(self, curve: EllipticCurve, x: int | None, y: int | None) -> None:
        if not curve.is_on_curve(x, y):
            raise ValueError(f"A ({x}, {y}) pont nincs a görbén.")
        self.curve: EllipticCurve = curve
        self.x: int | None = x % curve.p if x is not None else None
        self.y: int | None = y % curve.p if y is not None else None

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Point):
            return False
        return self.curve == other.curve and self.x == other.x and self.y == other.y

    def __add__(self, other: "Point") -> "Point":
        if self.x is None:
            return other
        if other.x is None:
            return self

        p = self.curve.p
        x1, y1 = self.x, self.y
        x2, y2 = other.x, other.y
        assert y1 is not None and y2 is not None

        if x1 == x2 and (y1 + y2) % p == 0:
            return Point(self.curve, None, None)

        if self == other:
            slope = (3 * x1 * x1 + self.curve.a) * pow(2 * y1, -1, p) % p
        else:
            slope = (y2 - y1) * pow((x2 - x1) % p, -1, p) % p

        x3 = (slope * slope - x1 - x2) % p
        y3 = (slope * (x1 - x3) - y1) % p
        return Point(self.curve, x3, y3)

    def __rmul__(self, scalar: int) -> "Point":
        result = Point(self.curve, None, None)
        addend = self
        k = scalar

        while k > 0:
            if k & 1:
                result = result + addend
            addend = addend + addend
            k >>= 1

        return result

    def __repr__(self) -> str:
        if self.x is None:
            return "Point(∞)"
        return f"Point({self.x}, {self.y})"
