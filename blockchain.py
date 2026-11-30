import hashlib
import json
import time

from curve import Point
from ecdsa import sign as ecdsa_sign
from ecdsa import verify as ecdsa_verify


class Transaction:
    def __init__(
        self,
        sender: Point,
        recipient: Point,
        amount: float,
        signature: tuple[int, int] | None = None,
        timestamp: float | None = None,
    ) -> None:
        self.sender: Point = sender
        self.recipient: Point = recipient
        self.amount: float = amount
        self.signature: tuple[int, int] | None = signature
        self.timestamp: float = time.time() if timestamp is None else timestamp

    def _payload(self) -> str:
        return json.dumps(
            {
                "sender": [self.sender.x, self.sender.y],
                "recipient": [self.recipient.x, self.recipient.y],
                "amount": self.amount,
                "timestamp": self.timestamp,
            },
            sort_keys=True,
        )

    def sign(self, private_key: int) -> None:
        self.signature = ecdsa_sign(private_key, self._payload())

    def is_valid(self) -> bool:
        if self.signature is None or self.amount <= 0 or self.sender == self.recipient:
            return False
        return ecdsa_verify(self.sender, self._payload(), self.signature)


class Block:
    def __init__(
        self,
        index: int,
        transactions: list[Transaction],
        previous_hash: str,
        target: int,
    ) -> None:
        self.index: int = index
        self.timestamp: float = time.time()
        self.transactions: list[Transaction] = transactions
        self.previous_hash: str = previous_hash
        self.target: int = target
        self.nonce: int = 0
        self.merkle_root: str = self.calculate_merkle_root()
        self.hash: str = self.calculate_hash()

    def calculate_merkle_root(self) -> str:
        if not self.transactions:
            return "0" * 64

        hashes = [
            hashlib.sha256(
                json.dumps(
                    {
                        "sender": [tx.sender.x, tx.sender.y],
                        "recipient": [tx.recipient.x, tx.recipient.y],
                        "amount": tx.amount,
                        "timestamp": tx.timestamp,
                        "signature": list(tx.signature) if tx.signature else None,
                    },
                    sort_keys=True,
                ).encode("utf-8")
            ).hexdigest()
            for tx in self.transactions
        ]

        while len(hashes) > 1:
            if len(hashes) % 2 == 1:
                hashes.append(hashes[-1])
            hashes = [
                hashlib.sha256((hashes[i] + hashes[i + 1]).encode("utf-8")).hexdigest()
                for i in range(0, len(hashes), 2)
            ]

        return hashes[0]

    def calculate_hash(self) -> str:
        block_data = {
            "index": self.index,
            "timestamp": self.timestamp,
            "merkle_root": self.merkle_root,
            "previous_hash": self.previous_hash,
            "target": self.target,
            "nonce": self.nonce,
        }
        encoded = json.dumps(block_data, sort_keys=True).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def mine_block(self) -> None:
        self.hash = self.calculate_hash()
        while int(self.hash, 16) >= self.target:
            self.nonce += 1
            self.hash = self.calculate_hash()


class Blockchain:
    def __init__(
        self,
        difficulty_bits: int = 15,
        target_block_time: float = 0.5,
        adjustment_interval: int = 3,
    ) -> None:
        self.target: int = 2 ** (256 - difficulty_bits)
        self.max_target: int = 2**256 - 1
        self.target_block_time: float = target_block_time
        self.adjustment_interval: int = adjustment_interval
        genesis = Block(0, [], "0" * 64, self.target)
        genesis.mine_block()
        self.chain: list[Block] = [genesis]

    def adjust_difficulty(self) -> None:
        mined_blocks = len(self.chain) - 1
        if mined_blocks == 0 or mined_blocks % self.adjustment_interval != 0:
            return

        last_block = self.chain[-1]
        prev_block = self.chain[-1 - self.adjustment_interval]
        actual_time = max(last_block.timestamp - prev_block.timestamp, 1e-6)
        expected_time = self.target_block_time * self.adjustment_interval

        ratio = max(0.25, min(4.0, actual_time / expected_time))
        self.target = max(1, min(self.max_target, int(self.target * ratio)))

    def add_block(self, transactions: list[Transaction]) -> Block:
        if not all(tx.is_valid() for tx in transactions):
            raise ValueError("Érvénytelen tranzakció a blokkban.")

        new_block = Block(len(self.chain), transactions, self.chain[-1].hash, self.target)
        new_block.mine_block()
        self.chain.append(new_block)
        self.adjust_difficulty()
        return new_block

    def is_chain_valid(self) -> bool:
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i - 1]

            if not all(tx.is_valid() for tx in current.transactions):
                return False
            if current.merkle_root != current.calculate_merkle_root():
                return False
            if current.hash != current.calculate_hash():
                return False
            if int(current.hash, 16) >= current.target:
                return False
            if current.previous_hash != previous.hash:
                return False

        return True
