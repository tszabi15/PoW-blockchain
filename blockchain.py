import hashlib
import json
import time

from curve import Point
from ecdsa import sign as ecdsa_sign
from ecdsa import verify as ecdsa_verify


class Transaction:
    def __init__(
        self,
        sender: Point | None,
        recipient: Point,
        amount: float,
        signature: tuple[int, int] | None = None,
        timestamp: float | None = None,
    ) -> None:
        self.sender: Point | None = sender
        self.recipient: Point = recipient
        self.amount: float = amount
        self.signature: tuple[int, int] | None = signature
        self.timestamp: float = time.time() if timestamp is None else timestamp

    def _payload(self) -> str:
        return json.dumps(
            {
                "sender": [self.sender.x, self.sender.y] if self.sender is not None else None,
                "recipient": [self.recipient.x, self.recipient.y],
                "amount": self.amount,
                "timestamp": self.timestamp,
            },
            sort_keys=True,
        )

    def sign(self, private_key: int) -> None:
        if self.sender is None:
            raise ValueError("A Coinbase tranzakciót nem kell aláírni.")
        self.signature = ecdsa_sign(private_key, self._payload())

    def is_valid(self) -> bool:
        if self.amount <= 0 or self.recipient.x is None:
            return False
        if self.sender is None:
            return self.signature is None
        if self.signature is None or self.sender == self.recipient:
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
                        "sender": [tx.sender.x, tx.sender.y] if tx.sender is not None else None,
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
        mining_reward: float = 50.0,
    ) -> None:
        self.target: int = 2 ** (256 - difficulty_bits)
        self.mining_reward: float = mining_reward
        genesis = Block(0, [], "0" * 64, self.target)
        genesis.mine_block()
        self.chain: list[Block] = [genesis]

    def get_balance(self, address: Point, up_to_block: int | None = None) -> float:
        balance = 0.0
        blocks = self.chain if up_to_block is None else self.chain[:up_to_block]
        for block in blocks:
            for tx in block.transactions:
                if tx.sender == address:
                    balance -= tx.amount
                if tx.recipient == address:
                    balance += tx.amount
        return balance

    def add_block(self, transactions: list[Transaction], miner_address: Point) -> Block:
        if miner_address.x is None:
            raise ValueError("Érvénytelen bányász cím.")

        spent: dict[tuple[int, int], float] = {}
        for tx in transactions:
            if tx.sender is None or not tx.is_valid():
                raise ValueError("Érvénytelen tranzakció a blokkban.")
            assert tx.sender.x is not None and tx.sender.y is not None
            key = (tx.sender.x, tx.sender.y)
            available = self.get_balance(tx.sender) - spent.get(key, 0.0)
            if tx.amount > available:
                raise ValueError("Nincs elegendő fedezet a tranzakcióhoz.")
            spent[key] = spent.get(key, 0.0) + tx.amount

        coinbase = Transaction(None, miner_address, self.mining_reward)
        new_block = Block(len(self.chain), [coinbase] + transactions, self.chain[-1].hash, self.target)
        new_block.mine_block()
        self.chain.append(new_block)
        return new_block

    def cumulative_work(self) -> int:
        return sum((2**256) // block.target for block in self.chain)

    def is_chain_valid(self) -> bool:
        if not self.chain:
            return False

        genesis = self.chain[0]
        if (
            genesis.index != 0
            or genesis.previous_hash != "0" * 64
            or genesis.target != self.target
            or genesis.merkle_root != genesis.calculate_merkle_root()
            or genesis.hash != genesis.calculate_hash()
            or int(genesis.hash, 16) >= genesis.target
        ):
            return False

        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i - 1]

            if current.index != i or current.target != self.target or not current.transactions:
                return False

            coinbase = current.transactions[0]
            if coinbase.sender is not None or coinbase.amount != self.mining_reward or not coinbase.is_valid():
                return False

            spent: dict[tuple[int, int], float] = {}
            for tx in current.transactions[1:]:
                if tx.sender is None or not tx.is_valid():
                    return False
                assert tx.sender.x is not None and tx.sender.y is not None
                key = (tx.sender.x, tx.sender.y)
                available = self.get_balance(tx.sender, up_to_block=i) - spent.get(key, 0.0)
                if tx.amount > available:
                    return False
                spent[key] = spent.get(key, 0.0) + tx.amount

            if current.merkle_root != current.calculate_merkle_root():
                return False
            if current.hash != current.calculate_hash():
                return False
            if int(current.hash, 16) >= current.target:
                return False
            if current.previous_hash != previous.hash:
                return False

        return True

    def resolve_conflicts(self, other_chains: list["Blockchain"]) -> bool:
        best_chain: Blockchain | None = None
        best_work = self.cumulative_work()

        for candidate in other_chains:
            if not candidate.is_chain_valid():
                continue
            work = candidate.cumulative_work()
            if work > best_work or (work == best_work and len(candidate.chain) > len(self.chain)):
                best_work = work
                best_chain = candidate

        if best_chain is not None:
            self.chain = list(best_chain.chain)
            self.target = best_chain.target
            return True

        return False
