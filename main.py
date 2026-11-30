import time

from blockchain import Blockchain, Transaction
from curve import EllipticCurve, Point
from ecdsa import generate_keypair, sign, verify


def test_small_curve() -> None:
    print("1. Kis elliptikus görbe teszt: y^2 ≡ x^3 + 2x + 2 (mod 17)")
    small_curve = EllipticCurve(2, 2, 17)
    p = Point(small_curve, 5, 1)
    p_inv = Point(small_curve, 5, 16)
    infinity = Point(small_curve, None, None)

    try:
        Point(small_curve, 5, 2)
        raise AssertionError("Görbén kívüli pontnak hibát kellett volna dobnia.")
    except ValueError:
        pass

    assert p + p == Point(small_curve, 6, 3)
    assert p + p + p == Point(small_curve, 10, 6)
    assert 3 * p == Point(small_curve, 10, 6)
    assert p + p_inv == infinity
    assert 19 * p == infinity
    print(f"   [OK] P = {p}, 2P = {p + p}, 3P = {3 * p}, 19P = {19 * p}")


def test_ecdsa() -> None:
    print("\n2. ECDSA digitális aláírás teszt (secp256k1)")
    alice_priv, alice_pub = generate_keypair()
    _, bob_pub = generate_keypair()

    msg = "Teszt üzenet aláírásra"
    sig = sign(alice_priv, msg)

    assert verify(alice_pub, msg, sig) is True
    assert verify(alice_pub, msg + "!", sig) is False
    assert verify(bob_pub, msg, sig) is False
    print("   [OK] Eredeti üzenet elfogadva, módosított üzenet és idegen kulcs elutasítva.")


def test_invalid_transactions(blockchain: Blockchain) -> None:
    print("\n3. Érvénytelen tranzakciók és timestamp egyediség tesztelése")
    alice_priv, alice_pub = generate_keypair()
    bob_priv, bob_pub = generate_keypair()

    unsigned_tx = Transaction(alice_pub, bob_pub, 10.0)
    assert unsigned_tx.is_valid() is False
    try:
        blockchain.add_block([unsigned_tx])
        raise AssertionError("Aláíratlan tranzakciót el kellett volna utasítani.")
    except ValueError:
        print("   [OK] Aláíratlan tranzakció elutasítva.")

    forged_sender_tx = Transaction(alice_pub, bob_pub, 10.0)
    forged_sender_tx.sign(bob_priv)
    assert forged_sender_tx.is_valid() is False
    try:
        blockchain.add_block([forged_sender_tx])
        raise AssertionError("Idegen kulccsal aláírt tranzakciót el kellett volna utasítani.")
    except ValueError:
        print("   [OK] Idegen privát kulccsal aláírt tranzakció elutasítva.")

    negative_tx = Transaction(alice_pub, bob_pub, -5.0)
    negative_tx.sign(alice_priv)
    assert negative_tx.is_valid() is False
    try:
        blockchain.add_block([negative_tx])
        raise AssertionError("Negatív összegű tranzakciót el kellett volna utasítani.")
    except ValueError:
        print("   [OK] Negatív összegű tranzakció elutasítva.")

    self_tx = Transaction(alice_pub, alice_pub, 10.0)
    self_tx.sign(alice_priv)
    assert self_tx.is_valid() is False
    try:
        blockchain.add_block([self_tx])
        raise AssertionError("Önmagának történő utalást el kellett volna utasítani.")
    except ValueError:
        print("   [OK] Önmagának történő utalás elutasítva.")

    tx_a = Transaction(alice_pub, bob_pub, 10.0, timestamp=1000.0)
    tx_b = Transaction(alice_pub, bob_pub, 10.0, timestamp=1001.0)
    tx_a.sign(alice_priv)
    tx_b.sign(alice_priv)
    assert tx_a.signature != tx_b.signature
    print("   [OK] Két azonos összegű, eltérő időbélyegű utalás eltérő aláírást kap.")


def test_blockchain_and_attacks() -> None:
    blockchain = Blockchain(difficulty_bits=15, target_block_time=0.5, adjustment_interval=3)
    test_invalid_transactions(blockchain)

    print("\n4. Többblokkos lánc, Merkle-fa és dinamikus nehézségállítás")
    alice_priv, alice_pub = generate_keypair()
    bob_priv, bob_pub = generate_keypair()
    charlie_priv, charlie_pub = generate_keypair()

    tx_batches = [
        [
            Transaction(alice_pub, bob_pub, 25.0),
            Transaction(bob_pub, charlie_pub, 10.0),
            Transaction(charlie_pub, alice_pub, 5.0),
        ],
        [Transaction(alice_pub, charlie_pub, 12.5)],
        [
            Transaction(bob_pub, alice_pub, 7.0),
            Transaction(charlie_pub, bob_pub, 3.0),
        ],
        [Transaction(alice_pub, bob_pub, 15.0)],
    ]
    priv_map = {
        (alice_pub.x, alice_pub.y): alice_priv,
        (bob_pub.x, bob_pub.y): bob_priv,
        (charlie_pub.x, charlie_pub.y): charlie_priv,
    }

    mined_blocks = []
    for batch in tx_batches:
        for tx in batch:
            tx.sign(priv_map[(tx.sender.x, tx.sender.y)])
        start = time.perf_counter()
        block = blockchain.add_block(batch)
        elapsed = time.perf_counter() - start
        mined_blocks.append(block)
        print(
            f"   [OK] Blokk {block.index}: idő={elapsed:.3f}s, nonce={block.nonce}, "
            f"target=0x{block.target:064x}"[:88] + "..."
        )
        print(f"        merkle_root={block.merkle_root[:24]}..., hash={block.hash[:24]}...")

    b1, b2, b3, b4 = mined_blocks
    assert b4.target != b1.target
    print(f"   [OK] Dinamikus nehézségállítás aktív: target bit-hossz {b1.target.bit_length()} -> {b4.target.bit_length()}")
    assert blockchain.is_chain_valid() is True
    print("   [OK] Sértetlen 5 blokkos lánc validációja: True")

    print("\n5. Blokklánc elleni támadások tesztelése (target és Merkle-root)")

    orig_amount = b1.transactions[0].amount
    orig_states = [
        (b.nonce, b.hash, b.previous_hash, b.merkle_root, b.target)
        for b in blockchain.chain
    ]

    def restore() -> None:
        b1.transactions[0].amount = orig_amount
        for block, (nonce, block_hash, prev_hash, merkle_root, target) in zip(
            blockchain.chain, orig_states
        ):
            block.nonce = nonce
            block.hash = block_hash
            block.previous_hash = prev_hash
            block.merkle_root = merkle_root
            block.target = target
        assert blockchain.is_chain_valid() is True

    b1.transactions[0].amount = 999.0
    assert blockchain.is_chain_valid() is False
    print("   [OK] Támadás 1 (összeg módosítása -> Merkle-root + ECDSA hiba): is_chain_valid() = False")

    for idx in range(1, len(blockchain.chain)):
        blk = blockchain.chain[idx]
        blk.previous_hash = blockchain.chain[idx - 1].hash
        blk.merkle_root = blk.calculate_merkle_root()
        blk.nonce = 0
        blk.mine_block()
    assert blockchain.is_chain_valid() is False
    print("   [OK] Támadás 2 (összeg módosítása + Merkle-root és lánc újrabányászása): is_chain_valid() = False")
    restore()

    b1.merkle_root = "a" * 64
    b1.nonce = 0
    b1.mine_block()
    for idx in range(2, len(blockchain.chain)):
        blk = blockchain.chain[idx]
        blk.previous_hash = blockchain.chain[idx - 1].hash
        blk.nonce = 0
        blk.mine_block()
    assert blockchain.is_chain_valid() is False
    print("   [OK] Támadás 3 (Merkle-root manipulálása + újrabányászás): is_chain_valid() = False")
    restore()

    b2.target = 2**256 - 1
    assert blockchain.is_chain_valid() is False
    print("   [OK] Támadás 4 (target hamisítása könnyebb nehézségre): is_chain_valid() = False")
    restore()

    b2.nonce += 1
    b2.hash = b2.calculate_hash()
    while int(b2.hash, 16) < b2.target:
        b2.nonce += 1
        b2.hash = b2.calculate_hash()
    b3.previous_hash = b2.hash
    b3.nonce = 0
    b3.mine_block()
    b4.previous_hash = b3.hash
    b4.nonce = 0
    b4.mine_block()
    assert blockchain.is_chain_valid() is False
    print("   [OK] Támadás 5 (Proof-of-Work megkerülése: hash >= target): is_chain_valid() = False")
    restore()


def main() -> None:
    test_small_curve()
    test_ecdsa()
    test_blockchain_and_attacks()
    print("\nMinden teszt sikeresen lefutott!")


if __name__ == "__main__":
    main()
