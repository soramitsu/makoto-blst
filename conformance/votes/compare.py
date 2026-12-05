"""Decide vote batches in native Makoto and compare every decision with the pinned Rust verifier.

    python3 compare.py --makoto B --reference R [--corpus corpus.bin]

B is the built `vote_batches` driver (this package). R is the compiled `../reference.rs`: given
one key, a digest and a signature it prints blst 0.3.17's `sig_validate`, `key_validate` and
`fast_aggregate_verify` decision under the consensus tag. A vote's expected decision is that
decision for its seat's key, or false for a seat outside the roster.

Votes come from the CC0 `verify` vectors (three keys, three digests) and, with --corpus, from
the Sumeragi formation corpus (committees of 4, 7 and 31; Prepare, Commit and timeout
statements; the corpus's own corrupted votes). Each scenario queues real votes with
mutations, decides, and checks: every decision; that two or more admitted votes that are all
valid are decided by one product, with or without refused encodings beside them; that a
subgroup point that is the wrong signature is never accepted by a product; decisions from a
later position; and that the sum of the accepted votes on one digest, compressed, is accepted
by Rust as the aggregate of exactly those keys.
"""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent
REAL, WRONG, REFUSED, UNKNOWN = "real", "wrong", "refused", "unknown"
HALF = (int("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab", 16) - 1) // 2


def vector_votes():
    """{digest: {key: signature}} from the valid single-signature vectors."""
    out = {}
    for file in sorted((HERE.parent / "vectors/verify").glob("*.json")):
        doc = json.loads(file.read_text())
        if not doc["output"]:
            continue
        raw = lambda s: bytes.fromhex(s.removeprefix("0x"))
        row = doc["input"]
        out.setdefault(raw(row["message"]), {})[raw(row["pubkey"])] = raw(row["signature"])
    return out


def corpus_cases(path):
    """Yield (keys, [(seat, digest, signature)]) for each formation case, in arrival order."""
    data = Path(path).read_bytes()
    pos = 0
    while pos < len(data):
        kind, n = struct.unpack_from("<QQ", data, pos)
        w = struct.unpack_from(f"<{n}Q", data, pos + 16)
        pos += 16 + 8 * n
        if kind != 3:
            continue
        b = lambda at, k: struct.pack(f"<{k}Q", *w[at:at + k])
        seats, epoch, height, view = w[1], w[2], w[3], w[4]
        instance, context = b(5, 4), b(9, 4)
        keys = [b(13 + 6 * i, 6) for i in range(seats)]
        head = b"sumeragi/sig"
        at = 13 + 6 * seats
        votes = []
        if w[0] == 1:
            pre = (head + bytes([3 if w[at] == 1 else 2]) + instance + struct.pack(">Q", epoch) + context
                   + struct.pack(">QQ", height, view) + b(at + 1, 4) + b(at + 5, 4))
            digest = hashlib.sha256(pre).digest()
            for i in range(w[at + 9]):
                o = at + 10 + 13 * i
                votes.append((w[o], digest, b(o + 1, 12)))
        else:
            o = at + 1
            for _ in range(w[at]):
                present = w[o + 13] == 1
                pre = (head + b"\x04" + instance + struct.pack(">Q", epoch) + context
                       + struct.pack(">QQ", height, view) + (b"\x01" + struct.pack(">Q", w[o + 15]) if present else b"\x00"))
                votes.append((w[o], hashlib.sha256(pre).digest(), b(o + 1, 12)))
                o += 38 if present else 14
        yield keys, votes


class Oracle:
    """Rust decisions for single votes and aggregates, asked once per distinct row."""

    def __init__(self, reference):
        self.reference = reference
        self.rows = {}

    def ask(self, keys, digest, signature):
        row = bytes([len(keys)]) + b"".join(keys) + digest + signature
        self.rows.setdefault(row, None)

    def resolve(self):
        pending = [row for row, value in self.rows.items() if value is None]
        if pending:
            lines = subprocess.check_output([self.reference], input=b"".join(pending)).splitlines()
            if len(lines) != len(pending):
                raise ValueError("the Rust reference returned a different number of decisions")
            for row, line in zip(pending, lines):
                self.rows[row] = line == b"1"

    def decision(self, keys, digest, signature):
        return self.rows[bytes([len(keys)]) + b"".join(keys) + digest + signature]


def compress(point):
    """ZCash compressed form of the driver's affine x.c1, x.c0, y.c1, y.c0."""
    y1, y0 = int.from_bytes(point[96:144], "big"), int.from_bytes(point[144:], "big")
    sign = (y1 if y1 else y0) > HALF
    return bytes([point[0] | 0x80 | (0x20 if sign else 0)]) + point[1:96]


def scenarios(keys, votes, good, g2_points):
    """Yield (name, [(seat, digest, signature, kind)], from) for one committee's real votes.

    kind is REAL for a vote as recorded, WRONG for a signature that is a subgroup point but not
    this vote's, REFUSED for an encoding or seat that admission must refuse, and UNKNOWN where
    the mutation may or may not decode.
    """
    n = len(votes)
    plain = [(s, d, g, REAL) for s, d, g in votes]
    yield "as recorded", plain, 0

    def other(i):
        # The next recorded vote that Rust accepts: its signature is a subgroup point.
        for j in range(i + 1, i + n):
            if good[j % n] and votes[j % n][2] != votes[i][2]:
                return votes[j % n][2]
        return None

    def wrong(i):
        # Another signer's signature: a canonical subgroup point that fails the relation.
        s, d, _ = votes[i]
        return (s, d, other(i), WRONG)

    if n >= 2 and all(other(i) for i in range(n)):
        for i in range(n):  # one wrong vote at every position
            yield f"wrong at {i}", plain[:i] + [wrong(i)] + plain[i + 1:], 0
        pairs = list(itertools.combinations(range(n), 2))
        step = max(1, len(pairs) // 40)
        for i, j in pairs[::step]:  # two wrong votes
            rows = list(plain)
            rows[i], rows[j] = wrong(i), wrong(j)
            yield f"wrong at {i} and {j}", rows, 0
        # Two signers of one digest exchange signatures: the unweighted sum still matches.
        for i, j in pairs:
            if votes[i][1] == votes[j][1] and votes[i][2] != votes[j][2] and good[i] and good[j]:
                rows = list(plain)
                rows[i] = (votes[i][0], votes[i][1], votes[j][2], WRONG)
                rows[j] = (votes[j][0], votes[j][1], votes[i][2], WRONG)
                yield f"exchanged {i} and {j}", rows, 0
                break
        yield "all wrong", [wrong(i) for i in range(n)], 0
        yield "decided from the middle", plain[:n // 2] + [wrong(n // 2)] + plain[n // 2 + 1:], n // 2
        yield "decided from the last", plain, n - 1
        yield "decided from the end", plain, n
    if True not in good:
        return
    base = good.index(True)  # mutations start from a signature that Rust accepts
    s, d, g = votes[base]
    rest = plain[:base] + plain[base + 1:]
    flipped = g[:95] + bytes([g[95] ^ 1])
    negated = bytes([g[0] ^ 0x20]) + g[1:]
    malformed = [
        ("flipped byte", flipped, UNKNOWN), ("negated", negated, WRONG), ("identity", b"\xc0" + bytes(95), REFUSED),
        ("uncompressed flag", bytes([g[0] & 0x7f]) + g[1:], REFUSED), ("zero", bytes(96), REFUSED),
        ("noncanonical x", b"\x9f" + b"\xff" * 95, REFUSED),
    ] + [(f"G2 case {i}", p, WRONG if ok else REFUSED) for i, (ok, p) in enumerate(g2_points)]
    for name, sig, formed in malformed:
        yield f"{name} first", [(s, d, sig, formed)] + rest, 0
        yield f"{name} last", rest + [(s, d, sig, formed)], 0
    yield "seat outside the roster", plain + [(len(keys), d, g, REFUSED), (255, d, g, REFUSED)], 0
    yield "repeated vote", plain + [plain[0]], 0
    yield "changed digest", [(s, bytes([d[0] ^ 1]) + d[1:], g, WRONG)] + rest, 0
    yield "alone", [plain[base]], 0
    if other(base):
        yield "alone and wrong", [(s, d, other(base), WRONG)], 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--makoto", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--corpus", type=Path)
    args = parser.parse_args()
    oracle = Oracle(args.reference.resolve())
    raw = subprocess.check_output([args.reference.resolve(), "--generate-g2"], stdin=subprocess.DEVNULL)
    g2_points = [(raw[i] == 1, raw[i + 1:i + 97]) for i in range(0, len(raw), 97)]
    committees = []
    by_digest = vector_votes()
    keys = sorted({k for signed in by_digest.values() for k in signed})
    committees.append((keys, [(keys.index(k), d, g) for d, signed in sorted(by_digest.items())
                              for k, g in sorted(signed.items())]))
    for d, signed in sorted(by_digest.items()):  # one statement, every key
        committees.append((keys, [(keys.index(k), d, g) for k, g in sorted(signed.items())]))
    if args.corpus:
        for keys, votes in corpus_cases(args.corpus):
            committees.append((keys, votes[:32]))
    for keys, votes in committees:
        for seat, digest, sig in votes:
            oracle.ask([keys[seat]], digest, sig)
    oracle.resolve()
    stream, plan = bytearray(), []
    for keys, votes in committees:
        stream += b"R" + bytes([len(keys)]) + b"".join(keys)
        plan.append(("roster", None))
        good = [oracle.decision([keys[seat]], digest, sig) for seat, digest, sig in votes]
        for name, rows, start in scenarios(keys, votes, good, g2_points if len(votes) <= 4 else g2_points[::8]):
            rows = rows[:32]
            stream += b"B"
            for seat, digest, sig, _ in rows:
                stream += b"V" + bytes([seat]) + digest + sig
                if seat < len(keys):
                    oracle.ask([keys[seat]], digest, sig)
            stream += b"D" + bytes([start])
            plan.append(("decide", (name, keys, rows, start)))
    oracle.resolve()
    lines = subprocess.check_output([args.makoto.resolve()], input=bytes(stream)).decode().splitlines()
    if len(lines) != len(plan):
        raise ValueError(f"the driver printed {len(lines)} lines for {len(plan)} commands")
    counts = {"batches": 0, "accepted": 0, "rejected": 0, "combined": 0, "sums": 0}
    sums = bytearray()
    sum_plan = []
    for (kind, detail), line in zip(plan, lines):
        if kind == "roster":
            if line != "R 1":
                raise ValueError("a committee roster was refused")
            continue
        name, keys, rows, start = detail
        tag, combined, bits = line.split()
        want = [i >= start and seat < len(keys) and oracle.decision([keys[seat]], digest, sig)
                for i, (seat, digest, sig, _) in enumerate(rows)]
        got = [c == "1" for c in bits]
        if tag != "D" or got[:len(rows)] != want or any(got[len(rows):]):
            raise ValueError(f"{name}: decisions {bits[:len(rows)]}, Rust {''.join('01'[w] for w in want)}")
        decided = list(zip(rows[start:], want[start:]))
        # A recorded vote that Rust refuses (the corpus's corrupted votes) may or may not decode.
        failed = {REFUSED if kind == REFUSED else WRONG if kind == WRONG else UNKNOWN
                  for (_, _, _, kind), w in decided if not w}
        if WRONG in failed and combined == "1":
            raise ValueError(f"{name}: one product accepted a subgroup point that is not the vote's signature")
        if not failed & {WRONG, UNKNOWN} and (combined == "1") != (sum(want[start:]) >= 2):
            raise ValueError(f"{name}: combined is {combined} for {sum(want[start:])} valid admitted votes")
        counts["batches"] += 1
        counts["accepted"] += sum(want)
        counts["rejected"] += len(decided) - sum(want[start:])
        counts["combined"] += combined == "1"
        # The accepted votes of the most frequent digest, summed.
        digests = [d for (_, d, _, _), w in zip(rows, want) if w]
        if digests:
            digest = max(set(digests), key=digests.count)
            chosen = [i for i, ((_, d, _, _), w) in enumerate(zip(rows, want)) if w and d == digest]
            signers = [keys[rows[i][0]] for i in chosen]
            if len(set(signers)) == len(signers):
                sums += b"R" + bytes([len(keys)]) + b"".join(keys)
                sums += b"B" + b"".join(b"V" + bytes([s]) + d + g for s, d, g, _ in rows)
                sums += b"S" + struct.pack("<I", sum(1 << i for i in chosen))
                sum_plan.append((name, signers, digest))
    lines = subprocess.check_output([args.makoto.resolve()], input=bytes(sums)).decode().splitlines()
    if len(lines) != 2 * len(sum_plan) or any(line != "R 1" for line in lines[::2]):
        raise ValueError("the driver printed a different number of sums")
    lines = lines[1::2]
    aggregates = []
    for (name, signers, digest), line in zip(sum_plan, lines):
        fields = line.split()
        if fields[0] != "S" or len(fields) != 193:
            raise ValueError(f"{name}: no sum of accepted votes")
        aggregate = compress(bytes(int(x) for x in fields[1:]))
        oracle.ask(signers, digest, aggregate)
        aggregates.append((name, signers, digest, aggregate))
    oracle.resolve()
    for name, signers, digest, aggregate in aggregates:
        if not oracle.decision(signers, digest, aggregate):
            raise ValueError(f"{name}: Rust refuses the sum of the accepted votes")
        counts["sums"] += 1
    print(f"Makoto and Rust blst 0.3.17 agreed on {counts['accepted']} accepted and {counts['rejected']} rejected votes "
          f"in {counts['batches']} batches ({counts['combined']} combined); Rust accepted {counts['sums']} sums of "
          f"accepted votes as aggregates of their signers.")


if __name__ == "__main__":
    main()
