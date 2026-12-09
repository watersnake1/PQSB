"""The P2WSH lock with no pins: the gates, digests, search and lock files that SegWit PQSB's lock (p2wsh_pins.py)
builds on. It was the first SegWit PQSB; its own layouts are no longer built, and LIMITS stays for the mainnet spends
of `check-mainnet` and the tests.

The script pushes N commitments C_j = HASH160(Sigma_j), where Sigma_j = (r, s_j) is an opening with type ALL. The
witness picks h of them by index, in reverse execution order: one ordinary signature at the bottom, then a group
(T, A, Sigma, B, index) for each position, the first position's index on top. Each pick moves its commitment out and
checks the opening against it; the remaining commitments are dropped. Then each position runs the four checks of
the predicate, with an OP_CODESEPARATOR between its two digests, so that neighbouring positions share a digest: h + 1
digests D_0 .. D_h, position i taking z1 = D_i and z0 = D_(i+1). The script ends with an ordinary key and OP_CHECKSIG.

    LIMITS, the first version's level 80: 58 at the first four positions, 59 at the last six, with 90 commitments. The signer's chance a
       transaction is theta = (90)_10 prod p_exact(D_i), about 2^-37.89; the bound on a forger's chance is 2^-80.19.
"""
import bisect
import hashlib
import math
import secrets
import struct

from . import ecc, predicate as pr
from .script import (OP_2DROP, OP_DROP, OP_OVER, OP_PICK, OP_ROLL, OP_MIN, OP_SIZE, OP_EQUALVERIFY, OP_HASH160,
                     OP_CHECKSIGVERIFY, OP_CODESEPARATOR, OP_CHECKSIG, push, num, hash160, count_ops, separators_after,
                     encode_num)
from .tx import SEQ_NO_RELATIVE, outputs_size

N = ecc.N
ENTRIES = 90
LIMITS = (58,) * 4 + (59,) * 6          # D at each position, level 80's
TEST_LIMITS = (59,) * 10                # for tests only: a spend in a hundred tries, and almost no security

LOCKTIME_START, LOCKTIME_COUNT = 500_000_000, 1 << 29       # times in 1985 to 2002: always in the past


class Lock:
    def __init__(self, scalars, key, limits=LIMITS):
        """scalars: the N secret second numbers s_j, entry j at index j - 1. key: the ordinary private key."""
        self.s, self.key, self.D = list(scalars), key, tuple(limits)
        self.n, self.h = len(self.s), len(self.D)
        self.openings = [ecc.der(pr.r, s) for s in self.s]
        self.coms = [hash160(o) for o in self.openings]
        self.pub = ecc.compress(ecc.mul(key))
        self.build()
        self.check_setup()

    @classmethod
    def generate(cls, limits=LIMITS, n=ENTRIES):
        """Fresh secrets from the operating system: each s_j in a cell of its own, the cells in a secret order, so that
        the 2N windows around +-s_j are pairwise apart. Each s_j has over 2^200 values."""
        L = pr.bounds(max(limits))[1]
        lo, hi = L + 1, (N - 1) // 2 - L
        width = (hi - lo + 1) // n
        spread = width - 2 * L - 1                       # the free part of a cell; neighbours stay more than 2L apart
        if spread < 1 << 200: raise ValueError('the cells are too narrow for this number of entries and limit')
        cells = list(range(n)); secrets.SystemRandom().shuffle(cells)
        scalars = [lo + c * width + secrets.randbelow(spread) for c in cells]
        return cls(scalars, 1 + secrets.randbelow(N - 1), limits)

    def build(self):
        self.script = script_of(self.coms, self.pub, self.D)
        self.codes = [0] + separators_after(self.script)                 # where D_0 .. D_h begin
        assert len(self.codes) == self.h + 1

    def check_setup(self):
        """The rules key generation must meet: low-s openings, distinct commitments, and every two of the 2N signed
        scalars more than 2L apart around the circle, L of the loosest position."""
        L = pr.bounds(max(self.D))[1]
        if not all(L < x <= (N - 1) // 2 for x in self.s): raise ValueError('a scalar outside L < s <= (q - 1) / 2')
        if len(set(self.coms)) != self.n: raise ValueError('two commitments are the same')
        signed = sorted(v for x in self.s for v in (x, N - x))
        gaps = [b - a for a, b in zip(signed, signed[1:])] + [signed[0] + N - signed[-1]]
        if min(gaps) <= 2 * L: raise ValueError('two acceptance windows overlap')
        if count_ops(self.script) > 201: raise ValueError('more than 201 operations')

    def ops(self):
        return count_ops(self.script)

    # ---- the signer
    def digests(self, tx, amount):
        """D_0 .. D_h of input 0."""
        return [tx.bip143_digest(0, self.script[at:], amount) for at in self.codes]

    def _table(self):
        if not hasattr(self, '_signed'):
            self._signed = sorted((v, j, e) for j, x in enumerate(self.s) for v, e in ((x, 1), (N - x, -1)))
            self._keys = [v for v, _, _ in self._signed]
        return self._signed, self._keys

    def matches(self, z0, z1, D):
        """[(entry index, e)] of the openings that pass a position with digests z0, z1 at exactly D bytes."""
        table, keys = self._table()
        d = (z0 - z1) * pr.KINV % N
        i = bisect.bisect_left(keys, (-d) % N)                           # T = d + e s is short where e s is near -d
        out = []
        for t in (i - 1, i, 0, len(table) - 1):
            if 0 <= t < len(table):
                _, j, e = table[t]
                if pr.sign_of(z0, z1, self.s[j], D) == e and (j, e) not in out: out.append((j, e))
        return out

    def try_tx(self, tx, amount):
        """The signer's test of one transaction: [(entry index, e)] for each position with distinct entries, or None."""
        dig = {}
        def D(k):
            if k not in dig: dig[k] = tx.bip143_digest(0, self.script[self.codes[k]:], amount)
            return dig[k]
        cand = [None] * self.h
        for i in sorted(range(self.h), key=lambda i: self.D[i]):         # the strict positions first
            cand[i] = self.matches(D(i + 1), D(i), self.D[i])
            if not cand[i]: return None
        return _distinct(cand)

    def search(self, tx, amount, limit=None):
        """A transaction that passes, by Python alone: the locktime inside, the sequence number outside. Sets them on tx
        and returns the solution. For test limits; the real limits need the solver.

        A locktime is first tried at the strictest position alone, the one try_tx starts with: its two digests, each
        from a hash state that holds its preimage up to the locktime, and the first bytes of their difference against
        the windows of the scalars (predicate.near_keys). That refuses no locktime try_tx would take; try_tx decides
        the others, from the transaction itself."""
        tries = 0
        first = min(range(self.h), key=lambda i: self.D[i])
        n, prefixes = pr.near_keys(self._table()[1], pr.bounds(self.D[first])[1])
        shift = 256 - 8 * n
        sha, pack, from_bytes = hashlib.sha256, struct.Struct('<II').pack, int.from_bytes
        for seq in range(1, 1 << 31):
            tx.inputs[0].sequence = SEQ_NO_RELATIVE | seq
            h1, h0 = (sha(tx.bip143_preimage(0, self.script[self.codes[k]:], amount)[:-8]) for k in (first, first + 1))
            for lt in range(LOCKTIME_START, LOCKTIME_START + LOCKTIME_COUNT):
                tries += 1
                end = pack(lt, 1)
                x = h1.copy(); x.update(end); y = h0.copy(); y.update(end)
                z1 = from_bytes(sha(x.digest()).digest(), 'big'); z0 = from_bytes(sha(y.digest()).digest(), 'big')
                if (z1 - z0) % N >> shift in prefixes:           # near a scalar at the strictest position
                    tx.locktime = lt
                    sol = self.try_tx(tx, amount)
                    if sol and self.items_ok(tx, amount, sol): return sol, tries
                if limit and tries >= limit:
                    tx.locktime = lt
                    return None, tries
        return None, tries

    def items_ok(self, tx, amount, sol):
        dig = self.digests(tx, amount)
        return all(pr.items(dig[i + 1], dig[i], self.s[j], e) for i, (j, e) in enumerate(sol))

    # ---- the witness
    def indexes(self, entries):
        """The index of each pick: the depth of its commitment among those left, C_1 nearest the top."""
        left, out = list(range(self.n)), []
        for j in entries:
            out.append(left.index(j)); left.remove(j)
        return out

    def witness(self, tx, amount, sol):
        dig = self.digests(tx, amount)
        idx = self.indexes([j for j, _ in sol])
        groups = []
        for i, (j, e) in enumerate(sol):
            T, A, B = pr.items(dig[i + 1], dig[i], self.s[j], e)
            groups.append([T, A, self.openings[j], B, encode_num(idx[i])])
        last = ecc.der(*ecc.sign(self.key, dig[-1]))
        return [last] + [x for g in reversed(groups) for x in g] + [self.script]

    def spend_vsize(self, out_script):
        """The most virtual bytes a spend can take that pays out_script, one script or a list of them, one output
        each: every witness item at its
        longest. T has its position's length, and only the last signature (71 to 73 bytes) and a position's number
        (0 or 1 byte up to 128 entries) can be shorter, so a spend is at most 1 vB under this. 1,130 with 10 positions
        over 90 entries and a P2WPKH output; 12 more for a P2WSH or Taproot output. The locks made later have their
        own: their witnesses hold tags and other numbers."""
        items = [73]
        for i in range(self.h): items += [self.D[i], 33, len(self.openings[0]), 33, len(encode_num(self.n - 1))]
        items.append(len(self.script))
        size = lambda n: 1 if n < 253 else 3                               # a length's own bytes
        witness = 2 + size(len(items)) + sum(size(n) + n for n in items)   # the marker and flag, the count, the items
        base = 4 + 1 + 41 + outputs_size(out_script) + 4
        return -(-(4 * base + witness) // 4)

    # ---- figures
    def owner_tries(self):
        return 1 / (pr.ff(self.n, self.h) * math.prod(pr.p_exact(D) for D in self.D))

    def forgery_bound(self):
        """The bound on one try with the openings of one spend, for positions that share digests."""
        p = [pr.p_upto(D) for D in self.D]
        first = math.factorial(self.h) * math.prod(p)
        second = sum(pr.ff(self.h, l) * math.prod(p[:l - 1]) * pr.delta(self.D[l - 1]) for l in range(1, self.h + 1))
        return first + second


def script_of(coms, pub, limits, clamp=False):
    """The script of the P2WSH lock from its public parts: the commitments C_1 .. C_n, the ordinary key, D at each position.
    clamp=True adds an OP_MIN on the last index, as the first version had: only to rebuild the scripts of its spends on
    mainnet (`check-mainnet`). The argument for the selections needs no clamp: an
    index cannot be a 20-byte commitment, so each selection takes at most one commitment off the stack; the drops take a
    fixed number; so if any selection, the last included, took an item that is not a commitment, a commitment is left
    on top after the drops, where the first position takes its key B, and a 20-byte key fails."""
    n, h = len(coms), len(limits)
    s = bytearray()
    for j in range(n, 0, -1): s += push(coms[j - 1])                    # C_n first, C_1 on top
    for i in range(h):
        s += num(n + 3 * i) + bytes([OP_ROLL])                           # fetch the index
        if i == h - 1 and clamp: s += num(n - h) + bytes([OP_MIN])     # the last index at most n - h
        s += bytes([OP_ROLL]) + num(n + 1 + 3 * i) + bytes([OP_PICK, OP_HASH160, OP_EQUALVERIFY])
    s += bytes([OP_2DROP]) * ((n - h) // 2) + bytes([OP_DROP]) * ((n - h) % 2)
    for i in range(h):
        s += bytes([OP_OVER]) + num(3) + bytes([OP_PICK, OP_CHECKSIGVERIFY])
        s += num(3) + bytes([OP_PICK, OP_SIZE]) + num(limits[i]) + bytes([OP_EQUALVERIFY, OP_OVER, OP_CHECKSIGVERIFY])
        s += bytes([OP_CODESEPARATOR, OP_CHECKSIGVERIFY, OP_CHECKSIGVERIFY])
    return bytes(s + push(pub) + bytes([OP_CHECKSIG]))


def _distinct(cand):
    """A choice of one candidate per position with no entry used twice, or None (a small search: lists are short)."""
    out, used = [], set()
    def go(i):
        if i == len(cand): return True
        for j, e in cand[i]:
            if j not in used:
                used.add(j); out.append((j, e))
                if go(i + 1): return True
                used.discard(j); out.pop()
        return False
    return list(out) if go(0) else None


def to_json(lock, network):
    return dict(lock='p2wsh', network=network, limits=list(lock.D), clamp=False, scalars=['%064x' % x for x in lock.s],
                key='%064x' % lock.key, script=lock.script.hex(), spent_by=None)


def from_json(d):
    """The lock of a file that `to_json` wrote, for a lock already funded: none is made any more. A file of the first
    version says clamp: true, and is refused; a file with no such key is checked by its script, as every file is."""
    if d.get('clamp') is True: raise ValueError('a lock file of the first version, with the clamp: no longer built')
    lock = Lock([int(x, 16) for x in d['scalars']], int(d['key'], 16), tuple(d['limits']))
    if lock.script.hex() != d['script']:
        raise ValueError('the secrets do not give the script of this file' +
                         ('' if 'clamp' in d else ': a lock file of the first version, with the clamp, is no longer built'))
    return lock
