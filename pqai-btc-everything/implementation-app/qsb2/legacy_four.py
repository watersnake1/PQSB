"""The legacy lock with four components: a nonce component and three subset components over one list.

Built from a model of the stack. Four repetitions with one position each: repetition 0 opens one of its own N_0 scalars and is searched over the
nonce of the transaction; repetitions 1, 2 and 3 each open one of their own scalars and t_i entries of one shared list
of K auxiliary secrets, whose choice changes their first digest through FindAndDelete.

  the scalars     four vectors, N_0 .. N_3 entries, committed as SHA1(Sigma), Sigma = (r, s) with type ALL. Each
                  repetition opens one scalar of its own vector, so a forger cannot move a scalar between them: the
                  bound has no factor for assignments.
  the list        K entries: a nine-byte dummy signature J_e pushed directly before C_e = HASH160(SHA256(x_e)), with x_e
                  a secret of 32 bytes. Repetition 1 opens x_e (OP_SHA256 OP_HASH160), repetition 2 SHA256(x_e)
                  (OP_HASH160), repetition 3 SHA256(SHA256(x_e)) (OP_RIPEMD160). An entry's dummy signature is consumed
                  when it is selected, so a later repetition can hash an earlier opening forward but cannot select that
                  entry again, and an earlier repetition cannot use a later opening without inverting SHA-256.
  the selectors   no clamp on a list index: <i> OP_ROLL OP_DUP OP_PICK <o> OP_ROLL <hash> OP_EQUALVERIFY OP_ROLL. The
                  script opens with OP_DEPTH <items> OP_EQUALVERIFY, and the signatures each repetition leaves in
                  place bound what an index can reach: every accepted execution selects the disclosed entries, an
                  argument that tests/run.py tries indices against.
  the digests     the co-signature and repetition 0's first two checks at W, the whole script; repetition 0's last
                  two at V, after the first separator; repetition i's OP_CHECKMULTISIG at V with its t_i dummy
                  signatures deleted; its last two checks after a separator of its own, Y_i, behind all three
                  OP_CHECKMULTISIGs.
  the bound       alpha <= prod over the four repetitions of (p_D + Delta_D), given that binding of the selections and
                  the eight distinct digests.
  a co-signature  an ordinary ECDSA signature under a fresh key, checked first.
"""
import hashlib
import math
import multiprocessing
import os
import secrets
import time

from . import ecc, legacy as ls, predicate as pr
from .legacy import _Stack, _delete, _dummy_key, _Pre
from .tx import outputs_size
from .script import (OP_0, OP_2DUP, OP_OVER, OP_DEPTH, OP_PICK, OP_ROLL, OP_DUP, OP_SIZE, OP_EQUALVERIFY, OP_MIN,
                     OP_HASH160, OP_RIPEMD160, OP_SHA1, OP_SHA256, OP_CODESEPARATOR, OP_CHECKSIG, OP_CHECKSIGVERIFY,
                     OP_CHECKMULTISIGVERIFY, push, num, hash160, count_ops, strip_separators, is_strict_der, MAX_SCRIPT,
                     MAX_OPS)

N = ecc.N
FLOOR = b'\x42'

# The settings: (D_0 .. D_3, t_1 .. t_3, K, N_0 .. N_3), named by the forgery bound in bits. 92 to 116 keep the sizes
# of 124 with lengths of 57 bytes at the end.
LEVELS = {
    92: ((57, 57, 57, 57), (4, 4, 4), 206, (30, 37, 40, 43)),
    100: ((56, 57, 57, 57), (4, 4, 4), 206, (30, 37, 40, 43)),
    108: ((56, 56, 57, 57), (4, 4, 4), 206, (30, 37, 40, 43)),
    116: ((56, 56, 56, 57), (4, 4, 4), 206, (30, 37, 40, 43)),
    124: ((56, 56, 56, 56), (4, 4, 4), 206, (30, 37, 40, 43)),
    132: ((55, 56, 56, 56), (4, 4, 4), 222, (48, 26, 26, 27)),
    140: ((56, 56, 55, 55), (3, 4, 5), 230, (28, 29, 30, 28)),
}
OPEN_OPS = {1: (OP_SHA256, OP_HASH160), 2: (OP_HASH160,), 3: (OP_RIPEMD160,)}
ROUND_WORTH = 1 << 14                # the Python nonce search: tries that the fixed cost of two rounds is worth. A round
                                     # costs about 3 ms on 4 processes, 6,000 tries [measured]


def _sha(b):
    return hashlib.sha256(b).digest()


class Lock:
    def __init__(self, D, t, scalars, secrets_, key):
        """D: T's exact length in repetitions 0 .. 3. t: the entries repetitions 1 .. 3 open. scalars: four vectors.
        secrets_: the K list secrets x_e, entry e at index e - 1. key: the co-signature's private key."""
        self.D, self.t = tuple(D), tuple(t)
        self.s = [list(v) for v in scalars]
        self.Ns = tuple(len(v) for v in self.s)
        self.sigmas = [[ecc.der(pr.r, x) for x in v] for v in self.s]
        self.scoms = [[hashlib.sha1(g).digest() for g in v] for v in self.sigmas]
        self.x = list(secrets_)
        self.K = len(self.x)
        self.opens = {1: list(self.x), 2: [_sha(x) for x in self.x], 3: [_sha(_sha(x)) for x in self.x]}
        self.coms = [hash160(_sha(x)) for x in self.x]
        self.J = ls.dummy_signatures(self.K)
        self.key = key
        self.pub = ecc.compress(ecc.mul(key))
        self.build()
        self.check_setup()

    @classmethod
    def generate(cls, D, t, K, Ns):
        """Fresh secrets from the operating system. In each vector, each scalar in a cell of its own, the cells in a
        secret order, so that the 2N windows of a vector are pairwise apart for its loosest D; each scalar has over
        2^200 values. A scalar or list secret is drawn again while its commitment would read as a strict DER
        signature or repeat another."""
        L = pr.bounds(max(D))[1]
        lo, hi = L + 1, (N - 1) // 2 - L
        rnd = secrets.SystemRandom()
        seen, vectors = set(), []
        for n in Ns:
            width = (hi - lo + 1) // n
            if width - 2 * L - 1 < 1 << 200: raise ValueError('the cells are too narrow')
            cells = list(range(n)); rnd.shuffle(cells)
            v = []
            for c in cells:
                while True:
                    s = lo + c * width + secrets.randbelow(width - 2 * L - 1)
                    h = hashlib.sha1(ecc.der(pr.r, s)).digest()
                    if not is_strict_der(h) and h not in seen: break
                seen.add(h); v.append(s)
            vectors.append(v)
        xs = []
        while len(xs) < K:
            x = os.urandom(32); c = hash160(_sha(x))
            if not is_strict_der(c) and c not in seen: xs.append(x); seen.add(c)
        return cls(D, t, vectors, xs, 1 + secrets.randbelow(N - 1))

    @classmethod
    def level(cls, bits, D=None):
        d, t, K, Ns = LEVELS[bits]
        return cls.generate(D or d, t, K, Ns)

    # ---- the script
    def witness_labels(self):
        """The scriptSig items, bottom first: repetitions 3, 2, 1, then repetition 0, then the co-signature."""
        out = []
        for i in (3, 2, 1):
            t = self.t[i - 1]
            out += [('mi', i), ('S', i), ('T', i), ('A', i), ('B', i)]
            out += [('pub', i, k) for k in range(t)] + [('open', i, k) for k in range(t)] + [('idx', i, k) for k in range(t)]
        return out + [('mi', 0), ('S', 0), ('B', 0), ('T', 0), ('A', 0), ('cosig',)]

    def build(self):
        t1, t2, t3 = self.t
        first = ([0, 0, 0, 0], [list(range(1, t1 + 1)), list(range(t1 + 1, t1 + t2 + 1)),
                                list(range(t1 + t2 + 1, t1 + t2 + t3 + 1))])
        self.script, self.seps, self.consts, _ = self._layout(first)
        K = self.K
        other = ([n - 1 for n in self.Ns], [list(range(K, K - t1, -1)), list(range(K - t1, K - t1 - t2, -1)),
                                            list(range(K - t1 - t2, K - t1 - t2 - t3, -1))])
        assert self._layout(other)[0] == self.script, 'a depth depends on the choice'

    def _layout(self, chosen, notes=None, depths=None):
        """The script for `chosen` = (four scalar indices, three lists of list entries 1 .. K, in selection order). Its
        bytes do not depend on the choice. Returns (script, seps, consts, honest) with seps the digest starts of each
        check pair, consts the depth constants by name, honest the witness indices of this choice."""
        picks, subs = chosen
        assert all(not set(a) & set(b) for a in subs for b in subs if a is not b), 'two subsets share an entry'
        st = _Stack(self.witness_labels())
        s = bytearray()
        op = lambda *o: s.extend(bytes(o))
        mark = (lambda txt: notes.append((len(s), txt))) if notes is not None else (lambda txt: None)
        consts, honest = {}, {}
        items = len(self.witness_labels())
        mark(f'the number of scriptSig items, {items}, then the co-signature')
        op(OP_DEPTH); s += num(items); op(OP_EQUALVERIFY)
        s += push(self.pub); op(OP_CHECKSIGVERIFY); st.pop(1)                     # (cosig, P) at W
        mark('repetition 0: its four checks and the size of T')
        assert st.s[-5:] == [('mi', 0), ('S', 0), ('B', 0), ('T', 0), ('A', 0)]
        s += num(st.pick(('S', 0), 'x')); op(OP_PICK); assert s[-2] == 0x53
        op(OP_OVER); st.push('x'); op(OP_CHECKSIGVERIFY); st.pop(2)               # (S0, A0) at W
        op(OP_OVER); op(OP_SIZE); s += num(self.D[0]); op(OP_EQUALVERIFY); st.push('Tc')
        s += num(st.pick(('B', 0), 'x')); op(OP_PICK); op(OP_CHECKSIGVERIFY); st.pop(2)   # (T0, B0) at W
        op(OP_CODESEPARATOR); v0 = len(s)
        op(OP_CHECKSIGVERIFY); st.pop(2)                                          # (T0, A0) at V
        op(OP_2DUP, OP_CHECKSIGVERIFY)                                            # (S0, B0) at V; S0, B0 stay
        mark(f'repetition 0: its {self.Ns[0]} scalar commitments and its selection')
        for j in range(self.Ns[0] - 1, -1, -1): s += push(self.scoms[0][j]); st.push(('P', 0, j))
        self._select_scalar(0, picks[0], s, op, st, consts, honest)
        mark('the scalar commitments of repetitions 3, 2 and 1, the floor and the list')
        for i in (3, 2, 1):
            for j in range(self.Ns[i] - 1, -1, -1): s += push(self.scoms[i][j]); st.push(('P', i, j))
        s += push(FLOOR); st.push(('floor',))
        for e in range(self.K, 0, -1):
            s += push(self.J[e - 1]); st.push(('J', e))
            s += push(self.coms[e - 1]); st.push(('C', e))
        for i in (1, 2, 3):
            t = self.t[i - 1]
            mark(f'repetition {i}: its scalar')
            self._select_scalar(i, picks[i], s, op, st, consts, honest)
            mark(f'repetition {i}: the empty item and a copy of its scalar, for OP_CHECKMULTISIG')
            op(OP_0); st.push(('dummy', i))
            s += num(st.pick(('S', i), ('Sc', i))); op(OP_PICK)
            consts[('H', i)] = st.depth(('S', i - 1)) if i > 1 else st.depth(('S', 0))
            for k in range(t):
                e = subs[i - 1][k]
                mark(f'repetition {i}: list entry {k + 1} of {t}')
                d = st.roll(('idx', i, k)); s += num(d); op(OP_ROLL); consts[('idx', i, k)] = d
                honest[('idx', i, k)] = st.depth(('C', e))
                if k == 0 and depths is not None: depths[i] = {x[1]: st.depth(x) for x in st.s if x[0] == 'C'}
                op(OP_DUP, OP_PICK); st.push(('Cc', i, k))
                d = st.roll(('open', i, k)); s += num(d); op(OP_ROLL); consts[('open', i, k)] = d
                op(*OPEN_OPS[i]); op(OP_EQUALVERIFY); st.pop(2)
                op(OP_ROLL); st.pop(1)
                assert st.depth(('J', e)) == honest[('idx', i, k)], 'the dummy signature is not under its commitment'
                st.roll(('J', e)); st.s[-1] = ('Jsel', i, e)
            mark(f'repetition {i}: the size of T, then OP_CHECKMULTISIG: (S, A), the {t} dummy pairs and (T, B)')
            s += num(st.pick(('T', i), ('Tc', i))); op(OP_PICK, OP_SIZE); s += num(self.D[i]); op(OP_EQUALVERIFY)
            s += num(t + 2); st.push(('m', i))
            s += num(st.pick(('A', i), ('Ac', i))); op(OP_PICK)
            for k in range(t): s += num(st.roll(('pub', i, k))); op(OP_ROLL)
            s += num(st.pick(('B', i), ('Bc', i))); op(OP_PICK)
            s += num(t + 2); op(OP_CHECKMULTISIGVERIFY); st.push(('n', i))
            want = ([('n', i), ('Bc', i)] + [('pub', i, k) for k in range(t - 1, -1, -1)] + [('Ac', i), ('m', i), ('Tc', i)]
                    + [('Jsel', i, subs[i - 1][k]) for k in range(t - 1, -1, -1)] + [('Sc', i), ('dummy', i)])
            assert st.s[len(st.s) - len(want):][::-1] == want, 'OP_CHECKMULTISIG does not see what it should'
            st.pop(len(want))
        seps = [(0, v0)]
        for i in (1, 2, 3):
            mark(f'repetition {i}: its second digest begins after this separator; (S, B) and (T, A)')
            op(OP_CODESEPARATOR); b = len(s)
            for x in (('T', i), ('A', i), ('S', i), ('B', i)):
                d = st.roll(x); s += num(d); op(OP_ROLL); consts[('late', i, x[0])] = d
            op(OP_CHECKSIGVERIFY); op(OP_CHECKSIG if i == 3 else OP_CHECKSIGVERIFY); st.pop(4)
            seps.append((v0, b))
        left = [x for x in st.s if isinstance(x, tuple) and x[0] in ('T', 'A', 'pub', 'open', 'idx', 'mi', 'cosig')]
        assert not left, f'a scriptSig item is left: {left}'
        return bytes(s), seps, consts, honest

    def entry_depth(self, sol, i, e):
        """For tests: the index that names list entry e's commitment at repetition i's first selector, in the honest
        spend sol."""
        depths = {}
        self._layout((sol['pick'], sol['subs']), depths=depths)
        return depths[i][e]

    def _select_scalar(self, i, j, s, op, st, consts, honest):
        """<mi> OP_ROLL <c> OP_MIN OP_ROLL <S> OP_PICK OP_SHA1 OP_EQUALVERIFY: the bound c lets the index reach the
        list, the floor and the scalar vectors pushed after vector i's, and vector i, but nothing under it."""
        d = st.roll(('mi', i)); s += num(d); op(OP_ROLL); consts[('a', i)] = d
        below = st.s[:-1]
        last = max(k for k, x in enumerate(below) if x[0] == 'P' and x[1] == i)
        first = min(k for k, x in enumerate(below) if x[0] == 'P' and x[1] == i)
        c = len(below) - 1 - first
        consts[('c', i)] = c
        s += num(c); op(OP_MIN); st.pop(1)
        reach = st.s[len(st.s) - 1 - c:]
        assert all(x[0] in ('J', 'C', 'floor') or (x[0] == 'P' and x[1] <= i and x[1] != 0) or (x[0] == 'P' and x[1] == i)
                   for x in reach), 'the bound reaches past the scalars'
        assert last >= first
        honest[('mi', i)] = st.depth(('P', i, j))
        op(OP_ROLL); st.roll(('P', i, j))
        d = st.pick(('S', i), ('Sx', i)); s += num(d); op(OP_PICK); consts[('b', i)] = d
        op(OP_SHA1, OP_EQUALVERIFY); st.pop(2)

    def ops(self):
        return count_ops(self.script)

    def check_setup(self):
        for v in self.s:
            L = pr.bounds(max(self.D))[1]
            if not all(L < x <= (N - 1) // 2 for x in v): raise ValueError('a scalar outside L < s <= (q - 1) / 2')
            signed = sorted(y for x in v for y in (x, N - x))
            gaps = [b - a for a, b in zip(signed, signed[1:])] + [signed[0] + N - signed[-1]]
            if min(gaps) <= 2 * L: raise ValueError('two acceptance windows of one vector overlap')
        coms = [c for v in self.scoms for c in v] + self.coms
        if len(set(coms)) != len(coms): raise ValueError('two commitments are the same')
        if any(is_strict_der(c) for c in coms): raise ValueError('a commitment reads as a strict DER signature')
        if len(self.script) > MAX_SCRIPT: raise ValueError(f'{len(self.script):,} bytes, over 10,000')
        if self.ops() > MAX_OPS: raise ValueError(f'{self.ops()} operations, over 201')

    # ---- figures
    def chances(self):
        """p_i = N_i (p_{D_i} - p_{D_i - 1}), the signer's chance of one try in repetition i."""
        return [n * pr.p_exact(d) for n, d in zip(self.Ns, self.D)]

    def figures(self):
        """dict: the expected tries Q_0 .. Q_3 (each try independent; restarts included), the thetas, log2 of the total,
        and log2 of the forger's work."""
        p = self.chances()
        G = [0, self.t[0], self.t[0] + self.t[1]]
        m = [math.comb(self.K - g, t) for g, t in zip(G, self.t)]
        th = [-math.expm1(mi * math.log1p(-pi)) for mi, pi in zip(m, p[1:])]
        Q = [1 / (p[0] * th[0] * th[1] * th[2])] + [1 / (p[i] * math.prod(th[i:])) for i in (1, 2, 3)]
        return dict(tries=Q, theta=th, subsets=m, log2_tries=math.log2(sum(Q)), forgery=-math.log2(self.forgery_bound()))

    def forgery_bound(self):
        """alpha <= prod_i (p_{D_i} + Delta_{D_i}): one try with the openings of one spend."""
        return math.prod(pr.p_upto(d) + pr.delta(d) for d in self.D)

    # ---- the signer
    def table(self, i):
        rows = sorted(((e * x) % N, j, e) for j, x in enumerate(self.s[i]) for e in (1, -1))
        return [k for k, _, _ in rows], [(j, e) for _, j, e in rows]

    def script_sig(self, tx, sol):
        """sol: dict(pick=[j0 .. j3], subs=[X1, X2, X3]); the scriptSig for tx."""
        sc = self.script
        z = lambda at, dele=(): tx.legacy_digest(0, strip_separators(_delete(sc[at:], dele)))
        _, _, consts, honest = self._layout((sol['pick'], sol['subs']))
        v = {}
        for i in range(4):
            a, b = self.seps[i]
            sel = [self.J[e - 1] for e in sol['subs'][i - 1]] if i else []
            z1, z0 = z(a, sel), z(b)
            si = self.s[i][sol['pick'][i]]
            e = pr.sign_of(z0, z1, si, self.D[i])
            got = pr.items(z0, z1, si, e) if e else None
            if got is None: raise ValueError(f'repetition {i}: the opening does not pass')
            v[('T', i)], v[('A', i)], v[('B', i)] = got
            v[('S', i)] = self.sigmas[i][sol['pick'][i]]
            v[('mi', i)] = honest[('mi', i)]
            for k, ent in enumerate(sol['subs'][i - 1] if i else []):
                v[('pub', i, k)] = _dummy_key(self.J[ent - 1], z1)
                v[('open', i, k)] = self.opens[i][ent - 1]
                v[('idx', i, k)] = honest[('idx', i, k)]
        v[('cosig',)] = ecc.der(*ecc.sign(self.key, z(0)))
        items = [v[x] for x in self.witness_labels()]
        return b''.join(num(x) if isinstance(x, int) else push(x) for x in items)

    def spend_size(self, out_script):
        """The most bytes a spend can take that pays out_script, one script or a list of them, one output each (it
        has no witness, so these are its virtual bytes too): every scriptSig item at its longest. T has its repetition's length; the co-signature (71
        to 73 bytes), a signed scalar and the numbers can be a byte shorter. 1,750 at level 124 with a P2WPKH output."""
        n = 0
        for lab in self.witness_labels():
            kind = lab[0]
            if kind == 'T': n += 1 + self.D[lab[1]]
            elif kind in ('A', 'B', 'pub'): n += 34
            elif kind == 'S': n += 1 + max(len(x) for x in self.sigmas[lab[1]])
            elif kind == 'open': n += 1 + len(self.opens[lab[1]][0])
            elif kind == 'mi': n += len(num(self.Ns[lab[1]] - 1))
            elif kind == 'idx': n += len(num(self.K))
            else: n += 1 + 73                                              # the co-signature
        size = lambda k: 1 if k < 253 else 3                               # a length's own bytes
        return 4 + 1 + 36 + size(n) + n + 4 + outputs_size(out_script) + 4


# ---------------------------------------------------------------- the search, on every core
def _subset_state(lock, i, pre, tl, taken):
    a, b = lock.seps[i]
    base = strip_separators(lock.script[a:])
    pos = sorted((base.find(push(lock.J[e - 1])), e) for e in range(1, lock.K + 1) if e not in taken)
    assert all(p >= 0 and base.count(push(lock.J[e - 1])) == 1 for p, e in pos)
    codeY = strip_separators(lock.script[b:]); hz = pre.state(len(codeY)); hz.update(codeY); hz.update(tl)
    keys, meta = lock.table(i)
    t = lock.t[i - 1]
    return dict(base=bytes(base), pos=pos, z0=ls._zint(hz), D=lock.D[i], tail=tl,
                prefix=pre.prefix(len(base) - 10 * t), picks=t, keys=keys, meta=meta)


def nonce_round(lock, workers):
    """Tries a process in one round of the Python nonce search. A round ends when every process ends its share, so
    about half a round is tried past the nonce; and a round has a fixed cost. As for the solver's launches
    (solver.launch_tries), a round is sqrt(ROUND_WORTH / p_0) tries, a power of two from 2^12 to 2^20: 2^16 at level
    92, 2^20 from level 100 up. The nonce found is the lowest sequence number that passes, whatever the round."""
    return max(1, max(1 << 12, min(1 << 20, 1 << round(math.log2(ROUND_WORTH / lock.chances()[0]) / 2))) // workers)


def search(lock, outpoint, outputs, workers=None, log=print, locktime=500_000_000):
    """A nonce and three subsets, on every core. Returns (sequence, locktime, sol, figures)."""
    workers = workers or os.cpu_count() or 1
    pre = _Pre(outpoint, outputs)
    codeX = strip_separators(lock.script); codeY = strip_separators(lock.script[lock.seps[0][1]:])
    hX = pre.prefix(len(codeX)) + codeX; hY = pre.prefix(len(codeY)) + codeY
    keys, meta = lock.table(0)
    ctx = multiprocessing.get_context('fork' if 'fork' in multiprocessing.get_all_start_methods() else 'spawn')
    fig = dict(nonce_tries=0, subset_tries=[0, 0, 0], nonces=0, seconds=0.0)
    t0 = time.time(); seq0 = 0
    nonce_pool = ctx.Pool(workers, ls._init, ({'hX': hX, 'hY': hY, 'D0': lock.D[0], 'outs': pre.outs, 'keys': keys, 'meta': meta},))
    chunk = nonce_round(lock, workers)
    try:
        while True:
            best = None
            while best is None:
                for sq, hit, tries in nonce_pool.map(ls._search_nonce, [(seq0 + w, workers, chunk, locktime) for w in range(workers)]):
                    fig['nonce_tries'] += tries
                    if sq is not None and (best is None or sq < best[0]): best = (sq, hit)
                seq0 += workers * chunk
                if seq0 >= 0xfffffff0: seq0, locktime = 0, locktime + 1
            seq, (j0, _) = best
            fig['nonces'] += 1
            tl = pre.tail(seq, locktime)
            picks, subs, taken = [j0], [], set()
            for i in (1, 2, 3):
                q = _subset_state(lock, i, pre, tl, taken)
                found = None
                with ctx.Pool(workers, ls._init, ({'sub': {i: q}},)) as pool:
                    for got, tries in pool.imap_unordered(ls._search_subset, [(i, c0) for c0 in range(len(q['pos']) - q['picks'] + 1)]):
                        fig['subset_tries'][i - 1] += tries
                        if got and found is None:
                            found = got; pool.terminate(); break
                if found is None: break
                subs.append(sorted(found[0])); picks.append(found[1][0]); taken |= set(found[0])
            if len(subs) == 3: break
            if log: log(f'  repetition {len(subs) + 1} has no passing subset at this nonce: the next one')
            seq0 = seq + 1
    finally:
        nonce_pool.terminate()
    fig['seconds'] = time.time() - t0
    return seq, locktime, dict(pick=picks, subs=subs), fig


def to_json(lock, network):
    return dict(lock='legacy-four', network=network, D=list(lock.D), t=list(lock.t),
                scalars=[['%064x' % x for x in v] for v in lock.s], secrets=[x.hex() for x in lock.x],
                key='%064x' % lock.key, script=lock.script.hex(), spent_by=None)


def from_json(d):
    if d.get('lock') != 'legacy-four': raise ValueError('not a legacy lock with four components')
    lock = Lock(d['D'], d['t'], [[int(x, 16) for x in v] for v in d['scalars']], [bytes.fromhex(x) for x in d['secrets']],
                int(d['key'], 16))
    if lock.script.hex() != d['script']: raise ValueError('the secrets do not give the script of this file')
    return lock


def _rate_job(args):
    """One worker's share of a fixed number of tries: ('nonce', n) or ('subset', i, n). Returns tries done."""
    kind = args[0]
    if kind == 'nonce':
        return ls._search_nonce((args[2] * args[1], 1, args[1], 500_000_000))[2]
    q = ls._W['sub'][args[1]]
    c0 = args[3] % max(1, len(q['pos']) - q['picks'])
    return ls._search_subset((args[1], c0, args[2]))[1]


def rates(lock, seconds=None, workers=None, tries=200_000):
    """Tries a second of the Python search for this lock: {'nonce': (one process, all processes), 'subset i': ...},
    over `tries` on each process; or with `seconds` over about that long, a quarter for each component."""
    from .tx import Tx, Input
    workers = workers or os.cpu_count() or 1
    fund = Tx(2, 0); fund.inputs.append(Input('ab' * 32, 0)); fund.outputs = [(50_000, lock.script)]
    pre = _Pre((fund.txid(), 0), [(45_000, b'\x00\x14' + bytes(20))])
    codeX = strip_separators(lock.script); codeY = strip_separators(lock.script[lock.seps[0][1]:])
    hX = pre.prefix(len(codeX)) + codeX; hY = pre.prefix(len(codeY)) + codeY
    keys, meta = lock.table(0)
    tl = pre.tail(7, 500_000_000)
    state = {'hX': hX, 'hY': hY, 'D0': lock.D[0], 'outs': pre.outs, 'keys': keys, 'meta': meta,
             'sub': {i: _subset_state(lock, i, pre, tl, set(range(1, 1 + sum(lock.t[:i - 1])))) for i in (1, 2, 3)}}
    ls._init(state)
    ctx = multiprocessing.get_context('fork' if 'fork' in multiprocessing.get_all_start_methods() else 'spawn')
    out = {}
    for name, job in [('nonce', lambda w, n: ('nonce', n, w)), ('subset 1', lambda w, n: ('subset', 1, n, w)),
                      ('subset 2', lambda w, n: ('subset', 2, n, w)), ('subset 3', lambda w, n: ('subset', 3, n, w))]:
        n1 = nw = tries
        if seconds:                          # a first look sets the tries: a quarter of the share on one process, the rest on all
            t0 = time.time(); n = _rate_job(job(0, 20_000)); look = n / (time.time() - t0)
            n1 = max(20_000, int(look * seconds / 16)); nw = max(20_000, int(look * seconds * 3 / 16))
        t0 = time.time(); n = _rate_job(job(0, n1)); one = n / (time.time() - t0)
        with ctx.Pool(workers, ls._init, (state,)) as pool:
            t0 = time.time(); n = sum(pool.map(_rate_job, [job(w, nw) for w in range(workers)])); allr = n / (time.time() - t0)
        out[name] = (one, allr)
    return out, workers
