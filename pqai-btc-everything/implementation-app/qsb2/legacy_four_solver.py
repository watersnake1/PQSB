"""The legacy lock with four components (legacy_four.py) on the solver in solver/ (GPU, or the CPU build of the same
code): modes 7 and 8.

Mode 7, component 0. A job is one transaction at one locktime and a range of sequence numbers. z1 is the digest of
the whole script, z0 the digest after the first separator; both take the sequence number, and each preimage is cut so
that the solver hashes only its end, as mode 5 does.

Mode 8, component 1, 2 or 3, at one transaction. z0 is the digest after the component's own separator. z1 hashes the
script code after the first separator with t_i of the dummy-signature pushes deleted, chosen among the list entries
that the earlier components did not take. A try is a subset, by rank: the t_i positions in the script, in
lexicographic order (`unrank`). The job is mode 6's, with t_i and the number of free entries in it.

Both modes look d = 2 (z0 - z1) up among the component's signed scalars, sorted (Lock.table), and report the scalar j
and its sign e. Every report is checked again in Python before it is used: the solver finds, Python decides.
"""
import math
import struct
import time

from . import legacy, predicate as pr
from .legacy import N, PUSH, SEQ_END, _digest_at, _done, _sha, _words
from .script import push, strip_separators
from .solver import MAGIC, _compress, _limbs, _run, build_name, cpu_has_sha, default_solver, is_cpu, launch_tries
from .tx import varint

MODE_NONCE, MODE_SUBSET = 7, 8
GPU_BATCH = 1 << 24                  # the most tries a launch, as for modes 5 and 6
SMALL_BATCH = 256                    # tries a launch when hits are frequent: the solver keeps at most 256 hits a launch
CPU_BATCH = 1 << 16                  # the most tries a launch of a CPU build: tens of milliseconds on a few cores, and
                                     # enough GPU threads that every core has work (1,024 left most of mode 8's runs to
                                     # one core)


# ---------------------------------------------------------------- ranks
def unrank(r, n, t):
    """The t positions (indices 0 .. n - 1 in script order) of the subset of rank r, lexicographic."""
    out, x = [], 0
    for i in range(t):
        left = t - 1 - i
        while True:
            b = math.comb(n - 1 - x, left)
            if r < b: break
            r -= b; x += 1
        out.append(x); x += 1
    return out


def rank(c, n):
    """The rank of the positions c, ascending."""
    r, x, t = 0, 0, len(c)
    for i, ci in enumerate(c):
        left = t - 1 - i
        while x < ci:
            r += math.comb(n - 1 - x, left); x += 1
        x += 1
    return r


# ---------------------------------------------------------------- the components, in Python
def _keys(lock, i):
    """The signed scalars of vector i, ascending, each with its id 2 j or 2 j + 1 (e = -1)."""
    keys, meta = lock.table(i)
    return struct.pack('<I', len(keys)) + b''.join(_limbs(k) + struct.pack('<I', 2 * j + (e < 0)) for k, (j, e) in zip(keys, meta))


def _bounds(D):
    a, L = pr.bounds(D)
    return _limbs(L) + _limbs(a - 1)


def _codes(lock):
    return strip_separators(lock.script), strip_separators(lock.script[lock.seps[0][1]:])


def outputs_fit(lock, outpoint, outputs):
    """'' when the solver's builds can search a spend of the lock paying these outputs, else why not. In a legacy
    digest the outputs themselves follow the nonce, and the nonce search takes at most 119 bytes from the block that
    holds it to the end (legacy._digest_at): room for one output, its script at most 34 bytes, at every level."""
    pre = legacy._Pre(outpoint, outputs)
    rest = struct.pack('<I', 0) + pre.outs + struct.pack('<II', 0, 1)
    try:
        for code in _codes(lock): _digest_at(pre.head + varint(len(code)) + code, rest)
    except ValueError as e: return str(e)
    return ''


def nonce_digests(lock, pre, seq, locktime):
    """(z0, z1) of component 0 at this nonce."""
    codeX, codeY = _codes(lock)
    tl = pre.tail(seq, locktime)
    z1 = legacy._zint(_sha(pre.head + varint(len(codeX)) + codeX + tl))
    z0 = legacy._zint(_sha(pre.head + varint(len(codeY)) + codeY + tl))
    return z0, z1


def nonce_hit(lock, pre, seq, locktime):
    """(j, e) of component 0 at this nonce, as legacy._lookup finds it, or None."""
    z0, z1 = nonce_digests(lock, pre, seq, locktime)
    keys, meta = lock.table(0)
    a, L = pr.bounds(lock.D[0])
    return legacy._lookup(keys, meta, 2 * (z0 - z1) % N, a, L)


class Component:
    """Subset component i (1, 2 or 3) of a lock, at one transaction: its script code from the first separator, the
    offsets of the free list entries' dummy-signature pushes in script order (with the entry e each one is), the head
    and tail of the preimage, and z0. `taken`: the entries the earlier components took."""

    def __init__(self, lock, i, pre, tail, taken=()):
        a, b = lock.seps[i]
        self.lock, self.i, self.t, self.D = lock, i, lock.t[i - 1], lock.D[i]
        self.base = strip_separators(lock.script[a:])
        found = sorted((self.base.find(push(lock.J[e - 1])), e) for e in range(1, lock.K + 1) if e not in set(taken))
        assert all(p > 0 and self.base.count(push(lock.J[e - 1])) == 1 for p, e in found)
        self.pos, self.entry = [p for p, _ in found], [e for _, e in found]
        assert all(y - x >= PUSH for x, y in zip(self.pos, self.pos[1:]))
        self.n = len(self.pos)
        self.subsets = math.comb(self.n, self.t)
        self.prefix = pre.head + varint(len(self.base) - PUSH * self.t)
        self.tail = tail
        codeY = strip_separators(lock.script[b:])
        self.z0 = legacy._zint(_sha(pre.head + varint(len(codeY)) + codeY + tail))
        self.keys, self.meta = lock.table(i)
        self.a, self.L = pr.bounds(self.D)

    def message(self, c):
        """The preimage of z1 for the positions c (indices into pos)."""
        out, at = bytearray(self.prefix), 0
        for k in sorted(c):
            out += self.base[at:self.pos[k]]; at = self.pos[k] + PUSH
        return bytes(out + self.base[at:] + self.tail)

    def z1(self, c):
        return legacy._zint(_sha(self.message(c)))

    def hit(self, c):
        """(j, e) for the positions c, or None: the test of legacy._search_subset."""
        return legacy._lookup(self.keys, self.meta, 2 * (self.z0 - self.z1(c)) % N, self.a, self.L)

    def subset(self, c):
        """The entries e of the positions c, ascending, as Lock.script_sig takes them."""
        return sorted(self.entry[k] for k in c)

    def unrank(self, r):
        return unrank(r, self.n, self.t)


# ---------------------------------------------------------------- jobs
def nonce_job(lock, pre, locktime, start, count):
    """Mode 7: sequence numbers start .. start + count - 1 at this locktime."""
    codeX, codeY = _codes(lock)
    rest = struct.pack('<I', 0) + pre.outs + struct.pack('<II', locktime, 1)
    out = MAGIC + struct.pack('<IIQ', MODE_NONCE, start, count) + _bounds(lock.D[0]) + _keys(lock, 0)
    return out + _digest_at(pre.head + varint(len(codeX)) + codeX, rest) + _digest_at(pre.head + varint(len(codeY)) + codeY, rest)


def _post(comp):
    """q, and the end of the preimage from q on, padded: the bytes every subset shares."""
    cofs = len(comp.prefix)
    end = comp.pos[-1] + PUSH                               # the end of the last free push
    q = -(-(cofs + end - PUSH * comp.t) // 64) * 64         # from here on, every subset's preimage is the same
    msg = comp.message(range(comp.t))
    total = len(msg)
    padded = msg + b'\x80' + bytes((55 - total) % 64) + struct.pack('>Q', 8 * total)
    assert len(padded) % 64 == 0 and q < total and q - cofs + PUSH * comp.t <= len(comp.base)
    return q, padded[q:]


_MIDS = {}                           # the part of a job no nonce changes, by lock, component and free entries
_STATES = {}                         # the hash state before every block of a preimage's start, by that start
_IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]


def _states(head, cut):
    """The SHA-256 state before each block of `head`, up to the block at byte `cut`: entry k is the state at byte
    64 k. Kept by `head`, so the blocks are hashed once for every component and every nonce that share it: with equal
    t_i the three components have the same script code and the same length in front of it."""
    st = _STATES.get(head)
    if st is None:
        if len(_STATES) > 8: _STATES.clear()
        st = _STATES[head] = [_IV]
    while 64 * (len(st) - 1) < cut:
        at, s = 64 * (len(st) - 1), st[-1]
        st.append([(x + y) & 0xffffffff for x, y in zip(s, _compress(s, head[at:at + 64]))])
    return st


def subset_job(comp, start, count):
    """Mode 8: ranks start .. start + count - 1 of one subset component. The script code, the offsets and the hash
    states before each push do not depend on the nonce: they are made once for a search."""
    cofs = len(comp.prefix)
    q, post = _post(comp)
    key = (comp.lock.script, comp.i, tuple(comp.entry), comp.prefix)
    mid = _MIDS.get(key)
    if mid is None:
        mid = _bounds(comp.D) + _keys(comp.lock, comp.i) + struct.pack('<III', cofs, q, len(comp.base)) + comp.base
        mid += struct.pack('<II', comp.n, comp.t) + b''.join(struct.pack('<I', p) for p in comp.pos)
        st = _states(comp.prefix + comp.base, (cofs + comp.pos[-1]) // 64 * 64)
        for p in comp.pos:                                  # the state at the block boundary before each push
            cut = (cofs + p) // 64 * 64
            mid += struct.pack('<8I', *st[cut // 64]) + struct.pack('<I', cut)
        if len(_MIDS) > 64: _MIDS.clear()
        _MIDS[key] = mid
    out = MAGIC + struct.pack('<IQQ', MODE_SUBSET, start, count) + _limbs(comp.z0) + mid
    out += struct.pack('<I', len(post) // 4) + _words(post)
    return out + struct.pack('<I', 1)


# ---------------------------------------------------------------- runs
def default_legacy_solver():
    """The solver the legacy commands search with when none is named: default_solver, except the CPU build without
    the SHA-256 instructions (search_cpu) on a CPU that has them. Python's hashlib uses them there, and the Python
    search on every core is then faster on the subset components: on 4 x86-64 cores, about 0.8 million subset tries
    a second against search_cpu's 0.36 million. None: the Python search."""
    path = default_solver()
    if path and build_name(path) == 'search_cpu' and cpu_has_sha(): return None
    return path


def _args(solver, max_hits, batch=GPU_BATCH):
    return ['--max-hits', max_hits] + ([] if is_cpu(solver) else ['--batch', batch])


def _launch(solver, expected):
    """The tries of a launch for a search of `expected` tries (solver.launch_tries), up to this build's most."""
    return launch_tries(expected, solver, CPU_BATCH if is_cpu(solver) else GPU_BATCH)


def _fields(lines):
    return [dict(w.split('=') for w in line[1:]) for line in lines if line and line[0] == 'HIT']


def run_nonce(lock, pre, locktime, start, count, solver, max_hits=1, extra=(), cpu_batch=CPU_BATCH, batch=GPU_BATCH):
    """[(sequence, j, e)] reported by the solver, and (tries, seconds). `batch`: the tries of a launch on a GPU;
    `cpu_batch`: of a CPU build."""
    lines = _run(solver, [nonce_job(lock, pre, locktime, start, count)], _args(solver, max_hits, batch) + list(extra), cpu_batch)
    return [(int(d['b']), int(d['j']), int(d['e'])) for d in _fields(lines)], _done(lines)


def run_subset(comp, start, count, solver, max_hits=1, extra=(), cpu_batch=CPU_BATCH):
    """[(rank, j, e)] reported by the solver, and (tries, seconds)."""
    lines = _run(solver, [subset_job(comp, start, count)], _args(solver, max_hits) + list(extra), cpu_batch)
    return [(int(d['r']), int(d['j']), int(d['e'])) for d in _fields(lines)], _done(lines)


def _job_hits(lines):
    """[(job, fields)] of the hits of a run, the job counted from 0."""
    out, k = [], 0
    for line in lines:
        if line and line[0] == 'JOB': k = int(line[1])
        elif line and line[0] == 'HIT': out.append((k, dict(w.split('=') for w in line[1:])))
    return out


def _first_subset(comps, solver, fig, log):
    """(k, positions, j): the first passing subset over comps[0], comps[1], ..., one component at one nonce each, every
    rank of each in turn, in one run of the solver that stops at the first hit; checked in Python. None if none has
    one. The tries counted run up to the hit."""
    i, k0, r0 = comps[0].i, 0, 0
    b = _launch(solver, 1 / comps[0].lock.chances()[i])     # a hit, if there is one, comes after about 1 / p_i tries
    while k0 < len(comps):
        jobs = [subset_job(comps[k0], r0, comps[k0].subsets - r0)] + [subset_job(c, 0, c.subsets) for c in comps[k0 + 1:]]
        lines = _run(solver, jobs, _args(solver, 1, b), b)
        fig['solver_seconds'][i] += _done(lines)[1]
        hits = _job_hits(lines)
        if not hits:
            fig['subset_tries'][i - 1] += comps[k0].subsets - r0 + sum(c.subsets for c in comps[k0 + 1:])
            return None
        kk, d = hits[0]
        k, r, j, e = k0 + kk, int(d['r']), int(d['j']), int(d['e'])
        before = (comps[k0].subsets - r0 + sum(c.subsets for c in comps[k0 + 1:k])) if k > k0 else -r0
        fig['subset_tries'][i - 1] += before + r + 1
        c = comps[k].unrank(r)
        if comps[k].hit(c) == (j, e): return k, c, j
        if log: log(f'  component {i}: a report at rank {r} that does not pass in Python: skipped')
        k0, r0 = (k, r + 1) if r + 1 < comps[k].subsets else (k + 1, 0)
    return None


def nonce_batch(lock):
    """Nonces that component 0 finds in one run: as many as a spend is expected to need, 1 / (theta_1 theta_2
    theta_3), while their tries stay under 2 x 10^10 (a few seconds), at least 1 and at most 256, the job files the
    solver takes at once. Component 1 then runs over all of them in one run: 3 at level 124, 1 at 132, 256 at 140."""
    th = lock.figures()['theta']
    return max(1, min(256, math.ceil(1 / math.prod(th)), int(2e10 * lock.chances()[0])))


def search(lock, outpoint, outputs, solver=None, log=print, locktime=500_000_000, batch=None):
    """The search of legacy_four.search on the solver: nonces for component 0, then a subset for each of components 1,
    2 and 3 in turn, each among the entries the earlier ones left; when a component runs out of subsets at a nonce,
    the next nonce. Component 0 finds `batch` nonces in one run (nonce_batch), and component 1 runs over them in one
    run, in order, up to its first hit: the solver starts far fewer times where most nonces run out of subsets.
    Every report is checked in Python. The tries counted run up to each hit. Returns (sequence, locktime, sol,
    figures), sol as Lock.script_sig takes it."""
    solver = solver or default_legacy_solver()
    if not solver: raise SystemExit('no solver to search with: run solver/build.sh, or search in Python (legacy_four.search)')
    batch = batch or nonce_batch(lock)
    pre = legacy._Pre(outpoint, outputs)
    fig = dict(nonce_tries=0, subset_tries=[0, 0, 0], nonces=0, seconds=0.0, solver_seconds=[0.0, 0.0, 0.0, 0.0],
               solver=solver, batch=batch, runs=0)
    t0 = time.time(); seq0 = 0; pending = []
    b0 = _launch(solver, batch / lock.chances()[0])          # `batch` nonces are expected after batch / p_0 tries
    while True:
        while not pending:                                   # nonces that pass component 0, checked in Python
            hits, (n, sec) = run_nonce(lock, pre, locktime, seq0, SEQ_END - seq0, solver, batch, cpu_batch=b0, batch=b0)
            fig['solver_seconds'][0] += sec; fig['runs'] += 1
            fig['nonce_tries'] += (hits[-1][0] + 1 if hits else SEQ_END) - seq0
            for sq, j, e in hits:
                if nonce_hit(lock, pre, sq, locktime) == (j, e): pending.append((sq, locktime, j))
                elif log: log(f'  a report at sequence {sq} that does not pass in Python: skipped')
            seq0 = hits[-1][0] + 1 if hits else SEQ_END
            if seq0 >= SEQ_END: seq0, locktime = 0, locktime + 1
        comps = [Component(lock, 1, pre, pre.tail(sq, lt)) for sq, lt, _ in pending]
        got = _first_subset(comps, solver, fig, log); fig['runs'] += 1
        if got is None:
            fig['nonces'] += len(pending); pending = []
            continue
        k, c, j1 = got
        fig['nonces'] += k + 1
        (sq, lt, j0), pending = pending[k], pending[k + 1:]
        picks, subs = [j0, j1], [comps[k].subset(c)]
        taken = set(subs[0])
        for i in (2, 3):
            comp = Component(lock, i, pre, comps[k].tail, taken)
            g = _first_subset([comp], solver, fig, log); fig['runs'] += 1
            if g is None: break
            subs.append(comp.subset(g[1])); picks.append(g[2]); taken |= set(subs[-1])
        if len(subs) == 3:
            fig['seconds'] = time.time() - t0
            return sq, lt, dict(pick=picks, subs=subs), fig
        if log: log(f'  component {len(subs) + 1} has no passing subset at this nonce: the next one')


def rates(lock, solver, tries=None, seconds=None):
    """{'nonce': (tries, seconds), 'subset i': ...} of the solver over a fixed number of tries at one transaction: all
    of a component's ranks, as often as it takes. Components 2 and 3 choose among the entries left once the first
    G_i are taken. tries='quick' takes a sixteenth of a GPU build's default tries, for a first look. With `seconds`,
    a run for about that long in the solver instead, a quarter for each component: each starts at `tries` and runs
    again with more until it fills its share."""
    gpu = not is_cpu(solver)
    if tries == 'quick': tries = {'nonce': 1 << 29, 'subset': 1 << 26} if gpu else None      # a CPU build's default is quick
    tries = tries or ({'nonce': 1 << 33, 'subset': 1 << 30} if gpu else {'nonce': 1 << 22, 'subset': 1 << 20})
    from .tx import Tx, Input
    fund = Tx(2, 0); fund.inputs.append(Input('ab' * 32, 0)); fund.outputs = [(50_000, lock.script)]
    pre = legacy._Pre((fund.txid(), 0), [(45_000, b'\x00\x14' + bytes(20))])
    tl = pre.tail(7, 500_000_000)
    share = seconds / 4 if seconds else None

    def timed(run, n, most):
        while True:
            got = run(n)
            if not share or got[1] >= share / 2 or n >= most: return got
            n = min(most, int(n * min(64, max(2, share / max(got[1], 1e-3)))))

    def subset(comp, n):
        reps = min(-(-n // comp.subsets), 200)                        # the solver takes up to 256 job files
        return _done(_run(solver, [subset_job(comp, 0, comp.subsets)] * reps,
                          _args(solver, 1 << 30) + ['--limit', min(n, reps * comp.subsets)], CPU_BATCH))
    out = {}
    out['nonce'] = timed(lambda n: run_nonce(lock, pre, 500_000_000, 0, SEQ_END, solver, 1 << 30, ['--limit', n])[1],
                         tries['nonce'], 1 << 38)
    for i in (1, 2, 3):
        comp = Component(lock, i, pre, tl, set(range(1, 1 + sum(lock.t[:i - 1]))))
        out[f'subset {i}'] = timed(lambda n: subset(comp, n), tries['subset'], 200 * comp.subsets)
    return out
