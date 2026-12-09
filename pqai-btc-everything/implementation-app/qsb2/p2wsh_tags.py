"""SegWit PQSB: the P2WSH lock with tags over groups, at the levels of LEVELS. docs/tags.md has the idea, what was
proved and what was tested.

A forger who saw a spend may place its openings at the positions in any order. p2wsh_pins.py takes most of that away
with one tag a pinned position. Here a tag covers a group of two or three positions: the witness numbers of the
group's positions are joined into one number, and that number picks a further commitment out of the pool, which has
to be opened by its tag, SHA256 of its opening, tested with OP_RIPEMD160. The opening behind a tag stays secret. A
forger that moves the openings of a group needs the tag of the entry their numbers then point at, and has the tags of
one spend only.

A schedule is a string of events, in the order the script runs them. A, B, C (D) check a group's tag: the group's
witness numbers are fetched, joined, the joined number picks the tag's commitment, and the tag is checked. l is a
lookup of the group whose copy is on top: it picks a position's commitment and checks its opening. f is a lookup with
a witness number of its own, in no group. Positions are numbered by the order of the lookups. A digit for each group
gives its join over the witness numbers w of its copies: 2 = |w0 - w1|, 3 = w0 + w1 - w2, 4 = w0 - w1 + w2.

The tags are checked first and the groups are interleaved: a group's tag is checked before its lookups, and the
lookups of another group may come between them. Everything else is p2wsh.py: the same gates, digests, search and
solver jobs.

This is the lock a new SegWit vault gets. The lock with pins (p2wsh_pins.py) came before it and is no longer made;
from_json still loads its files, and those of the lock with no pins, so that a lock already funded can be spent."""
import hashlib
import math
import random

from . import ecc, p2wsh, p2wsh_pins, predicate as pr
from .tx import outputs_size
from .script import (push, num, encode_num, separators_after, OP_ROLL, OP_PICK, OP_HASH160, OP_EQUALVERIFY, OP_2DROP,
                     OP_DROP, OP_ADD, OP_2DUP, OP_3DUP, OP_RIPEMD160, OP_OVER, OP_SIZE, OP_CHECKSIGVERIFY,
                     OP_CODESEPARATOR, OP_CHECKSIG, OP_1)

OP_ABS, OP_SUB = 0x90, 0x94
GROUPS = 'ABCD'
JOINS = {'2': [OP_2DUP, OP_SUB, OP_ABS], '3': [OP_3DUP, OP_SUB, OP_ADD], '4': [OP_3DUP, OP_SUB, OP_SUB]}

# level: (lengths of T by position, commitments, schedule, joins, cap). For each level of the lock with pins, the
# layout with the fewest signer's tries whose bound is within half a bit of that level's (research/tagfirst/levels/
# near.md, from a search over 2 to 4 groups, 7 to 10 positions and caps 1 to 6). A level is named by the whole bits of
# its bound: 2^-64.00, 2^-72.00, 2^-77.00, 2^-79.00, .. The cap is the most arrangements a published spend may leave a
# forger. Three layouts: 8 positions and 113 commitments in two schedules, 9 positions and 82 commitments in one;
# position 0 is a byte shorter for each 8 bits.
LEVELS = {
    64: ((58,) + (59,) * 7, 113, 'AllBlCllllf', '422', 1),
    72: ((57,) + (59,) * 7, 113, 'AllBlCllllf', '422', 1),
    77: ((57,) + (59,) * 8, 82, 'AllBlClllllf', '424', 4),
    79: ((56,) + (59,) * 7, 113, 'AlBllCllllf', '224', 2),
    80: ((56,) + (59,) * 7, 113, 'AllBlCllllf', '422', 1),
    85: ((56,) + (59,) * 8, 82, 'AllBlClllllf', '424', 4),
    87: ((55,) + (59,) * 7, 113, 'AlBllCllllf', '224', 2),
    88: ((55,) + (59,) * 7, 113, 'AllBlCllllf', '422', 1),
    93: ((55,) + (59,) * 8, 82, 'AllBlClllllf', '424', 4),
    95: ((54,) + (59,) * 7, 113, 'AlBllCllllf', '224', 2),
}
# (schedule, joins, commitments): how many of the signer's draws leave 0 (no tags fit), 1, 2, .. 6, or more
# arrangements, counted by research/tagfirst/count.cc over 60,000 draws (8 positions) and 8,000 (9 positions). The part
# kept at a cap is the draws that leave 1 to cap. Simulated, not proved.
DRAWS = {
    ('AllBlCllllf', '422', 113): (29290, 19644, 7504, 2277, 797, 282, 101, 105),
    ('AlBllCllllf', '224', 113): (28816, 19032, 8149, 2410, 975, 323, 172, 123),
    ('AllBlClllllf', '424', 82): (5406, 293, 427, 420, 361, 288, 215, 590),
}
KEPT = {}                                                 # (schedule, joins, commitments, cap): the part kept


def events(sched, sizes):
    """([type, group, copy, copies left above the pool, position] for each event, the positions of each group's
    copies, the number of positions). type: 'T' a tag check, 'l' a group's lookup, 'f' a free lookup."""
    m = [2 if c == '2' else 3 for c in sizes]
    st, ev, pos, copies = [], [], 0, {}
    for c in sched:
        if c in GROUPS:
            g = GROUPS.index(c); st += [(g, j) for j in range(m[g])]; ev.append(['T', g, None, len(st), None])
        elif c == 'l':
            g, j = st.pop(); ev.append(['l', g, j, len(st), pos]); copies.setdefault(g, {})[j] = pos; pos += 1
        elif c == 'f':
            ev.append(['f', None, None, len(st), pos]); pos += 1
        else:
            raise ValueError(f'a schedule holds A to D, l and f: not {c!r}')
    if st: raise ValueError('a group of the schedule has lookups left')
    return ev, {g: [copies[g][j] for j in range(m[g])] for g in copies}, pos


def check_schedule(sched, sizes):
    """Raises ValueError unless the schedule and joins name a layout: groups A, B, .. in order, each once, a join digit
    for each, every group's lookups after its tag."""
    if not isinstance(sched, str) or not isinstance(sizes, str): raise ValueError('a schedule and its joins are text')
    tags = [c for c in sched if c in GROUPS]
    if tags != list(GROUPS[:len(tags)]) or not tags: raise ValueError('the groups of a schedule are A, B, .. in order, each once')
    if len(sizes) != len(tags) or any(c not in JOINS for c in sizes): raise ValueError('one join, 2, 3 or 4, for each group')
    try: events(sched, sizes)
    except IndexError: raise ValueError('a lookup of the schedule has no group') from None


def join(kind, w):
    return abs(w[0] - w[1]) if kind == '2' else w[0] + w[1] - w[2] if kind == '3' else w[0] - w[1] + w[2]


def script_of(coms, pub, limits, sched, sizes, gates=True):
    """The script. gates=False: the tag checks and lookups alone, on a witness of the tags and one opening and number
    a position, then OP_1; for tests of the picks.

    The witness under the pool, bottom first: the ordinary signature, a tag for each group, then for each position,
    the last first: T A opening B number."""
    n, h = len(coms), len(limits)
    ev, cp, hh = events(sched, sizes)
    if hh != h: raise ValueError(f'the schedule has {hh} positions, and there are {h} lengths')
    below = [('tag', g) for g in sorted(cp)]
    for i in reversed(range(h)):
        below += ([('T', i), ('A', i)] if gates else []) + [('H', i)] + ([('B', i)] if gates else []) + [('idx', i)]
    pool, top = n, 0                                      # commitments left; items above the pool
    depth = lambda label: top + pool + len(below) - 1 - below.index(label)
    s = bytearray()
    for j in range(n, 0, -1): s += push(coms[j - 1])     # C_n first, C_1 on top
    for typ, g, j, above, p in ev:
        if typ == 'T':
            for q in cp[g]:                                                          # the group's numbers, fetched once
                s += num(depth(('idx', q))) + bytes([OP_ROLL]); below.remove(('idx', q)); top += 1
            s += bytes(JOINS[sizes[g]]); top += 1                                    # copies kept, the joined number on top
            s += bytes([OP_ROLL]); pool -= 1                                         # the commitment of the tag
            s += num(depth(('tag', g))) + bytes([OP_ROLL, OP_RIPEMD160, OP_EQUALVERIFY]); below.remove(('tag', g)); top -= 1
        else:
            if typ == 'f': s += num(depth(('idx', p))) + bytes([OP_ROLL]); below.remove(('idx', p)); top += 1
            s += bytes([OP_ROLL]); pool -= 1                                         # the commitment of the position
            s += num(depth(('H', p))) + bytes([OP_PICK, OP_HASH160, OP_EQUALVERIFY]); top -= 1
    assert top == 0
    s += bytes([OP_2DROP]) * (pool // 2) + bytes([OP_DROP]) * (pool % 2)
    if not gates: return bytes(s + bytes([OP_2DROP]) * (h // 2) + bytes([OP_DROP]) * (h % 2) + bytes([OP_1]))
    for i in range(h):
        s += bytes([OP_OVER]) + num(3) + bytes([OP_PICK, OP_CHECKSIGVERIFY])
        s += num(3) + bytes([OP_PICK, OP_SIZE]) + num(limits[i]) + bytes([OP_EQUALVERIFY, OP_OVER, OP_CHECKSIGVERIFY])
        s += bytes([OP_CODESEPARATOR, OP_CHECKSIGVERIFY, OP_CHECKSIGVERIFY])
    return bytes(s + push(pub) + bytes([OP_CHECKSIG]))


def run(n, sched, sizes, by_pos, tags):
    """The model of the picks, for openings by position (pool places; place 0 is C_1, nearest the top) and a tag's
    entry for each group: (witness numbers by position, whether every join points at its tag), or None where an
    entry is not in the pool when it is wanted. tests/tags.py holds this against the script."""
    ev, cp, h = events(sched, sizes)
    pool, w, trank, ok = list(range(n)), [None] * h, {}, True
    for typ, g, j, above, p in ev:
        if typ == 'T':
            if tags[g] not in pool: return None
            trank[g] = (pool.index(tags[g]), above); pool.remove(tags[g])
        else:
            if by_pos[p] not in pool: return None
            w[p] = pool.index(by_pos[p]) + above; pool.remove(by_pos[p])
            if typ == 'l' and p == cp[g][0]:                          # copy 0 is the group's last lookup
                r, ab = trank[g]; ok &= join(sizes[g], [w[q] for q in cp[g]]) - ab == r
    return w, ok


def _prep(sched, sizes):
    ev, cp, h = events(sched, sizes)
    last = {g: max(i for i, e in enumerate(ev) if e[0] == 'l' and e[1] == g) for g in cp}
    tev = {g: next(i for i, e in enumerate(ev) if e[0] == 'T' and e[1] == g) for g in cp}
    inner = {g: not any(ev[k][0] == 'T' for k in range(tev[g] + 1, last[g])) for g in cp}
    return ev, cp, h, last, inner


def solve_tags(n, sched, sizes, by_pos):
    """The signer's tags for openings by position: (the tag's entry for each group, witness numbers by position), the
    first found, or None when no entries outside the openings fit. The tag of a group is the entry its joined number
    points at, and taking it out of the pool moves the numbers of the lookups after it: for a group with no other tag
    check before its last lookup each case of which lookups it moves is tried; for the others every entry left."""
    ev, cp, h, last, inner = _prep(sched, sizes)
    opens = set(by_pos)

    def go(i, pool, trank, w, tags):
        if i == len(ev): return tags, w
        typ, g, j, above, p = ev[i]
        if typ == 'T':
            if inner[g]:
                cands, pp, r0, oo, ab = [], list(pool), {}, {}, {}
                for k in range(i + 1, last[g] + 1):
                    t2, g2, j2, a2, p2 = ev[k]; o = by_pos[p2]
                    if o not in pp: return None
                    if t2 == 'l': r0[j2] = pp.index(o); oo[j2] = o; ab[j2] = a2
                    pp.remove(o)
                m = len(cp[g])
                for mask in range(1 << m):
                    R = join(sizes[g], [r0[q] - (mask >> q & 1) + ab[q] for q in range(m)]) - above
                    if 0 <= R < len(pool):
                        t = pool[R]
                        if t not in opens and all((t < oo[q]) == bool(mask >> q & 1) for q in range(m)): cands.append(t)
            else:
                cands = [t for t in pool if t not in opens]
            for t in cands:
                p2 = list(pool); r = p2.index(t); p2.remove(t)
                got = go(i + 1, p2, {**trank, g: (r, above)}, w, {**tags, g: t})
                if got: return got
            return None
        o = by_pos[p]
        if o not in pool: return None
        w2 = list(w); w2[p] = pool.index(o) + above
        p2 = list(pool); p2.remove(o)
        if typ == 'l' and i == last[g]:
            r, ab = trank[g]
            if join(sizes[g], [w2[q] for q in cp[g]]) - ab != r: return None
        return go(i + 1, p2, trank, w2, tags)
    return go(0, list(range(n)), {}, [None] * h, {})


def arrangements(n, sched, sizes, opens, tags, cap=10 ** 6):
    """How many (order of the openings, aim of the tags) the script accepts when only these openings and these tags
    can be shown, counted up to cap + 1. Exact below that. Every opening is needed at a gate, so no opening's own tag
    is free for a group. The spend itself is one of them."""
    ev, cp, h, last, inner = _prep(sched, sizes)
    found = 0

    def go(i, pool, usedo, usedt, trank, w):
        nonlocal found
        if found > cap: return
        if i == len(ev): found += 1; return
        typ, g, j, above, p = ev[i]
        if typ == 'T':
            for t in tags:
                if t in usedt or t not in pool: continue
                p2 = list(pool); r = p2.index(t); p2.remove(t)
                go(i + 1, p2, usedo, usedt | {t}, {**trank, g: (r, above)}, w)
            return
        for o in opens:
            if o in usedo or o not in pool: continue
            w2 = list(w); w2[p] = pool.index(o) + above
            if typ == 'l' and i == last[g]:
                r, ab = trank[g]
                if join(sizes[g], [w2[q] for q in cp[g]]) - ab != r: continue
            p2 = list(pool); p2.remove(o)
            go(i + 1, p2, usedo | {o}, usedt, trank, w2)
    go(0, list(range(n)), frozenset(), frozenset(), {}, [None] * h)
    return found


class TagLock(p2wsh.Lock):
    """A lock of p2wsh.py whose positions are tied in groups by tags. cutoff: the most arrangements a spend may leave
    a forger (the level's cap); the signer drops a solution that leaves more, and one whose tags cannot be met."""

    def __init__(self, scalars, key, limits, sched, sizes, cutoff):
        check_schedule(sched, sizes)
        if not isinstance(cutoff, int) or isinstance(cutoff, bool) or cutoff < 1: raise ValueError('the cap is a whole number, 1 or more')
        self.sched, self.sizes, self.cutoff = sched, sizes, cutoff
        self.groups = len(sizes)
        super().__init__(scalars, key, limits)
        self.tags = [hashlib.sha256(o).digest() for o in self.openings]

    @classmethod
    def level(cls, bits, test=False):
        """A lock of LEVELS[bits]; test=True puts every position at 59 bytes, for tests only."""
        limits, n, sched, sizes, cap = LEVELS[bits]
        return cls.generate((59,) * len(limits) if test else limits, n, sched, sizes, cap)

    @classmethod
    def generate(cls, limits, n, sched, sizes, cutoff):
        base = p2wsh.Lock.generate(limits, n)
        return cls(base.s, base.key, limits, sched, sizes, cutoff)

    def build(self):
        self.script = script_of(self.coms, self.pub, self.D, self.sched, self.sizes)
        self.codes = [0] + separators_after(self.script)
        assert len(self.codes) == self.h + 1

    # ---- the signer
    def plan(self, entries):
        """(the tag's entry for each group, witness numbers by position, the arrangements this leaves a forger, counted
        to cutoff + 1) for entries by position, or None when no tags fit."""
        got = solve_tags(self.n, self.sched, self.sizes, entries)
        if not got: return None
        tags, w = got
        return tags, w, arrangements(self.n, self.sched, self.sizes, list(entries), list(tags.values()), self.cutoff)

    def assign(self, cand):
        """One entry a position from cand[i] = [(entry, e)], all distinct, with tags that fit and no more than `cutoff`
        arrangements left to a forger. None if there is none."""
        out = []

        def go(i):
            if i == self.h:
                got = self.plan(tuple(j for j, _ in out))
                return bool(got) and got[2] <= self.cutoff
            for j, e in cand[i]:
                if all(j != x for x, _ in out):
                    out.append((j, e))
                    if go(i + 1): return True
                    out.pop()
            return False
        return list(out) if go(0) else None

    def try_tx(self, tx, amount):
        dig = {}

        def D(i):
            if i not in dig: dig[i] = tx.bip143_digest(0, self.script[self.codes[i]:], amount)
            return dig[i]
        cand = [None] * self.h
        for i in sorted(range(self.h), key=lambda i: self.D[i]):
            cand[i] = self.matches(D(i + 1), D(i), self.D[i])
            if not cand[i]: return None
        return self.assign(cand)

    def witness(self, tx, amount, sol):
        """The witness of a spend. Refuses a solution whose tags cannot be met, and one that leaves a forger more
        arrangements than `cutoff`: the bound of a level holds for a spend within the cutoff only."""
        dig = self.digests(tx, amount)
        got = self.plan(tuple(j for j, _ in sol))
        if not got: raise ValueError('the tags of this solution cannot be met')
        tags, w, self.left = got                                  # left: what this spend leaves a forger
        if self.left > self.cutoff:
            raise ValueError(f'this solution leaves a forger more than the cutoff of {self.cutoff} arrangements')
        groups = []
        for i, (j, e) in enumerate(sol):
            T, A, B = pr.items(dig[i + 1], dig[i], self.s[j], e)
            groups.append([T, A, self.openings[j], B, encode_num(w[i])])
        last = ecc.der(*ecc.sign(self.key, dig[-1]))
        return [last] + [self.tags[tags[g]] for g in sorted(tags)] + [x for g in reversed(groups) for x in g] + [self.script]

    def spend_vsize(self, out_script):
        """The most virtual bytes a spend can take that pays out_script, one script or a list of them, one output
        each: every witness item at its
        longest. T has its position's length, and only the last signature (71 to 73 bytes) and a position's number
        (0 to 2 bytes) can be shorter, so a spend is a vB or two under this at most. About 1,180 with 8 positions
        and a P2WPKH output, 1,065 with 9; 12 more for a P2WSH or Taproot output."""
        most = self.n - 1 + max(e[3] for e in events(self.sched, self.sizes)[0])        # the largest number a position can have
        items = [73] + [len(self.tags[0])] * self.groups
        for i in range(self.h):
            items += [self.D[i], 33, len(self.openings[0]), 33, len(encode_num(most))]
        items.append(len(self.script))
        size = lambda n: 1 if n < 253 else 3                               # a length's own bytes
        witness = 2 + size(len(items)) + sum(size(n) + n for n in items)   # the marker and flag, the count, the items
        base = 4 + 1 + 41 + outputs_size(out_script) + 4
        return -(-(4 * base + witness) // 4)

    # ---- figures
    def kept(self):
        """The part of the signer's solutions that have tags and pass the cutoff: from DRAWS for a layout of LEVELS,
        else sampled once."""
        key = (self.sched, self.sizes, self.n, self.cutoff)
        if key not in KEPT:
            hist = DRAWS.get(key[:3])
            if hist is None:
                got = sample(self.n, self.sched, self.sizes, 400, self.cutoff)
                hist = [got.get(a, 0) for a in range(self.cutoff + 2)]
            KEPT[key] = sum(hist[1:self.cutoff + 1]) / sum(hist)
        return KEPT[key]

    def owner_tries(self, kept=None):
        """Expected transactions: each position chooses among the commitments not yet taken by a position, and the
        part `kept` of those solutions has tags within the cutoff (by default that of kept())."""
        if kept is None: kept = self.kept()
        if not kept: return math.inf
        return 1 / (pr.ff(self.n, self.h) * math.prod(pr.p_exact(D) for D in self.D) * kept)

    def forgery_bound(self, arrangements_=None):
        """The bound on one try with the openings and tags of one spend that leaves `arrangements_` (the cutoff if not
        given): the first term of p2wsh.Lock.forgery_bound with the arrangements in the place of h!, and its second
        term unchanged. The first term is relaxed_alpha_tagged of pqsb-lean/PQSB/MultiPins113.lean for the layout of
        levels 64 to 88."""
        A = arrangements_ or self.cutoff
        p = [pr.p_upto(D) for D in self.D]
        second = sum(pr.ff(self.h, l) * math.prod(p[:l - 1]) * pr.delta(self.D[l - 1]) for l in range(1, self.h + 1))
        return A * math.prod(p) + second


def sample(n, sched, sizes, runs, cap=6, seed=1):
    """Random draws of the signer: {arrangements: how many}, 0 for a draw whose tags cannot be met, counted to
    cap + 1. In Python, so slow: research/tagfirst/count.cc counts the same thing for the layouts of DRAWS."""
    rng = random.Random(seed); hist = {}
    h = events(sched, sizes)[2]
    for _ in range(runs):
        entries = tuple(rng.sample(range(n), h))
        got = solve_tags(n, sched, sizes, entries)
        a = arrangements(n, sched, sizes, list(entries), list(got[0].values()), cap) if got else 0
        hist[a] = hist.get(a, 0) + 1
    return dict(sorted(hist.items()))


def to_json(lock, network):
    return dict(lock='p2wsh-tags', network=network, limits=list(lock.D), schedule=lock.sched, joins=lock.sizes,
                cap=lock.cutoff, scalars=['%064x' % x for x in lock.s], key='%064x' % lock.key,
                script=lock.script.hex(), spent_by=None)


def from_json(d):
    """The lock of a file that `to_json` wrote, checked by its script. A file of an earlier SegWit PQSB loads as the
    lock it is, so that a lock already funded can still be spent: the lock with pins (p2wsh_pins.py), and through it
    the lock with no pins (p2wsh.py). Neither is made any more."""
    if d.get('lock') != 'p2wsh-tags': return p2wsh_pins.from_json(d)
    lock = TagLock([int(x, 16) for x in d['scalars']], int(d['key'], 16), tuple(d['limits']), d['schedule'], d['joins'], d['cap'])
    if lock.script.hex() != d['script']: raise ValueError('the secrets do not give the script of this file')
    return lock


def kind_of(lock):
    """Which SegWit PQSB a lock is: 'tags', 'pins' (the earlier lock), or 'plain' (the first, with no pins)."""
    return 'tags' if isinstance(lock, TagLock) else 'pins' if isinstance(lock, p2wsh_pins.PinLock) else 'plain'
