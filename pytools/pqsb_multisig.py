#!/usr/bin/env python3
"""pqsb_multisig.py: one SegWit PQSB lock whose last ECDSA check is a k-of-n check of ordinary co-signer keys.

    keygen KEY.json --network NET                    co-signer: an ordinary key (mode 600); prints its public key
    new LOCK.json --network NET [--level 80] --cosigner PUB|KEY.json ... --threshold K [--holder-key] [--test-limits]
                                                     holder: the hybrid lock; writes LOCK.cosign.json for co-signers
    prepare LOCK.json (--funding TX | --outpoint TXID:N --amount SATS) --to ADDR[:SATS] ... (--fee S | --fee-rate R)
            [--text T | --doc F | --data-hex H | --next-vault ADDR] [--solver PATH | --python]
                                                     holder: searches the nonce and writes LOCK.request.json
    cosign REQUEST.json --key KEY.json [--policy POLICY.json] [--cosign-info COSIGN.json] [--yes]
                                                     co-signer: checks the outputs, signs, writes a signature file
    finalize LOCK.json REQUEST.json SIG.json ...     holder: checks the signatures, assembles, checks, writes the spend once
    verify SPEND (--funding TX | --amount SATS) [--network NET]   anyone: checks a spend and names the co-signers in it

The lock is qsb2's lock with tags with its tail `<pubkey> OP_CHECKSIG` replaced:

    ... PQSB positions and tags ...   OP_K <K1> .. <Kn> OP_N OP_CHECKMULTISIG
    witness: OP_0 <sig> .. <sig> <PQSB tags and positions> <witness script>

OP_CHECKMULTISIG counts 1 + n operations against OP_CHECKSIG's 1, and the lock already uses all 201, so the hybrid
lock drops two commitments for each key (one OP_2DROP fewer): 2-of-3 at level 80 has 107 commitments, not 113. The
forger's bound for one try does not depend on the number of commitments and is the level's; the signer's work rises
a little, and is sampled for the new layout when the lock is made (--draws). The machine-checked model in pqsb-lean/
covers the 113-commitment layout only.

Only the holder's part resists a quantum computer: an attacker who breaks every co-signer key must still forge the
hash-based part. Classically, the k co-signers enforce policy, and a stolen lock file cannot spend alone. The holder
searches first (no secret leaves the machine), then sends the unsigned transaction; a co-signer's refusal is safe,
since no opening was released. Standard PSBT signers and hardware wallets will not sign this script code: co-signers
use this tool.
"""
import argparse
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pqsb_common as C                                                          # noqa: E402
from pqsb_common import ecc, p2wsh_tags, qcli, parse_tx, push, model            # noqa: E402
from qsb2 import p2wsh, solver                                                   # noqa: E402
from qsb2.script import separators_after, count_ops, num, OP_CHECKSIG, OP_CHECKMULTISIG, encode_num   # noqa: E402

KIND = 'p2wsh-tags-multisig'
MAX_KEYS = 16                         # OP_16, the largest key count a small number pushes
DUMMY_PUB = b'\x02' + bytes(32)


def tail_of(keys, k):
    return num(k) + b''.join(push(x) for x in keys) + num(len(keys)) + bytes([OP_CHECKMULTISIG])


def check_keys(keys, k):
    if not 1 <= len(keys) <= MAX_KEYS: raise ValueError(f'1 to {MAX_KEYS} co-signer keys')
    if not 1 <= k <= len(keys): raise ValueError(f'the threshold is 1 to the number of keys, {len(keys)}')
    if len(set(keys)) != len(keys): raise ValueError('a key named twice')
    for x in keys:
        if len(x) != 33 or ecc.decompress(x) is None: raise ValueError(f'{x.hex()}: not a compressed public key')


class HybridLock(p2wsh_tags.TagLock):
    """qsb2's lock with tags, whose last check is OP_CHECKMULTISIG of the co-signer keys. The lock's own key (`key`)
    signs nothing unless it is one of `keys` (--holder-key)."""

    def __init__(self, scalars, key, limits, sched, sizes, cutoff, keys, threshold):
        self.keys, self.k = [bytes(x) for x in keys], threshold
        check_keys(self.keys, threshold)
        super().__init__(scalars, key, limits, sched, sizes, cutoff)

    @classmethod
    def generate(cls, limits, n, sched, sizes, cutoff, cosigners, threshold, holder=False):
        base = p2wsh.Lock.generate(limits, n)
        keys = list(cosigners) + ([ecc.compress(ecc.mul(base.key))] if holder else [])
        return cls(base.s, base.key, limits, sched, sizes, cutoff, keys, threshold)

    def build(self):
        base = p2wsh_tags.script_of(self.coms, self.pub, self.D, self.sched, self.sizes)
        tail = push(self.pub) + bytes([OP_CHECKSIG])
        assert base.endswith(tail)
        self.script = base[:-len(tail)] + tail_of(self.keys, self.k)
        self.codes = [0] + separators_after(self.script)
        assert len(self.codes) == self.h + 1

    def witness(self, tx, amount, sol, sigs=None):
        """The witness with the co-signers' signatures at the bottom, in key order; empty ones in their place when
        sigs is None, for a check of the PQSB part alone."""
        w = super().witness(tx, amount, sol)
        return [b''] + list(sigs if sigs is not None else [b''] * self.k) + w[1:]

    def pqsb_items(self, witness):
        return witness[1 + self.k:-1]

    def spend_vsize(self, out_script):
        """The most virtual bytes a spend can take: TagLock.spend_vsize's items, with the dummy and k signatures at
        their longest in the place of the one ordinary signature."""
        most = self.n - 1 + max(e[3] for e in p2wsh_tags.events(self.sched, self.sizes)[0])
        items = [0] + [73] * self.k + [len(self.tags[0])] * self.groups
        for i in range(self.h):
            items += [self.D[i], 33, len(self.openings[0]), 33, len(encode_num(most))]
        return C.vsize_of(items + [len(self.script)], out_script)


def layout(level, nkeys, k, test=False):
    """(limits, commitments, schedule, joins, cap) of the level with as many commitments as 201 operations leave
    beside OP_CHECKMULTISIG of nkeys keys."""
    limits, n, sched, sizes, cap = p2wsh_tags.LEVELS[level]
    if test: limits = (59,) * len(limits)
    tail = tail_of([DUMMY_PUB] * nkeys, k)
    for m in range(n, len(limits) + len(sizes), -1):
        coms = [bytes([i % 256, i // 256]) * 10 for i in range(m)]
        s = p2wsh_tags.script_of(coms, DUMMY_PUB, limits, sched, sizes)
        if count_ops(s[:-35] + tail) <= 201: return limits, m, sched, sizes, cap
    raise SystemExit('no layout of this level has room for these keys')


def draws_of(sched, sizes, n, cap, runs, base_n):
    """How many of the signer's draws leave 0, 1, .. cap + 1 arrangements, for the layout: sampled (runs > 0), else
    the base layout's counts from qsb2, as an approximation."""
    if runs <= 0:
        return list(p2wsh_tags.DRAWS[(sched, sizes, base_n)]), f'the counts of the {base_n}-commitment layout (not sampled)'
    got = p2wsh_tags.sample(n, sched, sizes, runs, cap)
    return [got.get(i, 0) for i in range(cap + 2)], f'sampled, {runs} draws'


def from_json(d):
    if d.get('lock') != KIND: raise SystemExit('not a lock file of pqsb_multisig.py')
    p2wsh_tags.DRAWS.setdefault((d['schedule'], d['joins'], len(d['scalars'])), tuple(d['draws']))
    lock = HybridLock([int(x, 16) for x in d['scalars']], int(d['key'], 16), tuple(d['limits']), d['schedule'], d['joins'],
                      d['cap'], [bytes.fromhex(x) for x in d['keys']], d['threshold'])
    if lock.script.hex() != d['script']: raise SystemExit('the secrets and keys do not give the script of this file')
    return lock


def load(path):
    d = C.load_json(path, 'lock file')
    return d, from_json(d)


def pubkey_arg(v):
    if os.path.exists(v):
        d = C.load_json(v, 'key file')
        v = d.get('pubkey') or ''
    try: b = bytes.fromhex(v)
    except ValueError: raise SystemExit(f'{v}: not a public key in hex, nor a key file') from None
    return b


def figures(lock):
    return dict(signer_tries_log2=round(math.log2(lock.owner_tries()), 2),
                forgery_bound_log2=round(math.log2(lock.forgery_bound()), 2))


# ---------------------------------------------------------------- the commands
def cmd_keygen(a):
    import secrets
    key = 1 + secrets.randbelow(ecc.N - 1)
    pub = ecc.compress(ecc.mul(key)).hex()
    C.write_secret_new(a.file, dict(tool='pqsb_multisig-key', network=a.network, key='%064x' % key, pubkey=pub))
    print(f'{a.file}: a co-signer key on {a.network}')
    print(f'public key: {pub}')


def cmd_new(a):
    if os.path.exists(a.file): raise SystemExit(f'{a.file} exists: one file a lock, and a lock is funded once')
    if a.test_limits and a.network == 'main': raise SystemExit('--test-limits gives almost no security: not on mainnet')
    C.require_verifier(a.network)
    cos = [pubkey_arg(v) for v in a.cosigner]
    nkeys = len(cos) + (1 if a.holder_key else 0)
    try: check_keys(cos + [ecc.compress(ecc.mul(2))] * (1 if a.holder_key else 0), a.threshold)
    except ValueError as e: raise SystemExit(str(e)) from None
    if a.threshold < 2 and not a.holder_key:
        print('warning: a threshold of 1 lets any one co-signer join the holder', file=sys.stderr)
    limits, n, sched, sizes, cap = layout(a.level, nkeys, a.threshold, a.test_limits)
    base_n = p2wsh_tags.LEVELS[a.level][1]
    if a.draws > 0: print(f'sampling the signer\'s draws for {n} commitments: {a.draws} draws, about {a.draws * 0.09:.0f} s')
    draws, note = draws_of(sched, sizes, n, cap, a.draws, base_n)
    p2wsh_tags.DRAWS[(sched, sizes, n)] = tuple(draws)
    lock = HybridLock.generate(limits, n, sched, sizes, cap, cos, a.threshold, holder=a.holder_key)
    if len(lock.script) > 3600: raise SystemExit(f'the script is {len(lock.script):,} bytes, over the 3,600 P2WSH relays')
    if 1 + lock.k + lock.groups + 5 * lock.h > 100: raise SystemExit('over 100 witness items: too many signatures')
    d = p2wsh_tags.to_json(lock, a.network)
    d.update(lock=KIND, keys=[x.hex() for x in lock.keys], threshold=lock.k, holder_key=nkeys - 1 if a.holder_key else None,
             level=a.level, test_limits=a.test_limits, draws=draws, draws_note=note, pending=None)
    addr = C.p2wsh_address(a.network, lock.script)
    C.write_secret_new(a.file, d)
    f = figures(lock)
    base = p2wsh_tags.TagLock.level(a.level, test=a.test_limits)
    info = dict(tool='pqsb_multisig', network=a.network, address=addr, witness_script=lock.script.hex(),
                script_code=C.script_code(lock.script).hex(), keys=d['keys'], threshold=lock.k, holder_key=d['holder_key'],
                level=a.level, test_limits=a.test_limits, commitments=n, positions=lock.h, figures=f)
    export = a.export or os.path.splitext(a.file)[0] + '.cosign.json'
    C.write_public(export, info)
    print(f'{a.file}: {lock.k}-of-{len(lock.keys)} hybrid lock at level {a.level}{" (test limits)" if a.test_limits else ""}: '
          f'{n} commitments ({base.n} without the keys), {lock.h} positions, {len(lock.script):,} bytes, {lock.ops()} operations')
    print(f'  signer: 2^{f["signer_tries_log2"]} tries a spend ({note}; 2^{math.log2(base.owner_tries()):.2f} for the level\'s own '
          f'lock); forger: 2^{f["forgery_bound_log2"]} a try, as the level\'s')
    if a.holder_key: print(f'  key {nkeys - 1} is the holder\'s, kept in {a.file}: finalize signs with it')
    print(f'{export}: for the co-signers (no secrets)')
    print(f'fund once: {addr}')


def cmd_prepare(a):
    path = os.path.realpath(a.file)
    req = a.request or os.path.splitext(path)[0] + '.request.json'
    with qcli._signing_lock(path):
        d, lock = load(path)
        net = d['network']
        C.require_verifier(net)
        if d.get('spent_by'): raise SystemExit(f'this lock already has a spend, {d["spent_by"]}: a second would show more openings')
        if d.get('pending') and not a.discard_pending:
            raise SystemExit(f'a request is out for {d["pending"]["txid"]}: finalize it, or --discard-pending to search a new '
                             'one (its openings never left this machine)')
        if net == 'main' and not a.funding: raise SystemExit('mainnet: give --funding, so the amount is read, not typed')
        spk = C.p2wsh_spk(lock.script)
        txid, vout, amount, funding = C.coin(a, spk)
        got = C.payload_of(a, net)
        extra = [C.op_return_script(C.envelope(*got, allow_large=a.allow_large))] if got else []
        most = lock.spend_vsize(C.address_scripts(a.to, net) + extra)
        fee = C.fee_of(a, most)
        outs = C.pay(a.to, amount, fee, net, own=(spk,)) + [(0, s) for s in extra]
        print('outputs: ' + '; '.join(f'{v:,} sats to {C.describe_output(s, net)}' for v, s in outs))
        print(f'fee {fee:,} sats for at most {most:,} vB ({fee / most:.2f} sat/vB); final once the search starts')
        with solver.signing_jobs(path):
            tx = qcli.p2wsh_build_spend(lock, net, f'{txid}:{vout}', amount, outs, fee, 'python' if a.python else a.solver)
        good, why, _ = model.run(lock.script, tx.inputs[0].witness[:-1], tx, 0, amount, legacy=False)
        if why != 'false at the end':        # every check passed but the co-signers', which are empty here
            raise SystemExit(f'the PQSB part of the witness fails the model: {why}')
        print(f'the PQSB part passes the model; the spend leaves a forger {lock.left:,} arrangement(s); the bound for one try 2^'
              f'{math.log2(lock.forgery_bound(lock.left)):.2f}')
        items = lock.pqsb_items(tx.inputs[0].witness)
        tx.inputs[0].witness = []
        d['pending'] = dict(txid=tx.txid(), unsigned=tx.serialize(False).hex(), amount=amount, fee=fee, coin=f'{txid}:{vout}',
                            items=[x.hex() for x in items], request=req)
        C.write_secret_update(path, d)
    r = dict(tool='pqsb_multisig-request', network=net, address=C.p2wsh_address(net, lock.script), coin=f'{txid}:{vout}',
             amount=amount, funding=funding, unsigned_tx=d['pending']['unsigned'], txid=tx.txid(), fee=fee, vsize_most=most,
             witness_script=lock.script.hex(), script_code=C.script_code(lock.script).hex(), keys=d['keys'], threshold=lock.k,
             holder_key=d['holder_key'],
             outputs=[dict(sats=v, script=s.hex(), to=C.describe_output(s, net)) for v, s in outs])
    C.write_public(req, r, force=True)
    need = lock.k - (1 if d['holder_key'] is not None else 0)
    print(f'{req}: the signing request for {tx.txid()}; send it to the co-signers ({need} signature(s) needed from them)')


def check_policy(policy, outs, fee, vsize, net):
    bad = []
    pay = [(v, s) for v, s in outs if s[:1] != bytes([C.OP_RETURN])]
    allowed = policy.get('allowed_addresses')
    if allowed is not None:
        for v, s in pay:
            to = C.describe_output(s, net)
            if to not in allowed: bad.append(f'{to} is not an allowed address')
    if 'max_output_sats' in policy:
        bad += [f'an output of {v:,} sats, over {policy["max_output_sats"]:,}' for v, _ in pay if v > policy['max_output_sats']]
    if 'max_total_sats' in policy and sum(v for v, _ in pay) > policy['max_total_sats']:
        bad.append(f'{sum(v for v, _ in pay):,} sats paid in all, over {policy["max_total_sats"]:,}')
    if 'max_fee' in policy and fee > policy['max_fee']: bad.append(f'a fee of {fee:,} sats, over {policy["max_fee"]:,}')
    if 'max_fee_rate' in policy and fee / vsize > policy['max_fee_rate']:
        bad.append(f'{fee / vsize:.2f} sat/vB, over {policy["max_fee_rate"]}')
    if policy.get('allow_op_return') is False and len(pay) < len(outs): bad.append('an OP_RETURN output')
    return bad


def cmd_cosign(a):
    r = C.load_json(a.request, 'request')
    net = r['network']
    script = bytes.fromhex(r['witness_script'])
    shape = C.pqsb_shape(script)
    if not shape or shape['tail'] != 'multisig': raise SystemExit('the request\'s script is not a hybrid PQSB lock')
    if C.p2wsh_address(net, script) != r['address']: raise SystemExit('the request\'s script is not that of its address')
    if a.cosign_info:
        info = C.load_json(a.cosign_info, 'COSIGN file')
        if (info['address'], info['witness_script']) != (r['address'], r['witness_script']):
            raise SystemExit(f'the request is for {r["address"]}, not the lock of {a.cosign_info}')
    k = C.load_json(a.key, 'key file')
    if k.get('network') != net: raise SystemExit(f'the key is for {k.get("network")}, the request for {net}')
    key = int(k['key'], 16)
    pub = ecc.compress(ecc.mul(key))
    if pub not in shape['keys']: raise SystemExit('this key is not one of the lock\'s co-signer keys')
    tx = parse_tx(bytes.fromhex(r['unsigned_tx']))
    if len(tx.inputs) != 1 or f'{tx.inputs[0].txid}:{tx.inputs[0].vout}' != r['coin'] or tx.txid() != r['txid']:
        raise SystemExit('the transaction is not the one the request describes')
    amount = r['amount']
    fee = amount - sum(v for v, _ in tx.outputs)
    if fee <= 0: raise SystemExit('the outputs take more than the coin')
    print(f'request: spend {r["coin"]} ({amount:,} sats, as the holder states: a wrong amount makes the signature invalid) '
          f'from {r["address"]}, {shape["k"]}-of-{len(shape["keys"])}; you are key {shape["keys"].index(pub)}')
    for i, (v, s) in enumerate(tx.outputs):
        print(f'  output {i}: {v:,} sats to {C.describe_output(s, net)}')
        if s[:1] == bytes([C.OP_RETURN]):
            for line in C.show_payload(C.op_return_data(s) or b'', tx.outputs, net): print('      ' + line)
    vs = r.get('vsize_most') or tx.vsize()
    print(f'  fee {fee:,} sats, {fee / vs:.2f} sat/vB at most {vs:,} vB (the holder\'s figure)')
    if a.policy:
        bad = check_policy(C.load_json(a.policy, 'policy'), tx.outputs, fee, vs, net)
        if bad: raise SystemExit('refused by policy: ' + '; '.join(bad))
        print('  policy: every rule holds')
    if not a.yes and input('sign? [y/N] ').strip().lower() not in ('y', 'yes'): raise SystemExit('not signed')
    z = tx.bip143_digest(0, C.script_code(script), amount)
    sig = ecc.der(*ecc.sign(key, z))
    out = a.out or f'{os.path.splitext(a.request)[0]}.{pub.hex()[:8]}.sig.json'
    C.write_public(out, dict(tool='pqsb_multisig-signature', txid=r['txid'], pubkey=pub.hex(), signature=sig.hex()), force=True)
    print(f'{out}: your signature; send it to the holder')


def cmd_finalize(a):
    path = os.path.realpath(a.file)
    out = qcli._spend_path(path)
    with qcli._signing_lock(path):
        d, lock = load(path)
        net = d['network']
        if d.get('spent_by'): raise SystemExit(f'this lock already has a spend, {d["spent_by"]}')
        if os.path.lexists(out): raise SystemExit(f'{out} already exists: refusing to sign again')
        p = d.get('pending')
        if not p: raise SystemExit('no request is out: run prepare first')
        r = C.load_json(a.request, 'request')
        if r.get('txid') != p['txid']: raise SystemExit(f'the request is for {r.get("txid")}, the pending spend is {p["txid"]}')
        tx = parse_tx(bytes.fromhex(p['unsigned']))
        amount = p['amount']
        z = tx.bip143_digest(0, C.script_code(lock.script), amount)
        got = {}
        for f in a.sigs:
            s = C.load_json(f, 'signature file')
            if s.get('txid') != p['txid']: raise SystemExit(f'{f}: a signature for {s.get("txid")}, not this spend')
            pub, sig = bytes.fromhex(s['pubkey']), bytes.fromhex(s['signature'])
            if pub not in lock.keys: raise SystemExit(f'{f}: {pub.hex()} is not a key of this lock')
            parsed = ecc.parse_der(sig)
            if not parsed or parsed[2] != 1: raise SystemExit(f'{f}: not a strict-DER signature of type ALL')
            if parsed[1] > ecc.N // 2: raise SystemExit(f'{f}: a high-S signature, which nodes do not relay')
            if not ecc.verify(ecc.decompress(pub), z % ecc.N, parsed[0], parsed[1]):
                raise SystemExit(f'{f}: the signature does not verify for this spend')
            got[lock.keys.index(pub)] = sig
            print(f'{f}: key {lock.keys.index(pub)} signed')
        hk = d.get('holder_key')
        if hk is not None and hk not in got and not a.no_holder_sign:
            got[hk] = ecc.der(*ecc.sign(lock.key, z)); print(f'key {hk}: the holder\'s, signed here')
        if len(got) < lock.k: raise SystemExit(f'{len(got)} signature(s); this lock needs {lock.k}')
        sigs = [got[i] for i in sorted(got)[:lock.k]]
        tx.inputs[0].witness = [b''] + sigs + [bytes.fromhex(x) for x in p['items']] + [lock.script]
        C.say_checks(C.checks(lock.script, tx, amount, network=net, allow_large=True), net)
        raw = tx.serialize().hex()
        d.update(spent_by=tx.txid(), spend_hex=raw, pending=None)
        C.write_secret_update(path, d)
        qcli._atomic_private_write(out, raw + '\n')
    print(f'{out}: spend {tx.txid()}, {tx.vsize():,} vB, signed by keys {sorted(got)[:lock.k]}. Broadcast it from your own node.')


def cmd_verify(a):
    import pqsb_attest
    code = pqsb_attest.cmd_verify(a)
    tx = parse_tx(C.hex_or_file(a.spend, 'the spend'))
    script = tx.inputs[0].witness[-1] if tx.inputs and tx.inputs[0].witness else b''
    shape = C.pqsb_shape(script)
    if not shape or shape['tail'] != 'multisig':
        print('not a hybrid lock: no co-signers to name'); return code or 1
    amount = a.amount
    if a.funding: amount = parse_tx(C.hex_or_file(a.funding, '--funding')).outputs[tx.inputs[0].vout][0]
    if amount is None: return code
    z = tx.bip143_digest(0, C.script_code(script), amount)
    signed = []
    for sig in tx.inputs[0].witness[1:1 + shape['k']]:
        parsed = ecc.parse_der(sig)
        for i, pub in enumerate(shape['keys']):
            if parsed and ecc.verify(ecc.decompress(pub), z % ecc.N, parsed[0], min(parsed[1], ecc.N - parsed[1])):
                signed.append(i); break
    print(f'co-signers: keys {signed} of {len(shape["keys"])} signed ({shape["k"]} needed): '
          + ', '.join(shape['keys'][i].hex() for i in signed))
    return code


def main(argv=None):
    p = argparse.ArgumentParser(prog='pqsb_multisig.py', description=__doc__.split('\n\n')[0])
    sub = p.add_subparsers(dest='cmd', required=True)
    s = sub.add_parser('keygen', help='co-signer: an ordinary key')
    s.add_argument('file')
    s.add_argument('--network', required=True, choices=C.NETWORKS)
    s.set_defaults(fn=cmd_keygen)
    s = sub.add_parser('new', help='holder: the hybrid lock and its COSIGN file')
    s.add_argument('file')
    s.add_argument('--network', required=True, choices=C.NETWORKS)
    s.add_argument('--level', type=int, default=80, choices=sorted(p2wsh_tags.LEVELS))
    s.add_argument('--cosigner', action='append', required=True, metavar='PUB|KEY.json', help='a co-signer\'s public key; repeat')
    s.add_argument('--threshold', type=int, required=True, help='signatures needed, k of the n keys')
    s.add_argument('--holder-key', action='store_true', help='add a key the holder keeps, in the lock file, as the last key')
    s.add_argument('--test-limits', action='store_true', help='every position at 59 bytes: almost no security; not on mainnet')
    s.add_argument('--draws', type=int, default=400, help='draws to sample the signer\'s work for the new layout (0: the '
                                                           'level\'s own counts, as an approximation)')
    s.add_argument('--export', help='where to write the COSIGN file (default LOCK.cosign.json)')
    s.set_defaults(fn=cmd_new)
    s = sub.add_parser('prepare', help='holder: search the nonce and write the signing request')
    s.add_argument('file')
    C.coin_flags(s)
    s.add_argument('--to', action='append', required=True, metavar='ADDR[:SATS]', help='repeat for several; one bare address takes the rest')
    C.fee_flags(s)
    C.payload_args(s, required=False)
    s.add_argument('--solver', help='the solver build (default: the best in solver/)')
    s.add_argument('--python', action='store_true', help='search in Python: test limits only')
    s.add_argument('--request', help='where to write the request (default LOCK.request.json)')
    s.add_argument('--discard-pending', action='store_true', help='drop a request that is out and search a new one')
    s.set_defaults(fn=cmd_prepare)
    s = sub.add_parser('cosign', help='co-signer: check and sign a request')
    s.add_argument('request')
    s.add_argument('--key', required=True, help='your key file, from keygen')
    s.add_argument('--policy', help='a JSON policy: allowed_addresses, max_output_sats, max_total_sats, max_fee, '
                                    'max_fee_rate, allow_op_return')
    s.add_argument('--cosign-info', help='the COSIGN file the holder gave you at setup: the request must be for that lock')
    s.add_argument('--yes', action='store_true', help='sign without asking')
    s.add_argument('--out', help='where to write the signature (default REQUEST.<key>.sig.json)')
    s.set_defaults(fn=cmd_cosign)
    s = sub.add_parser('finalize', help='holder: assemble, check and write the spend once')
    s.add_argument('file')
    s.add_argument('request')
    s.add_argument('sigs', nargs='*', metavar='SIG.json')
    s.add_argument('--no-holder-sign', action='store_true', help='do not sign with the holder\'s key')
    s.set_defaults(fn=cmd_finalize)
    s = sub.add_parser('verify', help='check a spend and name its co-signers')
    s.add_argument('spend')
    s.add_argument('--funding')
    s.add_argument('--amount', type=int)
    s.add_argument('--network', choices=C.NETWORKS)
    s.add_argument('--expect-vault')
    s.set_defaults(fn=cmd_verify)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == '__main__':
    sys.exit(main())
