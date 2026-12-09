#!/usr/bin/env python3
"""pqsb_attest.py: SegWit PQSB spends that carry OP_RETURN data, signed by the vault with a hash-based signature.

    new LOCK.json --network NET [--level 80] [--test-limits]
                        a SegWit PQSB vault (qsb2's lock with tags); prints the address to fund once
    encode (--text T | --doc FILE | --data-hex H | --next-vault ADDR|LOCK.json | --next-index N) [--chain]
                        the payload and its OP_RETURN script only, as a dry run
    attest LOCK.json (--funding TX [--vout N] | --outpoint TXID:N --amount SATS) [--to ADDR:SATS ...]
           [--change-vault NEW.json [--change-level L]] PAYLOAD [--chain] (--fee SATS | --fee-rate R)
           [--solver PATH | --python]
                        spends the vault: payments, change to a new vault, one OP_RETURN; searches, builds the
                        witness, checks, and writes LOCK.spend.hex and LOCK.attest.json once
    verify SPEND [--funding TX | --amount SATS] [--network NET] [--expect-vault ADDR]
                        that the spend is a PQSB spend the checks accept, the vault that signed it, and its payload

PAYLOAD is one of --text, --doc, --data-hex or --next-vault [ADDR|LOCK.json]; --next-vault with no value names the
change vault by its output index. Every output, the OP_RETURN with it, is inside every digest the search hashes, so
the data is signed by the vault: whoever controlled vault V wrote it. Readers learn the first vault out of band; each
attestation can name the next (--next-vault, --chain), a chain of one-time vaults.

The payload envelope, 80 bytes at most so that every relaying node takes it:
    0  4  magic PQAT       4  1  version 0x01       5  1  kind: 1 text, 2 document SHA-256, 3 next vault by output
    index, 4 next vault by script hash, 5 raw bytes       6  1  flags: bit 0 the change vault continues the identity
    7  .. 73 bytes  body

A vault is spent once and in full: the change goes to a brand-new vault, made before the search since its address is
one of the signed outputs. Its file is written first, and a run that stops before the spend is written can use it
again. The fee is final once the search starts: a spend cannot be re-signed with another fee.
"""
import argparse
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pqsb_common as C                                                          # noqa: E402
from pqsb_common import p2wsh_tags, qcli, parse_tx                               # noqa: E402


def level_flags(p):
    p.add_argument('--level', type=int, default=80, choices=sorted(p2wsh_tags.LEVELS), help='security level (default 80)')
    p.add_argument('--test-limits', action='store_true', help='every position at 59 bytes: a fast search and almost no '
                                                              'security; not on mainnet')


def new_vault(path, network, level, test=False, like=None, extra=None):
    """A new vault with fresh secrets at `level`, or with the layout and lengths of the lock `like`."""
    if test and network == 'main': raise SystemExit('--test-limits gives almost no security: not on mainnet')
    C.require_verifier(network)
    if like is not None: lock = p2wsh_tags.TagLock.generate(like.D, like.n, like.sched, like.sizes, like.cutoff)
    else: lock = p2wsh_tags.TagLock.level(level, test=test)
    d = p2wsh_tags.to_json(lock, network)
    d.update(extra or {})
    C.write_secret_new(path, d)
    return lock, d


def cmd_new(a):
    lock, d = new_vault(a.file, a.network, a.level, a.test_limits)
    print(f'{a.file}: level {a.level}{" (test limits)" if a.test_limits else ""}, {lock.n} commitments, {lock.h} positions, '
          f'{len(lock.script):,} bytes, {lock.ops()} operations')
    print(f'fund once: {C.p2wsh_address(a.network, lock.script)}')


def cmd_encode(a):
    got = C.payload_of(a, a.network)
    if got is None: raise SystemExit('name the payload')
    data = C.envelope(*got, chain=a.chain, allow_large=a.allow_large)
    spk = C.op_return_script(data)
    print(f'payload ({len(data)} bytes): {data.hex()}')
    print(f'OP_RETURN script ({len(spk)} bytes): {spk.hex()}')
    for line in C.show_payload(data, network=a.network): print('  ' + line)


def change_vault(a, lock, d, parent_addr):
    """(the change vault's lock, its file, whether it is new) for --change-vault: made now, or the one an earlier run
    made for this vault and never used."""
    path = a.change_vault
    if os.path.exists(path):
        c = C.load_json(path, 'lock file')
        if c.get('change_of') != parent_addr:
            raise SystemExit(f'{path} exists and is not the change vault an earlier attest of this vault made: name a new file')
        if c.get('spent_by') or c.get('funded_by'): raise SystemExit(f'{path} is already funded or spent: name a new file')
        print(f'{path}: the change vault an earlier run made and did not use')
        return p2wsh_tags.from_json(c), c, False
    extra = dict(change_of=parent_addr)
    if a.change_level: child, c = new_vault(path, d['network'], a.change_level, extra=extra)
    else: child, c = new_vault(path, d['network'], None, like=lock, extra=extra)
    return child, c, True


def cmd_attest(a):
    path = os.path.realpath(a.file)
    d = C.load_json(path, 'lock file')
    if d.get('lock') != 'p2wsh-tags': raise SystemExit(f'{a.file}: not a lock file of SegWit PQSB\'s lock with tags')
    if d.get('spent_by'): raise SystemExit(f'this vault already has a spend, {d["spent_by"]}: a second would show more openings')
    net = d['network']
    C.require_verifier(net)
    if net == 'main' and not a.funding: raise SystemExit('mainnet: give --funding, so the amount is read, not typed')
    lock = p2wsh_tags.from_json(d)
    spk = C.p2wsh_spk(lock.script)
    addr = C.p2wsh_address(net, lock.script)
    txid, vout, amount, funding = C.coin(a, spk)
    if a.chain and not a.change_vault: raise SystemExit('--chain says the change vault continues the identity: give --change-vault')

    child = None
    if a.change_vault:
        child, cd, made = change_vault(a, lock, d, addr)
        child_addr = C.p2wsh_address(net, child.script)
        if made: print(f'{a.change_vault}: the change vault, {child_addr}, made before the search')
    tos = list(a.to or [])
    if child: tos.append(child_addr)
    if not tos: raise SystemExit('nothing to pay: give --to, or --change-vault for the rest')
    change_vout = len(tos) - 1 if child else None
    got = C.payload_of(a, net, change_vout)
    data = C.envelope(*got, chain=a.chain, allow_large=a.allow_large)
    ret = C.op_return_script(data)

    scripts = C.address_scripts(tos, net) + [ret]
    most = lock.spend_vsize(scripts)
    fee = C.fee_of(a, most)
    outs = C.pay(tos, amount, fee, net, own=(spk,)) + [(0, ret)]
    if child:
        later = child.spend_vsize(bytes(22)) + C.dust(bytes(22))   # the change vault's own spend, at 1 sat/vB, to a P2WPKH output
        if outs[change_vout][0] < later and not a.small_change:
            raise SystemExit(f'the change, {outs[change_vout][0]:,} sats, is under {later:,}: the change vault\'s own spend at '
                             '1 sat/vB, and dust (--small-change writes it all the same)')
    print(f'outputs: ' + '; '.join(f'{v:,} sats to {C.describe_output(s, net)}' for v, s in outs))
    print(f'fee {fee:,} sats for at most {most:,} vB ({fee / most:.2f} sat/vB); final once the search starts')
    for line in C.show_payload(data, outs, net): print('  ' + line)

    def build(_a, d2):
        lk = p2wsh_tags.from_json(d2)
        how = 'python' if a.python else a.solver
        tx = qcli.p2wsh_build_spend(lk, net, f'{txid}:{vout}', amount, outs, fee, how)
        C.say_checks(C.checks(lk.script, tx, amount, network=net, allow_large=a.allow_large), net)
        print(f'the spend leaves a forger {lk.left:,} arrangement(s) of its openings; the bound for one try 2^'
              f'{math.log2(lk.forgery_bound(lk.left)):.2f}; vsize {tx.vsize():,}')
        return tx

    a.file = path
    out, spend_txid = qcli._sign_once(a, build)
    record = dict(vault=addr, network=net, txid=spend_txid, spend=out, coin=f'{txid}:{vout}', amount=amount, fee=fee,
                  payload=data.hex(), kind=got[0], kind_name=C.KINDS[got[0]], chain=a.chain,
                  op_return_vout=len(outs) - 1, decoded=C.show_payload(data, outs, net),
                  outputs=[dict(sats=v, to=C.describe_output(s, net)) for v, s in outs])
    if child:
        record['change_vault'] = dict(address=child_addr, vout=change_vout, sats=outs[change_vout][0], file=os.path.abspath(a.change_vault))
        cd['funded_by'] = f'{spend_txid}:{change_vout}'
        C.write_secret_update(a.change_vault, cd)
    rec = a.record or os.path.splitext(path)[0] + '.attest.json'
    C.write_public(rec, record, force=True)
    print(f'{out}: spend {spend_txid}. Broadcast it from your own node.')
    print(f'{rec}: the record for readers')
    if child: print(f'{a.change_vault}: funded by {spend_txid}:{change_vout} once the spend confirms; attest from it with --funding {out}')


def cmd_verify(a):
    raw = C.hex_or_file(a.spend, 'the spend')
    tx = parse_tx(raw)
    net = a.network or (next((n for n, h in C.HRP.items() if a.expect_vault and a.expect_vault.lower().startswith(h + '1')
                              and n != 'signet'), None)) or 'main'
    bad = 0

    def say(ok, words):
        nonlocal bad
        bad += ok is False
        print(f'  {"ok  " if ok else "FAIL" if ok is False else "--  "} {words}')
    print(f'spend {tx.txid()}: {len(tx.inputs)} input(s), {len(tx.outputs)} output(s), {tx.vsize():,} vB')
    for i, inp in enumerate(tx.inputs):
        if not inp.witness: say(False, f'input {i}: no witness'); continue
        script = inp.witness[-1]
        shape = C.pqsb_shape(script)
        vault = C.p2wsh_address(net, script)
        print(f'input {i}: vault {vault}')
        say(shape is not None, 'the witness script has the shape of SegWit PQSB\'s lock' +
            (f': {shape["n"]} commitments, {shape["h"]} positions, lengths {shape["limits"]}, '
             + ('one ordinary key' if shape['tail'] == 'single' else f'{shape["k"]}-of-{len(shape["keys"])} co-signer keys')
             if shape else ''))
        if shape:
            lv = C.levels_matching(shape['limits'], shape['n'] if shape['tail'] == 'single' else None)
            print(f'       lengths of level {" or ".join(map(str, lv))}' if lv else '       lengths of no level of qsb2 (test limits?)')
        amount = None
        if a.funding:
            f = parse_tx(C.hex_or_file(a.funding, '--funding'))
            if f.txid() != inp.txid: say(False, '--funding is not the transaction this input spends')
            else:
                amount, fspk = f.outputs[inp.vout]
                say(fspk == C.p2wsh_spk(script), f'the witness script hashes to the output it spends, {amount:,} sats')
        elif a.amount: amount = a.amount
        if amount is None:
            say(None, 'signatures not checked: BIP 143 signs the amount; give --funding or --amount')
        else:
            good, c, relay, why = C.checks(script, tx, amount, i, net, allow_large=True)
            say(good, f'the script model: {why}')
            say(c, f'Bitcoin Core\'s consensus library: {qcli._yes(c)}')
            say(not relay, f'P2WSH relay limits: {"; ".join(relay) or "all hold"}')
            fee = amount - sum(v for v, _ in tx.outputs)
            if len(tx.inputs) == 1: print(f'       fee {fee:,} sats, {fee / tx.vsize():.2f} sat/vB')
        if a.expect_vault: say(vault == a.expect_vault, f'the vault is the one expected, {a.expect_vault}')
    for k, (v, s) in enumerate(tx.outputs):
        print(f'output {k}: {v:,} sats to {C.describe_output(s, net)}')
        if s[:1] == bytes([C.OP_RETURN]):
            data = C.op_return_data(s) or b''
            for line in C.show_payload(data, tx.outputs, net): print('       ' + line)
    print('RESULT:', 'every check that ran passed' if not bad else f'{bad} check(s) FAILED')
    return 1 if bad else 0


def main(argv=None):
    p = argparse.ArgumentParser(prog='pqsb_attest.py', description=__doc__.split('\n\n')[0])
    sub = p.add_subparsers(dest='cmd', required=True)
    s = sub.add_parser('new', help='a SegWit PQSB vault; prints the address to fund')
    s.add_argument('file')
    s.add_argument('--network', required=True, choices=C.NETWORKS)
    level_flags(s)
    s.set_defaults(fn=cmd_new)
    s = sub.add_parser('encode', help='the payload and its OP_RETURN script, as a dry run')
    C.payload_args(s)
    s.add_argument('--network', default='main', choices=C.NETWORKS, help='for --next-vault ADDR (default main)')
    s.set_defaults(fn=cmd_encode)
    s = sub.add_parser('attest', help='spend the vault with one OP_RETURN, change to a new vault')
    s.add_argument('file')
    C.coin_flags(s)
    s.add_argument('--to', action='append', metavar='ADDR[:SATS]', help='a payment; repeat for several. Without --change-vault one '
                                                                        'bare address takes the rest')
    s.add_argument('--change-vault', metavar='NEW.json', help='a new vault for the rest, made now (or the unused one an earlier run made)')
    s.add_argument('--change-level', type=int, choices=sorted(p2wsh_tags.LEVELS), help='the change vault\'s level; by default this vault\'s layout')
    s.add_argument('--small-change', action='store_true', help='allow change too small to pay for its own spend later')
    C.payload_args(s, change=True)
    C.fee_flags(s)
    s.add_argument('--solver', help='the solver build to search with (default: the best in solver/)')
    s.add_argument('--python', action='store_true', help='search in Python: test limits only')
    s.add_argument('--record', help='where to write the record for readers (default LOCK.attest.json)')
    s.set_defaults(fn=cmd_attest, hybrid=False, cpu_solver=None, cpu_share=None, cpu_threads=None)
    s = sub.add_parser('verify', help='check a spend and decode its payload')
    s.add_argument('spend', help='the spend, hex or a file of hex')
    s.add_argument('--funding', help='the transaction it spends, hex or a file of hex')
    s.add_argument('--amount', type=int, help='the coin\'s sats, without --funding')
    s.add_argument('--network', choices=C.NETWORKS, help='for addresses (default: that of --expect-vault, else main)')
    s.add_argument('--expect-vault', help='the vault the reader trusts this identity to')
    s.set_defaults(fn=cmd_verify)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == '__main__':
    sys.exit(main())
