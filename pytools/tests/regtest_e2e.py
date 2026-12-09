"""The three tools against a throwaway regtest node: each lock funded by the node's wallet, spent through the tool's
command line, accepted to the mempool under default relay rules, and mined. Needs bitcoind (set BITCOIN_BIN to the
folder that holds it).

    python3 pytools/tests/regtest_e2e.py            test limits, searched in Python: seconds
    python3 pytools/tests/regtest_e2e.py --real     level 64 with the solver in solver/ (build it first)
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
sys.path.insert(0, TOOLS)
import pqsb_common as C                                                          # noqa: E402

failed = 0


def say(ok, words):
    global failed
    failed += not ok
    print(f'  {"ok  " if ok else "FAIL"} {words}')


def tool(d, name, *args, ok=True):
    r = subprocess.run([sys.executable, os.path.join(TOOLS, name), *args], cwd=d, capture_output=True, text=True)
    if ok and r.returncode: raise SystemExit(f'{name} {" ".join(args)} failed:\n{r.stdout}{r.stderr}')
    return r.stdout + r.stderr


def fund(node, d, addr, btc):
    txid = node.call('sendtoaddress', addr, btc)
    raw = node.call('gettransaction', txid)['hex']
    node.call('generatetoaddress', 1, node.addr)
    with open(os.path.join(d, 'fund.hex'), 'w') as f: f.write(raw)
    return raw


def relay_and_mine(node, raw, what):
    r = node.call('testmempoolaccept', [raw])[0]
    say(r['allowed'], f'{what}: mempool under default relay rules: {C.check.verdict(r)}')
    if not r['allowed']: return None
    txid = node.call('sendrawtransaction', raw)
    node.call('generatetoaddress', 1, node.addr)
    say(node.call('getrawtransaction', txid, True, node.call('getbestblockhash'))['confirmations'] == 1, f'{what}: mined')
    return txid


def password_locks(node, d):
    print('pwlock.py')
    with open(os.path.join(d, 'pw.txt'), 'w') as f: f.write('a long passphrase, for this test only\n')
    for kind in ('sig', 'bare'):
        tool(d, 'pwlock.py', 'new', f'{kind}.json', '--network', 'regtest', '--type', kind, '--password-file', 'pw.txt')
        with open(os.path.join(d, f'{kind}.json')) as f: lk = json.load(f)
        fund(node, d, lk['address'], 0.001)
        extra = ('--op-return-text', 'signed by the lock') if kind == 'sig' else ()
        tool(d, 'pwlock.py', 'spend', f'{kind}.json', '--funding', 'fund.hex', '--to', node.call('getnewaddress'),
             '--fee-rate', '2', '--password-file', 'pw.txt', '--out', f'{kind}.spend.hex', *extra)
        with open(os.path.join(d, f'{kind}.spend.hex')) as f: raw = f.read().strip()
        tx = C.parse_tx(bytes.fromhex(raw))
        thief = C.Tx(2, 0); thief.inputs = tx.inputs; thief.outputs = [(tx.outputs[0][0] - 100, node.spk(node.call('getnewaddress')))]
        r = node.call('testmempoolaccept', [thief.serialize().hex()])[0]
        say(r['allowed'] == (kind == 'bare'), f'{kind} lock: the same witness on a thief\'s outputs is '
                                              f'{C.check.verdict(r)}' + (' (the front-running risk)' if kind == 'bare' else ''))
        relay_and_mine(node, raw, f'{kind} lock spend')


def attest(node, d, lv):
    print('pqsb_attest.py')
    tool(d, 'pqsb_attest.py', 'new', 'v1.json', '--network', 'regtest', *lv)
    with open(os.path.join(d, 'v1.json')) as f: addr = C.p2wsh_address('regtest', bytes.fromhex(json.load(f)['script']))
    fund(node, d, addr, 0.002)
    search = ('--python',) if '--test-limits' in lv else ()
    out = tool(d, 'pqsb_attest.py', 'attest', 'v1.json', '--funding', 'fund.hex', '--to', f'{node.call("getnewaddress")}:40000',
               '--change-vault', 'v2.json', '--next-vault', '--chain', '--fee-rate', '2', *search)
    print('   ', next(line for line in out.splitlines() if line.startswith('model:')))
    with open(os.path.join(d, 'v1.spend.hex')) as f: raw = f.read().strip()
    relay_and_mine(node, raw, 'attestation with a payment and a change vault')
    out = tool(d, 'pqsb_attest.py', 'verify', 'v1.spend.hex', '--funding', 'fund.hex', '--expect-vault', addr)
    say('every check that ran passed' in out, 'verify: ' + out.strip().splitlines()[-1])
    out = tool(d, 'pqsb_attest.py', 'attest', 'v2.json', '--funding', 'v1.spend.hex', '--to', node.call('getnewaddress'),
               '--text', 'the second link of the chain', '--fee-rate', '2', *search)
    with open(os.path.join(d, 'v2.spend.hex')) as f: raw = f.read().strip()
    relay_and_mine(node, raw, 'attestation from the change vault')


def multisig(node, d, lv):
    print('pqsb_multisig.py')
    for who in ('alice', 'bob'): tool(d, 'pqsb_multisig.py', 'keygen', f'{who}.json', '--network', 'regtest')
    out = tool(d, 'pqsb_multisig.py', 'new', 'ms.json', '--network', 'regtest', '--cosigner', 'alice.json', '--cosigner', 'bob.json',
               '--threshold', '2', '--holder-key', '--draws', '0', *lv)
    print('   ', out.splitlines()[0])
    with open(os.path.join(d, 'ms.cosign.json')) as f: info = json.load(f)
    fund(node, d, info['address'], 0.003)
    search = ('--python',) if '--test-limits' in lv else ()
    tool(d, 'pqsb_multisig.py', 'prepare', 'ms.json', '--funding', 'fund.hex', '--to', f'{node.call("getnewaddress")}:100000',
         '--to', node.call('getnewaddress'), '--text', 'two of three', '--fee-rate', '2', *search)
    tool(d, 'pqsb_multisig.py', 'cosign', 'ms.request.json', '--key', 'bob.json', '--cosign-info', 'ms.cosign.json', '--yes',
         '--out', 'bob.sig.json')
    out = tool(d, 'pqsb_multisig.py', 'finalize', 'ms.json', 'ms.request.json', 'bob.sig.json')
    print('   ', next(line for line in out.splitlines() if line.startswith('model:')))
    with open(os.path.join(d, 'ms.spend.hex')) as f: raw = f.read().strip()
    relay_and_mine(node, raw, '2-of-3 hybrid spend (bob and the holder\'s key)')
    out = tool(d, 'pqsb_multisig.py', 'verify', 'ms.spend.hex', '--funding', 'fund.hex', '--network', 'regtest')
    say('keys [1, 2] of 3 signed' in out, 'verify names the co-signers: ' + out.strip().splitlines()[-1])


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--real', action='store_true', help='level 64 with the solver, in place of test limits in Python')
    a = p.parse_args()
    lv = ('--level', '64') if a.real else ('--test-limits',)
    node = C.check.Node()
    try:
        print('node:', node.call('getnetworkinfo')['subversion'])
        with tempfile.TemporaryDirectory() as d:
            password_locks(node, d)
            attest(node, d, lv)
            multisig(node, d, lv)
    finally:
        node.stop()
    print(f'\n{failed} failed')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
