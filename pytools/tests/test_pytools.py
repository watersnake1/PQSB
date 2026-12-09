"""Tests of pwlock.py, pqsb_attest.py and pqsb_multisig.py, through their command lines, on synthetic funding
transactions: no node needed. Spends are checked by the script model and, where verifier/ is built, by Bitcoin Core's
consensus library. python3 pytools/tests/test_pytools.py"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
sys.path.insert(0, TOOLS)
import pqsb_common as C                                                          # noqa: E402
import pqsb_multisig as M                                                        # noqa: E402

TO = 'bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080'
TO2 = 'bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry'
HAVE_VERIFIER = os.path.exists(C.check.VERIFIER)


def fund(addr, sats):
    """A funding transaction (never broadcast) paying addr, beside an unrelated output."""
    t = C.Tx(2, 0)
    t.inputs.append(C.Input(os.urandom(32).hex(), 0, witness=[b'\x01']))
    t.outputs = [(5000, b'\x00\x14' + bytes(20)), (sats, C.script_of_address(addr, 'regtest'))]
    return t.serialize().hex()


class Tool(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def p(self, name):
        return os.path.join(self.d, name)

    def run_tool(self, tool, *args, ok=True, stdin=None):
        r = subprocess.run([sys.executable, os.path.join(TOOLS, tool), *args], cwd=self.d, capture_output=True, text=True,
                           input=stdin)
        if ok and r.returncode: self.fail(f'{tool} {" ".join(args)} failed:\n{r.stdout}\n{r.stderr}')
        if not ok and not r.returncode: self.fail(f'{tool} {" ".join(args)} was not refused:\n{r.stdout}\n{r.stderr}')
        return r.stdout + r.stderr

    def j(self, name):
        with open(self.p(name)) as f: return json.load(f)

    def text(self, name):
        with open(self.p(name)) as f: return f.read().strip()

    def write(self, name, text):
        with open(self.p(name), 'w') as f: f.write(text)
        return self.p(name)

    def consensus(self, spend_hex, script, amount):
        """The model and, where built, the consensus library on input 0."""
        tx = C.parse_tx(bytes.fromhex(spend_hex))
        good, why, _ = C.model.run(script, tx.inputs[0].witness[:-1], tx, 0, amount, legacy=False)
        c = C.check.consensus_output(spend_hex, C.p2wsh_spk(script), amount)
        return good, c, why


class PasswordLock(Tool):
    def make(self, kind, pw=b'correct horse battery staple'):
        pwf = self.write('pw.txt', pw.decode() + '\n')
        self.run_tool('pwlock.py', 'new', 'l.json', '--network', 'regtest', '--type', kind, '--password-file', pwf)
        d = self.j('l.json')
        self.write('fund.hex', fund(d['address'], 100_000))
        return d, pwf

    def spend(self, pwf, *extra, ok=True):
        return self.run_tool('pwlock.py', 'spend', 'l.json', '--funding', 'fund.hex', '--to', TO, '--fee-rate', '2',
                             '--password-file', pwf, '--out', 's.hex', *extra, ok=ok)

    def test_signed_lock_spends_and_signs_its_outputs(self):
        d, pwf = self.make('sig')
        self.assertEqual(oct(os.stat(self.p('l.json')).st_mode & 0o777), '0o600')
        out = self.spend(pwf, '--op-return-text', 'hello')
        self.assertIn('model: accepted', out)
        raw = self.text('s.hex')
        script = bytes.fromhex(d['script'])
        self.assertEqual(self.consensus(raw, script, 100_000)[:2], (True, True if HAVE_VERIFIER else None))
        tx = C.parse_tx(bytes.fromhex(raw))
        self.assertEqual(C.op_return_data(tx.outputs[1][1]), b'hello')
        tx.outputs[0] = (tx.outputs[0][0], C.script_of_address(TO2, 'regtest'))      # a thief's output, same witness
        good, c, why = self.consensus(tx.serialize().hex(), script, 100_000)
        self.assertFalse(good)
        if HAVE_VERIFIER: self.assertFalse(c)

    def test_bare_lock_can_be_front_run(self):
        d, pwf = self.make('bare')
        self.spend(pwf)
        tx = C.parse_tx(bytes.fromhex(self.text('s.hex')))
        tx.outputs[0] = (tx.outputs[0][0], C.script_of_address(TO2, 'regtest'))
        good, c, _ = self.consensus(tx.serialize().hex(), bytes.fromhex(d['script']), 100_000)
        self.assertTrue(good)                                      # nothing signs the outputs: the risk the docs name
        if HAVE_VERIFIER: self.assertTrue(c)

    def test_wrong_and_long_passwords_are_refused(self):
        _, _ = self.make('sig')
        out = self.spend(self.write('bad.txt', 'nope\n'), ok=False)
        self.assertIn('wrong password', out)
        long_pw = self.write('long.txt', 'x' * 81)
        out = self.run_tool('pwlock.py', 'new', 'l2.json', '--network', 'regtest', '--password-file', long_pw, ok=False)
        self.assertIn('at most 80', out)

    def test_a_second_spend_warns_that_the_password_is_public(self):
        _, pwf = self.make('sig')
        self.spend(pwf)
        os.unlink(self.p('s.hex'))
        self.assertIn('password is public', self.spend(pwf))

    def test_random_secret_and_show(self):
        self.run_tool('pwlock.py', 'new', 'r.json', '--network', 'regtest', '--type', 'bare', '--random')
        d = self.j('r.json')
        self.assertEqual(len(bytes.fromhex(d['password_hex'])), 32)
        self.assertIn('OP_SHA256', self.run_tool('pwlock.py', 'show', 'r.json'))


class Attest(Tool):
    def vault(self, name='v.json', sats=200_000):
        self.run_tool('pqsb_attest.py', 'new', name, '--network', 'regtest', '--test-limits')
        d = self.j(name)
        addr = C.p2wsh_address('regtest', bytes.fromhex(d['script']))
        self.write('fund.hex', fund(addr, sats))
        return d, addr

    def attest(self, *extra, ok=True, lock='v.json', funding='fund.hex'):
        return self.run_tool('pqsb_attest.py', 'attest', lock, '--funding', funding, '--python', *extra, ok=ok)

    def test_envelope(self):
        data = C.envelope(2, bytes(32), chain=True)
        self.assertEqual(data[:7], b'PQAT\x01\x02\x01')
        self.assertEqual(C.open_envelope(data), (2, 1, bytes(32)))
        self.assertEqual(len(C.op_return_script(C.envelope(5, bytes(73)))), 83)
        with self.assertRaises(SystemExit): C.envelope(5, bytes(74))
        self.assertIsNone(C.open_envelope(b'PQAT\x02\x01\x00'))
        out = self.run_tool('pqsb_attest.py', 'encode', '--text', 'hi')
        self.assertIn('6a09505141540101006869', out)

    def test_attest_with_payment_change_and_chain(self):
        _, addr = self.vault()
        out = self.attest('--to', f'{TO}:50000', '--change-vault', 'v2.json', '--next-vault', '--chain', '--fee-rate', '2')
        self.assertIn('model: accepted', out)
        spend = self.text('v.spend.hex')
        rec = self.j('v.attest.json')
        tx = C.parse_tx(bytes.fromhex(spend))
        self.assertEqual(rec['txid'], tx.txid())
        self.assertEqual([v for v, _ in tx.outputs][0], 50_000)
        self.assertEqual(tx.outputs[2][1], C.op_return_script(bytes.fromhex(rec['payload'])))
        self.assertEqual(C.open_envelope(bytes.fromhex(rec['payload'])), (3, 1, b'\x01'))
        child = self.j('v2.json')
        self.assertEqual(tx.outputs[1][1], C.p2wsh_spk(bytes.fromhex(child['script'])))
        self.assertEqual((child['change_of'], child['funded_by']), (addr, f'{tx.txid()}:1'))
        out = self.run_tool('pqsb_attest.py', 'verify', 'v.spend.hex', '--funding', 'fund.hex', '--expect-vault', addr)
        self.assertIn('RESULT: every check that ran passed', out)
        self.assertIn(f'next vault: output 1, {rec["change_vault"]["address"]}', out)
        out = self.attest('--to', TO, '--text', 'again', '--fee', '3000', ok=False)               # a vault signs once
        self.assertIn('already has a spend', out)
        out = self.attest('--change-vault', 'v3.json', '--text', 'second', '--fee-rate', '1', lock='v2.json',
                          funding='v.spend.hex')                                                  # the chain goes on
        self.assertIn('model: accepted', out)

    def test_forged_payload_fails_verify(self):
        _, addr = self.vault()
        self.attest('--to', TO, '--text', 'real', '--fee-rate', '2')
        tx = C.parse_tx(bytes.fromhex(self.text('v.spend.hex')))
        tx.outputs[1] = (0, C.op_return_script(C.envelope(1, b'forged')))
        self.write('forged.hex', tx.serialize().hex())
        out = self.run_tool('pqsb_attest.py', 'verify', 'forged.hex', '--funding', 'fund.hex', ok=False)
        self.assertIn('FAIL', out)

    def test_change_vault_reused_after_a_failed_run_and_small_change_refused(self):
        self.vault(sats=3_000)
        out = self.attest('--change-vault', 'v2.json', '--text', 'x', '--fee', '1600', ok=False)
        self.assertIn("change vault's own spend", out)
        first = self.j('v2.json')['script']
        self.assertFalse(os.path.exists(self.p('v.spend.hex')))
        out = self.attest('--change-vault', 'v2.json', '--text', 'x', '--fee', '1600', '--small-change')
        self.assertIn('an earlier run made', out)
        self.assertEqual(self.j('v2.json')['script'], first)

    def test_refusals(self):
        self.vault()
        self.assertIn('nothing to pay', self.attest('--text', 'x', '--fee', '2000', ok=False))
        self.assertIn('under 1 sat/vB', self.attest('--to', TO, '--text', 'x', '--fee', '100', ok=False))
        self.assertIn('--change-vault', self.attest('--to', TO, '--text', 'x', '--chain', '--fee', '2000', ok=False))
        own = self.j('v.json')
        self.assertIn('spent once', self.attest('--to', C.p2wsh_address('regtest', bytes.fromhex(own['script'])), '--text', 'x',
                                                '--fee', '2000', ok=False))


class Multisig(Tool):
    def test_layout_keeps_201_operations(self):
        self.assertEqual(M.layout(80, 3, 2)[1], 107)
        self.assertEqual(M.layout(80, 1, 1)[1], 111)
        self.assertEqual(M.layout(77, 3, 2)[1], 76)
        for lv in (64, 77, 95):
            lim, n, sched, sizes, cap = M.layout(lv, 5, 3)
            lock = M.HybridLock.generate(lim, n, sched, sizes, cap, [C.ecc.compress(C.ecc.mul(i + 2)) for i in range(5)], 3)
            self.assertLessEqual(lock.ops(), 201)
            self.assertEqual(lock.forgery_bound(), C.p2wsh_tags.TagLock.level(lv).forgery_bound())

    def setup_lock(self, *extra):
        for who in ('alice', 'bob', 'carol'):
            self.run_tool('pqsb_multisig.py', 'keygen', f'{who}.json', '--network', 'regtest')
        self.run_tool('pqsb_multisig.py', 'new', 'ms.json', '--network', 'regtest', '--cosigner', 'alice.json', '--cosigner',
                      'bob.json', '--threshold', '2', '--test-limits', '--draws', '0', *extra)
        info = self.j('ms.cosign.json')
        self.write('fund.hex', fund(info['address'], 300_000))
        return info

    def prepare(self, *extra, ok=True):
        return self.run_tool('pqsb_multisig.py', 'prepare', 'ms.json', '--funding', 'fund.hex', '--to', f'{TO}:100000', '--to', TO2,
                             '--fee-rate', '2', '--python', *extra, ok=ok)

    def cosign(self, who, *extra, ok=True):
        return self.run_tool('pqsb_multisig.py', 'cosign', 'ms.request.json', '--key', f'{who}.json', '--yes',
                             '--out', f'{who}.sig.json', *extra, ok=ok)

    def test_two_of_three_with_the_holder_key(self):
        self.setup_lock('--holder-key')
        out = self.prepare('--text', 'the vault and its co-signers say hi')
        self.assertIn('the PQSB part passes the model', out)
        self.assertIn('a request is out', self.prepare(ok=False))
        self.cosign('alice', '--cosign-info', 'ms.cosign.json')
        out = self.run_tool('pqsb_multisig.py', 'finalize', 'ms.json', 'ms.request.json', 'alice.sig.json')
        self.assertIn('model: accepted', out)
        self.assertIn('signed by keys [0, 2]', out)
        out = self.run_tool('pqsb_multisig.py', 'verify', 'ms.spend.hex', '--funding', 'fund.hex', '--network', 'regtest')
        self.assertIn('RESULT: every check that ran passed', out)
        self.assertIn('keys [0, 2] of 3 signed', out)
        out = self.run_tool('pqsb_multisig.py', 'finalize', 'ms.json', 'ms.request.json', 'alice.sig.json', ok=False)
        self.assertIn('already has a spend', out)

    def test_co_signers_alone(self):
        self.setup_lock()
        self.prepare()
        self.cosign('bob')
        out = self.run_tool('pqsb_multisig.py', 'finalize', 'ms.json', 'ms.request.json', 'bob.sig.json', ok=False)
        self.assertIn('needs 2', out)
        self.assertIn('not one of the lock', self.cosign('carol', ok=False))
        self.cosign('alice')
        self.run_tool('pqsb_multisig.py', 'finalize', 'ms.json', 'ms.request.json', 'bob.sig.json', 'alice.sig.json')
        raw = self.text('ms.spend.hex')
        script = bytes.fromhex(self.j('ms.cosign.json')['witness_script'])
        good, c, _ = self.consensus(raw, script, 300_000)
        self.assertTrue(good)
        if HAVE_VERIFIER: self.assertTrue(c)
        tx = C.parse_tx(bytes.fromhex(raw))
        tx.outputs[0] = (tx.outputs[0][0] - 1, tx.outputs[0][1])
        self.assertFalse(self.consensus(tx.serialize().hex(), script, 300_000)[0])

    def test_policy_and_stale_signatures(self):
        self.setup_lock()
        self.prepare()
        pol = self.write('policy.json', json.dumps(dict(allowed_addresses=[TO], max_fee=10_000)))
        self.assertIn('not an allowed address', self.cosign('alice', '--policy', pol, ok=False))
        pol = self.write('policy2.json', json.dumps(dict(max_fee=100)))
        self.assertIn('a fee of', self.cosign('alice', '--policy', pol, ok=False))
        self.cosign('alice')
        self.cosign('bob')
        self.prepare('--discard-pending', '--text', 'another spend')            # a new request: the old signatures are for another spend
        out = self.run_tool('pqsb_multisig.py', 'finalize', 'ms.json', 'ms.request.json', 'alice.sig.json', 'bob.sig.json', ok=False)
        self.assertIn('not this spend', out)

    def test_bad_signature_refused(self):
        self.setup_lock()
        self.prepare()
        self.cosign('alice')
        s = self.j('alice.sig.json')
        sig = bytearray(bytes.fromhex(s['signature'])); sig[10] ^= 1
        s['signature'] = sig.hex()
        self.write('bad.sig.json', json.dumps(s))
        out = self.run_tool('pqsb_multisig.py', 'finalize', 'ms.json', 'ms.request.json', 'bad.sig.json', ok=False)
        self.assertIn('does not verify', out)


class Model(unittest.TestCase):
    def test_op_equal_and_checkmultisig(self):
        t = C.Tx(2, 0); t.inputs.append(C.Input('00' * 32, 0)); t.outputs = [(1, b'\x51')]
        self.assertTrue(C.model.run(b'\x01\x07\x87', [b'\x07'], t, 0, 1, legacy=False)[0])
        self.assertEqual(C.model.run(b'\x01\x07\x87', [b'\x08'], t, 0, 1, legacy=False)[1], 'false at the end')
        keys = [C.ecc.mul(k) for k in (5, 6)]
        script = b'\x51' + b''.join(C.push(C.ecc.compress(p)) for p in keys) + b'\x52\xae'
        z = t.bip143_digest(0, script, 1000)
        sig = C.ecc.der(*C.ecc.sign(6, z))
        self.assertTrue(C.model.run(script, [b'', sig], t, 0, 1000, legacy=False)[0])
        self.assertFalse(C.model.run(script, [b'\x01', sig], t, 0, 1000, legacy=False)[0])         # NULLDUMMY


if __name__ == '__main__':
    unittest.main()
