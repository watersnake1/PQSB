"""A model of the script for both locks, for the opcodes they use, with Bitcoin's consensus limits.

It is a second check beside Bitcoin Core's consensus library (verifier/), not a replacement: it reports where a
spend stops, which the library does not.

legacy=True: digests by the legacy rule, with FindAndDelete of every signature checked. legacy=False: BIP 143, for
a P2WSH witness script, which also asks for exactly one true item at the end.
"""
import hashlib

from . import ecc
from .script import (OP_RIPEMD160, OP_SHA1, OP_SHA256, OP_DEPTH, OP_DROP, OP_2DROP, OP_2DUP, OP_2SWAP, OP_3DUP, OP_ROT, OP_TUCK, OP_DUP, OP_OVER, OP_PICK, OP_ROLL, OP_SWAP, OP_SIZE, OP_EQUALVERIFY, OP_ADD,
                     OP_MIN, OP_HASH160, OP_CODESEPARATOR, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKMULTISIG,
                     OP_CHECKMULTISIGVERIFY,
                     MAX_OPS, MAX_SCRIPT, MAX_PUSH, MAX_STACK, parse, push_value, decode_num, encode_num, hash160,
                     find_and_delete, strip_separators)

OP_ABS, OP_SUB = 0x90, 0x94                     # of the lock with tags (p2wsh_tags.py)
OP_EQUAL = 0x87                                 # of the password locks of pytools/


class Fail(Exception):
    pass


def run(script, stack, tx, index, amount=None, legacy=True):
    """Runs `script` on `stack` (a list, bottom first) for input `index` of tx. Returns (accepted, reason, peak)."""
    stack = list(stack)
    if len(script) > MAX_SCRIPT: return False, 'script over 10,000 bytes', len(stack)
    if any(len(x) > MAX_PUSH for x in stack): return False, 'a stack item over 520 bytes', len(stack)
    at = begin = ops = 0; peak = len(stack)

    def check(sig, pub, code):
        parsed = ecc.parse_der(sig) if sig else None
        if sig and parsed is None: raise Fail('a signature not in strict DER')
        if not sig: return False
        r, s, ht = parsed
        if ht != 1: raise Fail('a type other than ALL: not modelled')
        Q = ecc.decompress(pub)
        if Q is None: return False
        z = tx.legacy_digest(index, strip_separators(code)) if legacy else tx.bip143_digest(index, code, amount)
        return ecc.verify(Q, z % ecc.N, r, min(s, ecc.N - s))

    def pop():
        if not stack: raise Fail('the stack ran out')
        return stack.pop()

    try:
        for o, item in parse(script):
            here = at; at += len(item)
            if o > 0x60:
                ops += 1
                if ops > MAX_OPS: raise Fail('over 201 operations')
            v = push_value(o, item)
            if v is not None:
                if len(v) > MAX_PUSH: raise Fail('a push over 520 bytes')
                stack.append(v)
            elif o == OP_DEPTH: stack.append(encode_num(len(stack)))
            elif o == OP_DROP: pop()
            elif o == OP_2DROP: pop(); pop()
            elif o == OP_DUP: x = pop(); stack += [x, x]
            elif o == OP_2DUP:
                if len(stack) < 2: raise Fail('the stack ran out')
                stack += stack[-2:]
            elif o == OP_3DUP:
                if len(stack) < 3: raise Fail('the stack ran out')
                stack += stack[-3:]
            elif o == OP_ROT:
                if len(stack) < 3: raise Fail('the stack ran out')
                stack.append(stack.pop(-3))
            elif o == OP_TUCK:
                if len(stack) < 2: raise Fail('the stack ran out')
                stack.insert(-2, stack[-1])
            elif o == OP_2SWAP:
                if len(stack) < 4: raise Fail('the stack ran out')
                stack[-4:] = stack[-2:] + stack[-4:-2]
            elif o == OP_OVER:
                if len(stack) < 2: raise Fail('the stack ran out')
                stack.append(stack[-2])
            elif o == OP_SWAP:
                if len(stack) < 2: raise Fail('the stack ran out')
                stack[-1], stack[-2] = stack[-2], stack[-1]
            elif o in (OP_PICK, OP_ROLL):
                n = decode_num(pop())
                if not 0 <= n < len(stack): raise Fail(f'{"OP_PICK" if o == OP_PICK else "OP_ROLL"} of {n} at byte {here}')
                stack.append(stack[-1 - n] if o == OP_PICK else stack.pop(-1 - n))
            elif o == OP_SIZE:
                if not stack: raise Fail('the stack ran out')
                stack.append(encode_num(len(stack[-1])))
            elif o == OP_EQUALVERIFY:
                if pop() != pop(): raise Fail(f'OP_EQUALVERIFY at byte {here}')
            elif o == OP_EQUAL: stack.append(b'\x01' if pop() == pop() else b'')
            elif o == OP_ADD: stack.append(encode_num(decode_num(pop()) + decode_num(pop())))
            elif o in (OP_SUB, OP_ABS):                       # arithmetic takes numbers of at most 4 bytes
                if len(stack) < (2 if o == OP_SUB else 1): raise Fail('the stack ran out')
                if any(len(x) > 4 for x in stack[(-2 if o == OP_SUB else -1):]): raise Fail(f'a number over 4 bytes at byte {here}')
                y = decode_num(pop())
                stack.append(encode_num(decode_num(pop()) - y if o == OP_SUB else abs(y)))
            elif o == OP_MIN: stack.append(encode_num(min(decode_num(pop()), decode_num(pop()))))
            elif o == OP_HASH160: stack.append(hash160(pop()))
            elif o == OP_RIPEMD160: stack.append(hashlib.new('ripemd160', pop()).digest())
            elif o == OP_SHA1: stack.append(hashlib.sha1(pop()).digest())
            elif o == OP_SHA256: stack.append(hashlib.sha256(pop()).digest())
            elif o == OP_CODESEPARATOR: begin = at
            elif o in (OP_CHECKSIG, OP_CHECKSIGVERIFY):
                pub, sig = pop(), pop()
                code = script[begin:]
                if legacy: code = find_and_delete(code, sig)
                try: ok = check(sig, pub, code)
                except Fail as f: raise Fail(f'{f}, OP_CHECKSIG at byte {here}')
                if o == OP_CHECKSIGVERIFY:
                    if not ok: raise Fail(f'OP_CHECKSIGVERIFY at byte {here}')
                else: stack.append(b'\x01' if ok else b'')
            elif o in (OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY):
                nk = decode_num(pop())
                if not 0 <= nk <= 20: raise Fail('OP_CHECKMULTISIG with a number of keys below 0 or above 20')
                ops += nk
                if ops > MAX_OPS: raise Fail('over 201 operations')
                keys = [pop() for _ in range(nk)]
                ns = decode_num(pop())
                if not 0 <= ns <= nk: raise Fail('OP_CHECKMULTISIG with a number of signatures below 0 or above the keys')
                sigs = [pop() for _ in range(ns)]
                if pop() != b'': raise Fail('the dummy item of OP_CHECKMULTISIG is not empty')
                code = script[begin:]
                if legacy:
                    for g in sigs: code = find_and_delete(code, g)
                ok = True
                while ok and sigs:
                    if check(sigs[0], keys[0], code): sigs.pop(0)
                    keys.pop(0); ok = len(sigs) <= len(keys)
                if o == OP_CHECKMULTISIG: stack.append(b'\x01' if ok else b'')
                elif not ok: raise Fail(f'OP_CHECKMULTISIGVERIFY at byte {here}')
            else:
                raise Fail(f'opcode {o:02x} not modelled')
            peak = max(peak, len(stack))
            if len(stack) > MAX_STACK: raise Fail('over 1,000 stack items')
    except Fail as f:
        return False, str(f), peak
    if not stack or decode_num(stack[-1]) == 0: return False, 'false at the end', peak
    if not legacy and len(stack) != 1: return False, 'more than one item left (witness scripts end clean)', peak
    return True, 'accepted', peak


def p2wsh_relay_rules(witness):
    """Bitcoin Core's standard limits for a P2WSH input: [] when all hold, else what fails."""
    out = []
    if len(witness[-1]) > 3600: out.append('witness script over 3,600 bytes')
    if len(witness) - 1 > 100: out.append('over 100 witness items')
    if any(len(x) > 80 for x in witness[:-1]): out.append('a witness item over 80 bytes')
    return out
