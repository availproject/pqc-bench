# fmt: off
# ruff: noqa
# zkDSL, not Python: a formatter must not touch this file, since zkDSL has no line continuation (a
# `match(...)` call must sit on one line), and Python lint rules do not apply to it.

# The GRANDPA justification program: zkDSL, not runnable Python (see leanVM
# crates/zkdsl_compiler/zkDSL.md). It proves that more than two thirds of a committed
# set of AUTHORITY_COUNT equally weighted leanXMSS authorities signed one GRANDPA
# precommit:
#
# - the public input is keccak256(set_root ‖ payload), 32 bytes as two cells, where
#   set_root = keccak256(pk_0 ‖ … ‖ pk_{N-1}) and payload is the 53-byte localized
#   payload (Message::Precommit(precommit), round, set_id).encode();
# - the message every signer signs is keccak256(payload), hashed once here;
# - SIGNER_COUNT signers, at strictly increasing authority indices below
#   AUTHORITY_COUNT, each have a valid leanXMSS signature on that message under the key
#   at their index.
#
# SIGNER_COUNT > 2 * AUTHORITY_COUNT / 3 is checked by the host before it compiles a
# shape, so a program of a shape is a program of a supermajority.
#
# Every *_PLACEHOLDER is filled by the host (lean-xmss-leanvm-host, grandpa_program.rs).
from snark_lib import *

# ------------------------------------------------------------------ the shape
AUTHORITY_COUNT = AUTHORITY_COUNT_PLACEHOLDER
SIGNER_COUNT = SIGNER_COUNT_PLACEHOLDER
# A signer entry, as verify_lean_xmss reads it: the key's Merkle root and public
# parameter, then the two cells of the message.
ENTRY_CELLS = 4
PAYLOAD_BYTES = 53
STATEMENT_BYTES = 32 + PAYLOAD_BYTES

# ======================================================================================
# Copied from leanVM guests/lean_ethereum.py at commit
# 7ae421fbc928e4e561daef4afee31d809a3e180d: the WOTS+C and leanXMSS constants and the
# leanXMSS verifier (`verify_lean_xmss` and the helpers it calls), with the leanSPHINCS
# branches removed. Re-copy from there when the leanVM pin moves.
# ======================================================================================

# --------------------------------------------------------- WOTS+C (host-supplied)
W = W_PLACEHOLDER
CHAIN_LENGTH = 2 ** W
CHAIN_STEPS = CHAIN_LENGTH - 1
# The digit sum of group k, at k.
DIGIT_SUMS = DIGIT_SUMS_PLACEHOLDER

# ----------------------------------------------------- leanXMSS (host-supplied)
# One tree of height LX_HEIGHT over keys of LX_V chains, one per digit of the digest,
# which is a codeword when they sum to LX_TARGET_SUM. An address is a cell whose low
# lane is lo:32 | hi:24 | type:5 | step:3, TW_* holding the type.
TW_CHAIN = TW_CHAIN_PLACEHOLDER
TW_LEAF = TW_LEAF_PLACEHOLDER
TW_NODE = TW_NODE_PLACEHOLDER
TW_MSG = TW_MSG_PLACEHOLDER
HI_MUL = 2 ** 32
STEP_MUL = 2 ** 61
LX_V = LX_V_PLACEHOLDER
LX_TARGET_SUM = LX_TARGET_SUM_PLACEHOLDER
LX_HEIGHT = LX_HEIGHT_PLACEHOLDER
# The path is dispatched LX_WINDOW index bits at a time (`lx_window`).
LX_WINDOW = LX_WINDOW_PLACEHOLDER
LX_WINDOWS = LX_HEIGHT // LX_WINDOW
LX_WINDOW_ARMS = 2 ** LX_WINDOW
# The codeword's digits are dispatched LX_DIGIT_GROUP at a time.
LX_DIGIT_GROUP = LX_DIGIT_GROUP_PLACEHOLDER
LX_DIGIT_GROUPS = CHAIN_LENGTH ** LX_DIGIT_GROUP
LX_DIGIT_DISPATCHES = LX_V // LX_DIGIT_GROUP


@inline
def chain_tip(walks, i: Const):
    # Chain i's tip, in the last of its CHAIN_STEPS slots of `walks`.
    tip = walks[(i + 1) * CHAIN_STEPS - 1]
    return tip


@inline
def walk(at, pp, walks, i: Const, k: Const, lx: Const):
    # Walk chain i from position k to its end, the step leaving position s landing in
    # chain i's slot s of `walks`, so the tip is chain_tip(walks, i) whatever k is. A
    # leanXMSS step's address carries only s, at[s] computed once per key, i riding
    # after the value. (The leanSPHINCS arm of the original is removed; `lx` is kept so
    # the copied call sites are unchanged.)
    if const(k == CHAIN_STEPS):
        hint_witness(walks[(i + 1) * CHAIN_STEPS - 1:(i + 1) * CHAIN_STEPS], "chain_starts")
    else:
        value = hint_witness("chain_starts")
        for s in unroll(k, CHAIN_STEPS):
            o = CHAIN_STEPS * i + s
            keccak([pp, at[s]], [value, const(i)], walks[o:o + 1])
            value = walks[o]
    return


@inline
def walk_group(at, pp, walks, first: Const, n: Const, k: Const, lx: Const, powers, product, encoded):
    # The n chains from `first` on, at the digits of k, one dispatch for
    # all of them. Folds the digits' sum into `product`, in the exponent (`powers[s]` is
    # GEN ** s), and the digits into `encoded`, where the encoding digest holds them:
    # leanXMSS's low first. (The leanSPHINCS arm of the original is removed.)
    for r in unroll(0, n):
        walk(at, pp, walks, first + r, (k // CHAIN_LENGTH ** r) % CHAIN_LENGTH, lx)
    digits = const(k * CHAIN_LENGTH ** first)
    return product * powers[DIGIT_SUMS[k]], encoded + digits


@inline
def leaf_word(p0, p1, walks, j: Const):
    # Word j of a one-time leaf's input: the prefix (p0, p1), then the chain tips.
    w = p0
    if const(j == 1):
        w = p1
    if const(j != 0):
        if const(j != 1):
            w = chain_tip(walks, j - 2)
    return w


@inline
def wots_leaf(p0, p1, walks, n: Const, leaf):
    # The hash of the prefix (p0, p1) and the n chain tips, each read where its walk left it.
    keccak_cells([leaf_word(p0, p1, walks, j) for j in unroll(0, n + 2)], leaf)
    return


@inline
def lx_levels(cur, pp, powers, his, out, w: Const, k: Const):
    # The LX_WINDOW path levels from LX_WINDOW * w, whose index bits are k's, from `cur`
    # into out. A node's order against its hinted sibling is k's bit, and a parent's
    # address holds `leaf_index >> (level + 1)`: his[w + 1] shifted up by what is left of
    # the window, k's higher bits added. Nothing is above the top window.
    for r in unroll(0, LX_WINDOW):
        tag = const(TW_NODE + (LX_WINDOW * w + r + 1) * HI_MUL + k // 2 ** (r + 1))
        if const(w + 1 == LX_WINDOWS):
            at = tag
        elif const(r + 1 == LX_WINDOW):
            at = his[w + 1] + tag
        else:
            at = his[w + 1] * powers[LX_WINDOW - 1 - r] + tag
        if const(r + 1 == LX_WINDOW):
            parent = out
        else:
            parent = StackBuf(1)
        sibling = hint_witness("lx_path")
        if const((k // 2 ** r) % 2 == 0):
            keccak([pp, at], [cur, sibling], parent)
        else:
            keccak([pp, at], [sibling, cur], parent)
        cur = parent[0]
    return


@inline
def lx_window(cur, pp, powers, his, out, w: Const, k: Const):
    # Window w of the path (`lx_levels`). Returns his[w] as his[w + 1] and k spell it,
    # which the dispatch writes where the hinted his[w] already is: so the index the
    # signature's addresses use is the one its path takes.
    lx_levels(cur, pp, powers, his, out, w, k)
    return his[w + 1] * powers[LX_WINDOW] + const(k)


@inline
def lx_top_window(cur, pp, powers, his, out, w: Const, k: Const):
    # The top window, nothing above it: his[w] is k alone.
    lx_levels(cur, pp, powers, his, out, w, k)
    return const(k)


@inline
def verify_lean_xmss(signer):
    # `signer` is one 4-cell entry of the leanXMSS coverage table: the pubkey's
    # merkle root and public parameter, then the message that pubkey signed.
    pp = signer[GEN]

    # The leaf index rides the signature, so every address is derived here from it. It
    # is advice: his[v] is `leaf_index >> (LX_WINDOW * v)`, a field's value, and each window
    # of LX_WINDOW bits is hinted again in the exponent, range checked and dispatched on
    # by the path (`lx_window`). Each arm pins his[w] to his[w + 1] and its own bits, and
    # the top one has nothing above it, so his[0] is the index the windows spell. Any
    # index is one some signature may carry; the digest and the root this signature
    # must reach bind it.
    his = StackBuf(LX_WINDOWS)
    hint_witness(his, "lx_index")
    windows = StackBuf(LX_WINDOWS)
    hint_witness(windows, "lx_windows")
    powers = StackBuf(LX_DIGIT_GROUP * CHAIN_STEPS + 1)
    for s in unroll(0, LX_DIGIT_GROUP * CHAIN_STEPS + 1):
        powers[s] = GEN ** s
    idx = his[0]
    # D = Th(P, A, M | R), one block of 80 bytes.
    rho = hint_witness("randomizer")
    digest = StackBuf(1)
    keccak([pp, idx + TW_MSG], [signer[GEN ** 2], signer[GEN ** 3]], digest, tail=[rho, 0, 0, 0], len=80)

    # The codeword: LX_DIGIT_GROUP digits at a time, hinted in the exponent, range
    # checked and dispatched once, the arm walking every chain's remaining steps
    # and folding its digits in: their sums into a product that must be the
    # target sum, and the digits, each where the digest holds it, into D.
    steps = StackBuf(CHAIN_STEPS)
    for st in unroll(0, CHAIN_STEPS):
        steps[st] = idx + const(TW_CHAIN + st * STEP_MUL)
    walks = StackBuf(LX_V * CHAIN_STEPS)
    digit_product = 1
    encoded = 0
    groups = StackBuf(LX_DIGIT_DISPATCHES)
    hint_witness(groups, "lx_digits")
    for p in unroll(0, LX_DIGIT_DISPATCHES):
        assert log(groups[p]) < LX_DIGIT_GROUPS
    # Back to back, each arm entering the next dispatch.
    for p in unroll(0, LX_DIGIT_DISPATCHES):
        digit_product, encoded = match(log(groups[p]), range(0, LX_DIGIT_GROUPS), lambda k: walk_group(steps, pp, walks, LX_DIGIT_GROUP * p, LX_DIGIT_GROUP, k, 1, powers, digit_product, encoded))
    digest[0] = encoded  # the digits, stored where D already is
    assert digit_product == GEN ** LX_TARGET_SUM

    # The one-time leaf, then the path to the root, a window at a time.
    leaf = StackBuf(1)
    wots_leaf(pp, idx + TW_LEAF, walks, LX_V, leaf)
    cur = leaf[0]
    for w in unroll(0, LX_WINDOWS):
        out = StackBuf(1)
        assert log(windows[w]) < LX_WINDOW_ARMS
        if const(w + 1 == LX_WINDOWS):
            his[w] = match(log(windows[w]), range(0, LX_WINDOW_ARMS), lambda k: lx_top_window(cur, pp, powers, his, out, w, k))
        else:
            his[w] = match(log(windows[w]), range(0, LX_WINDOW_ARMS), lambda k: lx_window(cur, pp, powers, his, out, w, k))
        cur = out[0]
    assert cur == signer[1]
    return




# ============================================================ end of the leanVM copy


def main():
    # ---- the authority set ----
    # Entry i of `entries` is authority i's key, then the message, ENTRY_CELLS cells.
    # The keys are hinted, then hashed in authority order into the set root, which the
    # public input binds: so the key at every index is the committed one.
    entries = HeapBuf(ENTRY_CELLS * AUTHORITY_COUNT)
    for a in mul_range(1, GEN ** AUTHORITY_COUNT):
        entry = entries * (a ** ENTRY_CELLS)
        hint_witness(entry[0:2], "authorities")
    set_root = StackBuf(2)
    keccak_cells([entries[GEN ** (ENTRY_CELLS * (c // 2) + c % 2)] for c in unroll(0, 2 * AUTHORITY_COUNT)], set_root)

    # ---- the precommit ----
    # The 53 payload bytes, zero-padded to four cells. Bytes 53..64 are not checked
    # here: they enter both hashes below as given, so any nonzero one changes the
    # statement digest, which then matches the verifier's (computed over the zero
    # padding) only through a Keccak collision.
    payload = StackBuf(4)
    hint_witness(payload, "payload")
    message = StackBuf(2)
    keccak_cells(payload, message, len=PAYLOAD_BYTES)
    statement = StackBuf(2)
    keccak_cells([set_root[0], set_root[1], payload[0], payload[1], payload[2], payload[3]], statement, len=STATEMENT_BYTES)
    p = GEN ** 0
    p[1] = statement[0]
    p[GEN] = statement[1]

    # Every entry carries the message, which verify_lean_xmss reads from it.
    for a in mul_range(1, GEN ** AUTHORITY_COUNT):
        entry = entries * (a ** ENTRY_CELLS)
        entry[GEN ** 2] = message[0]
        entry[GEN ** 3] = message[1]

    # ---- the signers ----
    # indices[j] = g^{i_j}, the authority index of signer j. The first is below
    # AUTHORITY_COUNT, each next one is the one before times g^{1 + gap}, the gap below
    # AUTHORITY_COUNT, and the last is below AUTHORITY_COUNT: so the indices strictly
    # increase, which counts no authority twice, and every one names an entry. No
    # exponent wraps: each is below SIGNER_COUNT * AUTHORITY_COUNT, far below 2^64 - 1.
    indices = HeapBuf(SIGNER_COUNT)
    first = hint_witness("signer_first")
    assert log(first) < AUTHORITY_COUNT
    indices[1] = first
    for j in mul_range(GEN, GEN ** SIGNER_COUNT):
        gap = hint_witness("signer_gaps")
        assert log(gap) < AUTHORITY_COUNT
        indices[j] = indices[j / GEN] * GEN * gap
    assert log(indices[GEN ** (SIGNER_COUNT - 1)]) < AUTHORITY_COUNT

    for j in mul_range(1, GEN ** SIGNER_COUNT):
        verify_lean_xmss(entries * (indices[j] ** ENTRY_CELLS))
    return
