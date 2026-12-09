# fmt: off
# ruff: noqa
# zkDSL, not Python: a formatter must not touch this file, since zkDSL has no line continuation (a
# `match(...)` call must sit on one line), and Python lint rules do not apply to it.

# The GRANDPA justification program: zkDSL, not runnable Python (see leanVM
# crates/zkdsl_compiler/zkDSL.md). It proves that more than two thirds of a committed
# set of AUTHORITY_COUNT equally weighted leanXMSS authorities voted for one GRANDPA
# commit target or its descendants:
#
# - the public input is keccak256(set_root ‖ payload), 32 bytes as two cells, where
#   set_root = keccak256(pk_0 ‖ … ‖ pk_{N-1}) and payload is the commit's 53-byte
#   localized payload (Message::Precommit(target_hash, target_number), round, set_id).encode();
# - SIGNER_COUNT signers, at strictly increasing authority indices below
#   AUTHORITY_COUNT, each have a valid leanXMSS signature, under the key at their index,
#   on keccak256 of their own precommit's payload, at the commit's round and set id;
# - a signer's precommit is the commit's own, or one for a block that the hinted ancestry
#   headers link to the commit's target: each header's hash is keccak256 of its bytes
#   (an Avail that hashes headers with Keccak-256, not Blake2b), its parent hash its
#   first 32 bytes, and the walk from the signer's target follows parents to the target.
#
# The payload holds the target hash one byte in, across cell boundaries, while a header
# hash is two whole cells. A signer's payload cells are built from its target's cells
# with shifted(), from four hinted bytes and the number's four, each range-checked as a
# byte. A wrong hinted byte still gives a byte, which changes at most a few bytes of the
# payload's hash field: passing off a signature on another block then needs that block's
# hash to agree with a header's hash on the other bytes, a Keccak collision.
#
# SIGNER_COUNT > 2 * AUTHORITY_COUNT / 3 is checked by the host before it compiles a
# shape, so a program of a shape is a program of a supermajority.
#
# Every *_PLACEHOLDER is filled by the host (lean-xmss-leanvm-host, vectorx_program.rs).
from snark_lib import *

# ------------------------------------------------------------------ the shape
AUTHORITY_COUNT = AUTHORITY_COUNT_PLACEHOLDER
SIGNER_COUNT = SIGNER_COUNT_PLACEHOLDER
# A signer entry, as verify_lean_xmss reads it: the key's Merkle root and public
# parameter, then the two cells of the message.
ENTRY_CELLS = 4
PAYLOAD_BYTES = 53
STATEMENT_BYTES = 32 + PAYLOAD_BYTES

# ------------------------------------------------------------------ the ancestry
MAX_ANCESTRY = MAX_ANCESTRY_PLACEHOLDER
MAX_HEADER_PAIRS = MAX_HEADER_PAIRS_PLACEHOLDER
KECCAK_STATE = 13
# A hash continued across calls absorbs a block pair at a time: 272 bytes, 17 cells.
PAIR_BYTES = 272
PAIR_CELLS = 17
PARENT_BYTES = 32
# A header entry: the header's hash, then its parent hash.
HEADER_CELLS = 4
# The context every signer reads: the commit's message (2 cells), its target hash (2),
# the payload's third and fourth cells less a signer's own bytes (2), the header count.
CONTEXT_CELLS = 7

# ------------------------------------------------------------------ byte shifting
# Literals are field words: 256 is x^8, which moves each 8-byte half of a cell up one
# byte; 27 is x^4 + x^3 + x + 1, where a byte pushed past x^63 folds back in; and
# 18446744073709551616 is y, the cell's high half.
BYTE_SHIFT = 256
OVERFLOW_FOLD = 27
HIGH_HALF = 18446744073709551616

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


@inline
def shifted(value, first, byte7, byte15):
    # The cell of (first, bytes 0..15 of value), byte7 and byte15 value's bytes 7 and 15:
    # x^8 moves both halves up a byte, byte 7 crosses into the high half, byte 15 leaves.
    return value * BYTE_SHIFT + (byte7 + byte15 * HIGH_HALF) * OVERFLOW_FOLD + byte7 * HIGH_HALF + first


@inline
def payload_byte(table):
    # A hinted byte g^b, range-checked, as the field word b.
    b = hint_witness("payload_bytes")
    assert log(b) < 256
    return table[b]


@inline
def target_number(table):
    # A target number from its four little-endian bytes: below 2^32, so x^8 times it
    # stays in the low half and cannot reach the round's bytes.
    n0 = payload_byte(table)
    n1 = payload_byte(table)
    n2 = payload_byte(table)
    n3 = payload_byte(table)
    return n0 + n1 * 256 + n2 * 65536 + n3 * 16777216


def zero_state(chain):
    for k in unroll(0, KECCAK_STATE):
        chain[GEN ** k] = 0
    return


def header_tail(state, blk, k: Const):
    # The last k bytes of a header, after its whole block pairs, and its hash.
    digest = StackBuf(2)
    if const(k == 0):
        keccak_cells([0], digest, state=state[0:KECCAK_STATE], len=0)
    else:
        hint_witness(blk[0:(k + 15) // 16], "headers")
        keccak_cells(blk[0:(k + 15) // 16], digest, state=state[0:KECCAK_STATE], len=k)
    return digest[0], digest[1]


def hash_header(entry):
    # One header: its length 272 * pairs + rest, at least its 32-byte parent hash, so the
    # two cells read as the parent below are hashed. The bytes past rest in the last cell
    # are not checked: a nonzero one hashes another message, which helps nothing.
    pairs = hint_witness("header_pairs")
    assert log(pairs) < MAX_HEADER_PAIRS
    rest = hint_witness("header_rest")
    assert log(rest) < PAIR_BYTES
    slack = hint_witness("header_slack")
    assert log(slack) < MAX_HEADER_PAIRS * PAIR_BYTES + PAIR_BYTES
    assert slack * GEN ** PARENT_BYTES == pairs ** PAIR_BYTES * rest
    cells = HeapBuf((pairs * GEN) ** PAIR_CELLS)
    chain = HeapBuf((pairs * GEN) ** KECCAK_STATE)
    zero_state(chain)
    for xq in mul_range(1, pairs):
        st = chain * xq ** KECCAK_STATE
        nxt = st * GEN ** KECCAK_STATE
        blk = cells * xq ** PAIR_CELLS
        hint_witness(blk[0:PAIR_CELLS], "headers")
        keccak_cells(blk[0:PAIR_CELLS], nxt[0:KECCAK_STATE], state=st[0:KECCAK_STATE], final=0)
    last = chain * pairs ** KECCAK_STATE
    tail = cells * pairs ** PAIR_CELLS
    d0, d1 = match(log(rest), range(0, PAIR_BYTES), lambda k: header_tail(last, tail, k))
    entry[1] = d0
    entry[GEN] = d1
    entry[GEN ** 2] = cells[1]
    entry[GEN ** 3] = cells[GEN]
    return


def hash_headers(headers, count):
    for k in mul_range(1, count):
        hash_header(headers * k ** HEADER_CELLS)
    return


def descendant_message(context, headers, table):
    # A signer's own precommit, for a block the ancestry links to the commit's target.
    steps = hint_witness("vote_steps")
    assert log(steps) < MAX_ANCESTRY + 1
    path = HeapBuf((steps * GEN) ** 2)
    target = StackBuf(2)
    hint_witness(target, "vote_target")
    path[1] = target[0]
    path[GEN] = target[1]
    count = context[GEN ** 6]
    # Each step goes from a block to its parent, through the header at a hinted position
    # below the header count, whose hash is that block's.
    for s in mul_range(1, steps):
        at = path * s ** 2
        position = hint_witness("vote_path")
        assert log(position) < log(count)
        header = headers * position ** HEADER_CELLS
        assert header[1] == at[1]
        assert header[GEN] == at[GEN]
        at[GEN ** 2] = header[GEN ** 2]
        at[GEN ** 3] = header[GEN ** 3]
    end = path * steps ** 2
    assert end[1] == context[GEN ** 2]
    assert end[GEN] == context[GEN ** 3]

    # The payload: tag 1, the target hash, the number, then the commit's round and set id.
    a7 = payload_byte(table)
    a15 = payload_byte(table)
    b7 = payload_byte(table)
    b15 = payload_byte(table)
    number = target_number(table)
    payload = StackBuf(4)
    payload[0] = shifted(target[0], 1, a7, a15)
    payload[1] = shifted(target[1], a15, b7, b15)
    payload[2] = b15 + number * BYTE_SHIFT + context[GEN ** 4]
    payload[3] = context[GEN ** 5]
    message = StackBuf(2)
    keccak_cells(payload, message, len=PAYLOAD_BYTES)
    return message[0], message[1]


def signer_message(context, headers, table, k: Const):
    # Kind 0 voted for the commit's own precommit, whose message is hashed once; kind 1
    # for a descendant, at the commit's round and set id.
    if const(k == 0):
        return context[1], context[GEN]
    m0, m1 = descendant_message(context, headers, table)
    return m0, m1


def main():
    # ---- buffers sized before any call ----
    count = hint_witness("header_count")
    assert log(count) < MAX_ANCESTRY + 1
    headers = HeapBuf((count * GEN) ** HEADER_CELLS)
    context = HeapBuf(CONTEXT_CELLS)
    table = HeapBuf(256)
    for b in unroll(0, 256):
        table[GEN ** b] = b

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

    # ---- the commit ----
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

    # The commit's target hash as two whole cells, checked against the payload, and the
    # payload's third cell less the target's last byte and the number: the round and
    # set id bytes every signer's payload shares.
    commit_target = StackBuf(2)
    hint_witness(commit_target, "commit_target")
    a7 = payload_byte(table)
    a15 = payload_byte(table)
    b7 = payload_byte(table)
    b15 = payload_byte(table)
    number = target_number(table)
    assert shifted(commit_target[0], 1, a7, a15) == payload[0]
    assert shifted(commit_target[1], a15, b7, b15) == payload[1]
    context[1] = message[0]
    context[GEN] = message[1]
    context[GEN ** 2] = commit_target[0]
    context[GEN ** 3] = commit_target[1]
    context[GEN ** 4] = payload[2] + b15 + number * BYTE_SHIFT
    context[GEN ** 5] = payload[3]
    context[GEN ** 6] = count

    # ---- the ancestry ----
    hash_headers(headers, count)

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

    # Each signer's message goes into its own entry, which verify_lean_xmss reads: the
    # indices are distinct, so each entry is written once.
    for j in mul_range(1, GEN ** SIGNER_COUNT):
        entry = entries * (indices[j] ** ENTRY_CELLS)
        kind = hint_witness("signer_kind")
        assert log(kind) < 2
        m0, m1 = match(log(kind), range(0, 2), lambda k: signer_message(context, headers, table, k))
        entry[GEN ** 2] = m0
        entry[GEN ** 3] = m1
        verify_lean_xmss(entry)
    return
