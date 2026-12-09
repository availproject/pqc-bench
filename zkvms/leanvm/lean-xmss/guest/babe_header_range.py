# fmt: off
# ruff: noqa
# zkDSL, not Python: a formatter must not touch this file, since zkDSL has no line continuation (a
# `match(...)` call must sit on one line), and Python lint rules do not apply to it.

# The BABE header range program: zkDSL, not runnable Python (see leanVM
# crates/zkdsl_compiler/zkDSL.md). It proves that HEADER_COUNT consecutive Avail headers
# each pass BABE's header check (sc-consensus-babe's check_header) against one committed
# epoch, with post-quantum primitives: a leanXMSS seal, a lean_vrf slot claim, Keccak-256.
#
# - The public input is keccak256(epoch commitment ‖ first parent hash ‖ last header hash ‖
#   first number (4 bytes, little-endian) ‖ HEADER_COUNT (4 bytes, little-endian)), where
#   the epoch commitment is keccak256(epoch index ‖ start slot ‖ randomness ‖ primary
#   threshold ‖ each authority's leanXMSS public key and lean_vrf root).
# - Each header is Avail's SCALE encoding: parent hash, block number (compact, four-byte
#   mode), state and extrinsics roots, a digest of two items, a BABE pre-runtime item then
#   a BABE seal, and the header extension, opaque here. Its hash is keccak256 of the bytes.
# - Each header's parent hash is the previous header's hash, its number the previous plus
#   one, its slot after the previous one's and inside the epoch.
# - The pre-runtime item claims the slot for an authority, primary or secondary VRF; the
#   VRF proof opens the authority's lean_vrf root at the slot; a primary claim's score is
#   below the threshold, and a secondary claim's authority is the slot's secondary author.
# - The seal is the authority's leanXMSS signature on the pre-hash: keccak256 of the header
#   with the seal removed and the digest count one less.
#
# Every header byte is hinted in the exponent, g^byte, range-checked, and looked up as a
# word: so every field is read where the encoding puts it, and the header and its
# unsealed form are both built from the same bytes.
#
# Every *_PLACEHOLDER is filled by the host (lean-xmss-leanvm-host, babe_program.rs).
from snark_lib import *

# ------------------------------------------------------------------ the shape
AUTHORITY_COUNT = AUTHORITY_COUNT_PLACEHOLDER
HEADER_COUNT = HEADER_COUNT_PLACEHOLDER
MAX_HEADER_CELLS = MAX_HEADER_CELLS_PLACEHOLDER
MAX_EXTENSION_BYTES = MAX_EXTENSION_BYTES_PLACEHOLDER
MAX_PAIRS = MAX_PAIRS_PLACEHOLDER
# The epoch: index and start slot, randomness (2), threshold, then 4 cells an authority:
# its leanXMSS key's root and public parameter, then its lean_vrf root (2).
EPOCH_CELLS = 4 + 4 * AUTHORITY_COUNT
EPOCH_SLOTS = 720

# ------------------------------------------------------------------ the header layout
NUMBER_AT = 32
COUNT_AT = 100
PRE_AT = 101
KIND_AT = 108
AUTHOR_AT = 109
SLOT_AT = 113
VRF_AT = 121
SEAL_AT = 1145
SIG_AT = 1152
RHO_AT = 1156
CHAINS_AT = 1172
PATH_AT = 2196
FIXED_BYTES = 2708
SEAL_ITEM_BYTES = 1563
# The pre-runtime item's type, engine id and compact length 1037; the seal's, length 1556.
PRE_ITEM = [6, 66, 65, 66, 69, 53, 16]
SEAL_ITEM = [5, 66, 65, 66, 69, 81, 24]
# The digest count, 2, as a compact byte, and the unsealed count 1 against it.
COUNT_BYTE = 8
COUNT_FLIP = 12

# ------------------------------------------------------------------ hashing
KECCAK_STATE = 13
PAIR_BYTES = 272
PAIR_CELLS = 17
# "VRF_LEAF" as the low half of a cell; "BABE_SCORE" zero-padded to a cell.
VRF_LEAF_TAG = 5062403650459423318
SCORE_TAG = 327361631832470787866946
HIGH_HALF = 18446744073709551616

# Copied from leanVM guests/lean_ethereum.py at commit
# 7ae421fbc928e4e561daef4afee31d809a3e180d: the WOTS+C and leanXMSS constants and the
# leanXMSS verifier (`verify_lean_xmss` and the helpers it calls), with the leanSPHINCS
# branches removed, and reading the signature from the seal's bytes rather than from
# hints (`words`, `sig`). Re-copy from there when the leanVM pin moves.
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
# The seal's signature as cells: the randomizer, the chain values, then the path.
SIG_WORDS = 1 + LX_V + LX_HEIGHT


@inline
def chain_tip(walks, i: Const):
    # Chain i's tip, in the last of its CHAIN_STEPS slots of `walks`.
    tip = walks[(i + 1) * CHAIN_STEPS - 1]
    return tip


@inline
def walk(at, pp, walks, words, i: Const, k: Const, lx: Const):
    # Walk chain i from position k to its end, the step leaving position s landing in
    # chain i's slot s of `walks`, so the tip is chain_tip(walks, i) whatever k is. A
    # leanXMSS step's address carries only s, at[s] computed once per key, i riding
    # after the value. (The leanSPHINCS arm of the original is removed; `lx` is kept so
    # the copied call sites are unchanged.)
    if const(k == CHAIN_STEPS):
        walks[(i + 1) * CHAIN_STEPS - 1] = words[GEN ** (1 + i)]
    else:
        value = words[GEN ** (1 + i)]
        for s in unroll(k, CHAIN_STEPS):
            o = CHAIN_STEPS * i + s
            keccak([pp, at[s]], [value, const(i)], walks[o:o + 1])
            value = walks[o]
    return


@inline
def walk_group(at, pp, walks, words, first: Const, n: Const, k: Const, lx: Const, powers, product, encoded):
    # The n chains from `first` on, at the digits of k, one dispatch for
    # all of them. Folds the digits' sum into `product`, in the exponent (`powers[s]` is
    # GEN ** s), and the digits into `encoded`, where the encoding digest holds them:
    # leanXMSS's low first. (The leanSPHINCS arm of the original is removed.)
    for r in unroll(0, n):
        walk(at, pp, walks, words, first + r, (k // CHAIN_LENGTH ** r) % CHAIN_LENGTH, lx)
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
def lx_levels(cur, pp, powers, his, words, out, w: Const, k: Const):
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
        sibling = words[GEN ** (1 + LX_V + LX_WINDOW * w + r)]
        if const((k // 2 ** r) % 2 == 0):
            keccak([pp, at], [cur, sibling], parent)
        else:
            keccak([pp, at], [sibling, cur], parent)
        cur = parent[0]
    return


@inline
def lx_window(cur, pp, powers, his, words, out, w: Const, k: Const):
    # Window w of the path (`lx_levels`). Returns his[w] as his[w + 1] and k spell it,
    # which the dispatch writes where the hinted his[w] already is: so the index the
    # signature's addresses use is the one its path takes.
    lx_levels(cur, pp, powers, his, words, out, w, k)
    return his[w + 1] * powers[LX_WINDOW] + const(k)


@inline
def lx_top_window(cur, pp, powers, his, words, out, w: Const, k: Const):
    # The top window, nothing above it: his[w] is k alone.
    lx_levels(cur, pp, powers, his, words, out, w, k)
    return const(k)


@inline
def verify_sealed(signer, words, sig):
    # `signer` is one 4-cell entry of the leanXMSS coverage table: the pubkey's
    # merkle root and public parameter, then the message that pubkey signed. `words` holds
    # the signature's randomizer, chain values and path, each a cell built from the seal's
    # bytes, and `sig` the seal's bytes in the exponent: the leaf index's bytes are its
    # windows.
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
    for w in unroll(0, LX_WINDOWS):
        windows[w] = sig[GEN ** w]
    powers = StackBuf(LX_DIGIT_GROUP * CHAIN_STEPS + 1)
    for s in unroll(0, LX_DIGIT_GROUP * CHAIN_STEPS + 1):
        powers[s] = GEN ** s
    idx = his[0]
    # D = Th(P, A, M | R), one block of 80 bytes.
    rho = words[1]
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
        digit_product, encoded = match(log(groups[p]), range(0, LX_DIGIT_GROUPS), lambda k: walk_group(steps, pp, walks, words, LX_DIGIT_GROUP * p, LX_DIGIT_GROUP, k, 1, powers, digit_product, encoded))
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
            his[w] = match(log(windows[w]), range(0, LX_WINDOW_ARMS), lambda k: lx_top_window(cur, pp, powers, his, words, out, w, k))
        else:
            his[w] = match(log(windows[w]), range(0, LX_WINDOW_ARMS), lambda k: lx_window(cur, pp, powers, his, words, out, w, k))
        cur = out[0]
    assert cur == signer[1]
    return




# ============================================================ end of the leanVM copy


# ------------------------------------------------------------------ bytes
@inline
def byte_word(table, b):
    # The byte b holds in the exponent, range-checked, as a word.
    assert log(b) < 256
    return table[b]


@inline
def compose_bytes(g, table, n: Const):
    # The word of the n bytes g holds in the exponent, little-endian, each range-checked.
    w = byte_word(table, g[1])
    for k in unroll(1, n):
        w = w + byte_word(table, g[GEN ** k]) * const(2 ** (8 * k))
    return w


@inline
def word_at(src, at: Const):
    # The cell of the 16 byte words from `at`, little-endian.
    w = src[GEN ** at]
    for k in unroll(1, 16):
        w = w + src[GEN ** (at + k)] * const(2 ** (8 * k))
    return w


@inline
def le_power(g, at: Const, n: Const):
    # g^v, v the little-endian integer of the n bytes from `at`, each g^byte: Horner in
    # the exponent. Callers keep v far below 2^64 - 1, so no exponent wraps.
    v = g[GEN ** (at + n - 1)]
    for k in unroll(1, n):
        v = v ** 256 * g[GEN ** (at + n - 1 - k)]
    return v


@inline
def zero_tail(last, k: Const):
    # The bytes of the last cell past its byte k are zero.
    for m in unroll(k + 1, 16):
        assert last[GEN ** m] == 1
    return 0


# ------------------------------------------------------------------ Keccak of a message
def zero_state(chain):
    for k in unroll(0, KECCAK_STATE):
        chain[GEN ** k] = 0
    return


def message_tail(state, blk, k: Const):
    # The last k bytes of a message, after its whole block pairs, and its hash.
    digest = StackBuf(2)
    if const(k == 0):
        keccak_cells([0], digest, state=state[0:KECCAK_STATE], len=0)
    else:
        keccak_cells(blk[0:(k + 15) // 16], digest, state=state[0:KECCAK_STATE], len=k)
    return digest[0], digest[1]


def hash_message(cells, pairs, rest):
    # Keccak-256 of the 272 * pairs + rest bytes `cells` holds.
    chain = HeapBuf((pairs * GEN) ** KECCAK_STATE)
    zero_state(chain)
    for xq in mul_range(1, pairs):
        st = chain * xq ** KECCAK_STATE
        nxt = st * GEN ** KECCAK_STATE
        blk = cells * xq ** PAIR_CELLS
        keccak_cells(blk[0:PAIR_CELLS], nxt[0:KECCAK_STATE], state=st[0:KECCAK_STATE], final=0)
    last = chain * pairs ** KECCAK_STATE
    tail = cells * pairs ** PAIR_CELLS
    d0, d1 = match(log(rest), range(0, PAIR_BYTES), lambda k: message_tail(last, tail, k))
    return d0, d1


# ------------------------------------------------------------------ the slot claim
def vrf_levels(n0, n1, sib, w: Const, k: Const):
    # The VRF path's levels 8w on, whose slot bits are k's: bit set, the node is the
    # right child. The top window has 7 levels, the tree's depth being 31.
    for r in unroll(0, 8 - w // 3):
        out = StackBuf(2)
        if const((k // 2 ** r) % 2 == 0):
            keccak([n0, n1], [sib[GEN ** (2 * (8 * w + r))], sib[GEN ** (2 * (8 * w + r) + 1)]], out)
        else:
            keccak([sib[GEN ** (2 * (8 * w + r))], sib[GEN ** (2 * (8 * w + r) + 1)]], [n0, n1], out)
        n0 = out[0]
        n1 = out[1]
    return n0, n1


@inline
def below(sb, tg, d, k: Const):
    # The score's bytes above k are the threshold's, and its byte k is below the
    # threshold's: d = g^(t - s - 1), range-checked, so s < t.
    for m in unroll(k + 1, 16):
        assert sb[GEN ** m] == tg[GEN ** m]
    assert sb[GEN ** k] * GEN * d == tg[GEN ** k]
    return 0


def primary_claim(ctx, s0, s1, slot_word, table):
    # The score, keccak256("BABE_SCORE" ‖ secret ‖ randomness ‖ slot ‖ epoch index)'s
    # first 16 bytes little-endian, is below the threshold.
    sb = HeapBuf(16)
    hint_witness(sb[0:16], "score_bytes")
    score = StackBuf(1)
    keccak([SCORE_TAG, s0], [s1, ctx[1]], score, tail=[ctx[GEN], slot_word + ctx[GEN ** 2] * HIGH_HALF, 0, 0], len=96)
    assert compose_bytes(sb, table, 16) == score[0]
    split = hint_witness("score_split")
    assert log(split) < 16
    gap = hint_witness("score_gap")
    assert log(gap) < 256
    tg = ctx * GEN ** 4
    z = match(log(split), range(0, 16), lambda k: below(sb, tg, gap, k))
    return


def secondary_claim(ctx, slot_word, idx, table):
    # The authority is the slot's secondary author: keccak256(randomness ‖ slot), read as
    # a big-endian number, modulo AUTHORITY_COUNT. Horner in the exponent, a byte a step,
    # each step's quotient (below 256) and remainder (below AUTHORITY_COUNT) hinted:
    # 256 r + b == q n + r' holds as integers, all below 256 n, far below 2^64 - 1.
    ab = HeapBuf(32)
    hint_witness(ab[0:32], "author_bytes")
    digest = StackBuf(2)
    keccak([ctx[1], ctx[GEN]], [slot_word, 0], digest, len=40)
    assert compose_bytes(ab, table, 16) == digest[0]
    high = ab * GEN ** 16
    assert compose_bytes(high, table, 16) == digest[1]
    r = 1
    for m in unroll(0, 32):
        q = hint_witness("author_quotients")
        assert log(q) < 256
        rn = hint_witness("author_remainders")
        assert log(rn) < AUTHORITY_COUNT
        assert r ** 256 * ab[GEN ** m] == q ** AUTHORITY_COUNT * rn
        r = rn
    assert r == idx
    return


def claim(ctx, s0, s1, slot_word, idx, table, k: Const):
    # Kind 1, primary, or 3, secondary VRF.
    if const(k == 0):
        primary_claim(ctx, s0, s1, slot_word, table)
    else:
        secondary_claim(ctx, slot_word, idx, table)
    return 0


# ------------------------------------------------------------------ one header
def check_header(prev, epoch, ctx, table):
    # `prev` holds the previous header's hash (2), slot and number's encoding, each in the
    # exponent; this header writes its own after it.

    # ---- lengths: the header is FIXED_BYTES and an extension of xl bytes, in nc cells
    # whose last holds bytes 0..last; its unsealed form, SEAL_ITEM_BYTES fewer, in ncu.
    # Each again as 272 * pairs + rest, the block pairs Keccak absorbs. ----
    xl = hint_witness("extension_bytes")
    assert log(xl) < MAX_EXTENSION_BYTES
    nc = hint_witness("header_cells")
    assert log(nc) < MAX_HEADER_CELLS
    last = hint_witness("header_last")
    assert log(last) < 16
    assert nc ** 16 * last == xl * GEN ** (FIXED_BYTES + 15)
    ncu = hint_witness("unsealed_cells")
    assert log(ncu) < MAX_HEADER_CELLS
    lastu = hint_witness("unsealed_last")
    assert log(lastu) < 16
    assert ncu ** 16 * lastu == xl * GEN ** (SEAL_AT + 15)
    pairs = hint_witness("header_pairs")
    assert log(pairs) < MAX_PAIRS
    rest = hint_witness("header_rest")
    assert log(rest) < PAIR_BYTES
    assert pairs ** PAIR_BYTES * rest == xl * GEN ** FIXED_BYTES
    upairs = hint_witness("unsealed_pairs")
    assert log(upairs) < MAX_PAIRS
    urest = hint_witness("unsealed_rest")
    assert log(urest) < PAIR_BYTES
    assert upairs ** PAIR_BYTES * urest == xl * GEN ** SEAL_AT

    # ---- buffers sized before any call ----
    gb = HeapBuf((nc * GEN) ** 16)
    vb = HeapBuf((nc * GEN) ** 16)
    full = HeapBuf(nc)
    unsealed = HeapBuf(ncu)
    sib = HeapBuf(62)
    words = HeapBuf(SIG_WORDS)
    entry = HeapBuf(4)

    # ---- the bytes: gb[p] = g^byte, vb[p] the byte as a word, full the header's cells.
    # The cells past the header in the last are zero, and vb holds 16 zero words more. ----
    for j in mul_range(1, nc):
        gq = gb * j ** 16
        vq = vb * j ** 16
        hint_witness(gq[0:16], "header_bytes")
        b0 = gq[1]
        assert log(b0) < 256
        v0 = table[b0]
        vq[1] = v0
        w = v0
        for k in unroll(1, 16):
            b = gq[GEN ** k]
            assert log(b) < 256
            v = table[b]
            vq[GEN ** k] = v
            w = w + v * const(2 ** (8 * k))
        full[j] = w
    after = vb * nc ** 16
    for k in unroll(0, 16):
        after[GEN ** k] = 0
    last_cell = gb * (nc / GEN) ** 16
    z = match(log(last), range(0, 16), lambda k: zero_tail(last_cell, k))

    # ---- the digest: two items, a BABE pre-runtime item of 1037 bytes and a BABE seal
    # of 1556 ----
    assert gb[GEN ** COUNT_AT] == GEN ** COUNT_BYTE
    for k in unroll(0, len(PRE_ITEM)):
        assert gb[GEN ** (PRE_AT + k)] == GEN ** PRE_ITEM[k]
    for k in unroll(0, len(SEAL_ITEM)):
        assert gb[GEN ** (SEAL_AT + k)] == GEN ** SEAL_ITEM[k]

    # ---- the parent and the number: four-byte compact, 4n + 2, the previous one's plus 4 ----
    assert full[1] == prev[1]
    assert full[GEN] == prev[GEN]
    number = le_power(gb, NUMBER_AT, 4)
    assert number == prev[GEN ** 3] * GEN ** 4

    # ---- the slot: below 2^31, the VRF tree's leaves; inside the epoch; after the
    # previous one ----
    for k in unroll(4, 8):
        assert gb[GEN ** (SLOT_AT + k)] == 1
    top = gb[GEN ** (SLOT_AT + 3)]
    assert log(top) < 128
    slot = le_power(gb, SLOT_AT, 4)
    into_epoch = slot / ctx[GEN ** 3]
    assert log(into_epoch) < EPOCH_SLOTS
    since = slot / (prev[GEN ** 2] * GEN)
    assert log(since) < EPOCH_SLOTS
    slot_word = vb[GEN ** SLOT_AT]
    for k in unroll(1, 4):
        slot_word = slot_word + vb[GEN ** (SLOT_AT + k)] * const(2 ** (8 * k))

    # ---- the author ----
    idx = le_power(gb, AUTHOR_AT, 4)
    assert log(idx) < AUTHORITY_COUNT
    author = epoch * GEN ** 4 * idx ** 4

    # ---- the VRF: the leaf keccak256("VRF_LEAF" ‖ secret ‖ slot), then 31 levels ----
    for z2 in unroll(0, 31):
        sib[GEN ** (2 * z2)] = word_at(vb, VRF_AT + 32 * (z2 + 1))
        sib[GEN ** (2 * z2 + 1)] = word_at(vb, VRF_AT + 32 * (z2 + 1) + 16)
    head = VRF_LEAF_TAG
    for k in unroll(0, 8):
        head = head + vb[GEN ** (VRF_AT + k)] * const(2 ** (8 * (8 + k)))
    tail = slot_word * HIGH_HALF
    for k in unroll(0, 8):
        tail = tail + vb[GEN ** (VRF_AT + 24 + k)] * const(2 ** (8 * k))
    leaf = StackBuf(2)
    keccak([head, word_at(vb, VRF_AT + 8)], [tail, 0], leaf, len=48)
    n0 = leaf[0]
    n1 = leaf[1]
    for w in unroll(0, 3):
        window = gb[GEN ** (SLOT_AT + w)]
        n0, n1 = match(log(window), range(0, 256), lambda k: vrf_levels(n0, n1, sib, w, k))
    n0, n1 = match(log(top), range(0, 128), lambda k: vrf_levels(n0, n1, sib, 3, k))
    assert n0 == author[GEN ** 2]
    assert n1 == author[GEN ** 3]

    # ---- the claim: kind g^(1 + 2s) ----
    s = hint_witness("claim")
    assert log(s) < 2
    assert gb[GEN ** KIND_AT] == GEN * s * s
    s0 = word_at(vb, VRF_AT)
    s1 = word_at(vb, VRF_AT + 16)
    z3 = match(log(s), range(0, 2), lambda k: claim(ctx, s0, s1, slot_word, idx, table, k))

    # ---- the pre-hash: the cells before the seal, the count one less, then the
    # extension, SEAL_ITEM_BYTES further on in vb ----
    for c in unroll(0, 71):
        if const(c == 6):
            unsealed[GEN ** c] = full[GEN ** c] + const(COUNT_FLIP * 2 ** 32)
        else:
            unsealed[GEN ** c] = full[GEN ** c]
    edge = vb[GEN ** 1136]
    for k in unroll(1, 9):
        edge = edge + vb[GEN ** (1136 + k)] * const(2 ** (8 * k))
    for k in unroll(9, 16):
        edge = edge + vb[GEN ** (1136 + SEAL_ITEM_BYTES + k)] * const(2 ** (8 * k))
    unsealed[GEN ** 71] = edge
    for j in mul_range(GEN ** 72, ncu):
        src = vb * j ** 16
        unsealed[j] = word_at(src, SEAL_ITEM_BYTES)
    u0, u1 = hash_message(unsealed, upairs, urest)

    # ---- the seal ----
    entry[1] = author[1]
    entry[GEN] = author[GEN]
    entry[GEN ** 2] = u0
    entry[GEN ** 3] = u1
    words[1] = word_at(vb, RHO_AT)
    for i in unroll(0, LX_V):
        words[GEN ** (1 + i)] = word_at(vb, CHAINS_AT + 16 * i)
    for l in unroll(0, LX_HEIGHT):
        words[GEN ** (1 + LX_V + l)] = word_at(vb, PATH_AT + 16 * l)
    sig = gb * GEN ** SIG_AT
    verify_sealed(entry, words, sig)

    # ---- the hash, for the next header ----
    h0, h1 = hash_message(full, pairs, rest)
    nxt = prev * GEN ** 4
    nxt[1] = h0
    nxt[GEN] = h1
    nxt[GEN ** 2] = slot
    nxt[GEN ** 3] = number
    return


def main():
    # ---- the epoch ----
    table = HeapBuf(256)
    for b in unroll(0, 256):
        table[GEN ** b] = b
    epoch = HeapBuf(EPOCH_CELLS)
    ctx = HeapBuf(20)
    chain = HeapBuf(4 * HEADER_COUNT + 4)
    start_bytes = HeapBuf(8)
    number_bytes = HeapBuf(4)
    hint_witness(epoch[0:4], "epoch")
    for a in mul_range(1, GEN ** AUTHORITY_COUNT):
        entry = epoch * GEN ** 4 * a ** 4
        hint_witness(entry[0:4], "authorities")
    commitment = StackBuf(2)
    keccak_cells([epoch[GEN ** c] for c in unroll(0, EPOCH_CELLS)], commitment)

    # The index and start slot, two halves of the first cell; the start slot below 2^31.
    halves = StackBuf(2)
    hint_witness(halves, "epoch_words")
    assert_in_k(halves[0], halves[1])
    assert epoch[1] == halves[0] + halves[1] * HIGH_HALF
    hint_witness(start_bytes[0:8], "start_slot_bytes")
    assert compose_bytes(start_bytes, table, 8) == halves[1]
    for k in unroll(4, 8):
        assert start_bytes[GEN ** k] == 1
    start_top = start_bytes[GEN ** 3]
    assert log(start_top) < 128
    start = le_power(start_bytes, 0, 4)
    # ctx: the randomness, the epoch index, the start slot, then the threshold's bytes.
    tg = ctx * GEN ** 4
    hint_witness(tg[0:16], "threshold_bytes")
    assert compose_bytes(tg, table, 16) == epoch[GEN ** 3]
    ctx[1] = epoch[GEN]
    ctx[GEN] = epoch[GEN ** 2]
    ctx[GEN ** 2] = halves[0]
    ctx[GEN ** 3] = start

    # ---- the range's start: the first parent hash and number, 2^14 <= n, so that its
    # four-byte compact encoding is the canonical one ----
    first_parent = StackBuf(2)
    hint_witness(first_parent, "first_parent")
    hint_witness(number_bytes[0:4], "first_number_bytes")
    number_word = compose_bytes(number_bytes, table, 4)
    first = le_power(number_bytes, 0, 4)
    # n = 2^14 (high + 1) + low, low below 2^14 and high below 2^16, as n is below 2^30.
    low = hint_witness("first_number_low")
    assert log(low) < 16384
    high = hint_witness("first_number_high")
    assert log(high) < 65536
    assert first == (high * GEN) ** 16384 * low
    chain[1] = first_parent[0]
    chain[GEN] = first_parent[1]
    chain[GEN ** 2] = start / GEN
    chain[GEN ** 3] = first ** 4 / GEN ** 2

    # ---- the headers ----
    for i in mul_range(1, GEN ** HEADER_COUNT):
        check_header(chain * i ** 4, epoch, ctx, table)

    # ---- the statement ----
    end = chain * GEN ** (4 * HEADER_COUNT)
    statement = StackBuf(2)
    keccak_cells([commitment[0], commitment[1], first_parent[0], first_parent[1], end[1], end[GEN], number_word + const(HEADER_COUNT * 2 ** 32)], statement, len=104)
    p = GEN ** 0
    p[1] = statement[0]
    p[GEN] = statement[1]
    return
