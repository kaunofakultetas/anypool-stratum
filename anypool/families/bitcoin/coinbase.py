############################################################
#  [*] Coinbase Transaction Builder
#
#  Builds the coinbase transaction for a block template and
#  splits it into the two halves the stratum protocol needs.
#  A miner rebuilds the whole transaction by joining coinb1,
#  the extranonce1 the pool assigned it, the extranonce2 it
#  picks itself and coinb2, in that order.
#
#  The split point sits inside the scriptSig, right after the
#  BIP34 height push, so every miner connection produces a
#  unique coinbase (and therefore a unique merkle root).
#
#  Two variants of each half are produced:
#
#    *_txid — serialized WITHOUT witness data. Hashing this
#             gives the txid used in the merkle tree, and it
#             is what gets sent to miners.
#    *_full — serialized WITH the segwit marker/flag and the
#             witness reserved value. This goes into the
#             actual block we submit to the node.
#
#  Where the node enforces BIP54, the consensus cleanup (BTC
#  testnet5, from block 1), the coinbase must be timelocked
#  to its block: nLockTime at height - 1 and an input
#  sequence other than 0xffffffff, or the node rejects the
#  block (bad-cb-locktime / bad-cb-sequence). The template
#  says when, by listing the "consensuscleanup" rule (see
#  bip54_active() below). Every other template keeps the
#  final sequence and zero locktime, so those coinbases are
#  byte for byte what they were before.
#
#  Used by:
#    - families/bitcoin/jobs.py   — build_job() calls
#      build_coinbase_parts()
#    - families/bitcoin/blocks.py — to_varint() for the
#      block's transaction count
############################################################


import struct
from typing import Dict, Optional

from anypool import coins, config, display


SOFTWARE_TAG = "anypool"

EXTRANONCE2_SIZE = 8

# The BIP54 (consensus cleanup) deployment as getblocktemplate
# names it; listed with a "!" prefix because it changes the
# coinbase the pool has to build
BIP54_RULE = "consensuscleanup"








############################################################
# to_varint
############################################################
#
# Bitcoin variable-length integer encoding, as hex. Used for
# script lengths, output counts and the block's tx count.
#
# Used by:
#   - build_coinbase_parts() (below) — script/output lengths
#   - families/bitcoin/blocks.py — transaction count of the
#     full block
############################################################

def to_varint(i: int) -> str:
    if i < 0xfd:
        return f"{i:02x}"
    elif i <= 0xffff:
        return "fd" + struct.pack('<H', i).hex()
    elif i <= 0xffffffff:
        return "fe" + struct.pack('<I', i).hex()
    else:
        return "ff" + struct.pack('<Q', i).hex()








############################################################
# bip34_height_push
############################################################
#
# BIP34 requires the block height as the first push in the
# coinbase scriptSig. Encodes the height with Bitcoin Core's
# CScriptNum rules (minimal little-endian with a sign-bit
# padding byte when the top bit is set) and prefixes the
# push-length byte.
#
# Used by:
#   - build_coinbase_parts() (below)
############################################################

def bip34_height_push(height: int) -> bytes:
    if height == 0:
        return b'\x00'  # Minimal encoding for zero

    neg = height < 0
    absvalue = abs(height)

    b = []
    while absvalue:
        b.append(absvalue & 0xff)
        absvalue >>= 8

    # Handle sign bit: if high bit is set, add padding byte
    if b[-1] & 0x80:
        b.append(0x80 if neg else 0x00)
    elif neg:
        b[-1] |= 0x80

    result = bytes(b)
    return bytes([len(result)]) + result








############################################################
# op_return_output
############################################################
#
# A zero-value OP_RETURN output, as hex, carrying the data as
# one direct push — 75 bytes at most, more raises ValueError.
#
# Used by:
#   - build_coinbase_parts() (below) — the anypool tag
############################################################

def op_return_output(data: bytes) -> str:
    if len(data) > 75:
        raise ValueError(f"OP_RETURN data of {len(data)} bytes does not fit one direct push (75 at most)")
    script = "6a" + f"{len(data):02x}" + data.hex()
    return "0000000000000000" + to_varint(len(script) // 2) + script








############################################################
# bip54_active
############################################################
#
# Whether the node enforces BIP54 on the block this template
# is for: Bitcoin Core lists every active deployment in the
# template's rules, BIP54 as "!consensuscleanup". Templates
# without rules (old daemons) or without it (every chain but
# BTC testnet5 today) answer False.
#
# Used by:
#   - build_coinbase_parts() (below) — the coinbase timelock
#   - tests/test_coinbase.py
############################################################

def bip54_active(template: Dict) -> bool:
    return any(rule.lstrip("!") == BIP54_RULE for rule in template.get("rules") or [])








############################################################
# build_coinbase_parts
############################################################
#
# Assembles the coinbase transaction for a getblocktemplate
# result and returns its stratum halves: coinb1_txid and
# coinb2_txid without witness data, coinb1_full and
# coinb2_full with it.
#
# Layout of the transaction (hex, in order):
#
#   version | [segwit marker+flag] | input count
#   | null prevout | scriptSig len
#   | BIP34 height push
#   | job nonce (4 bytes, when given)  <-- coinb1 ends here
#   | extranonce1 (4 bytes) + extranonce2 (EXTRANONCE2_SIZE),
#     inserted by stratum
#   | coinbase message   <-- coinb2 starts here
#   | sequence | outputs | [witness stack] | locktime
#
# The job nonce makes every job's coinbase — and so its merkle
# root — unique. Without it a job re-issued on an unchanged
# template (same tip, same transactions, and on testnet3 the
# same pinned ntime) is byte for byte the old one under a new
# id, and a miner that restarts its extranonce2 counter on
# every job hashes the very same headers again, finding the
# same shares: wasted work. Left out (None) the layout is the
# one the replayed test blocks were mined with.
#
# Outputs: the full block reward to REWARD_ADDR (P2WPKH or
# legacy P2PKH — the coin's address scheme decides), the
# anypool tag, and the witness commitment last when the
# template provides one (segwit blocks).
#
# Used by:
#   - families/bitcoin/jobs.py — build_job()
############################################################

def build_coinbase_parts(template: Dict, job_nonce: Optional[str] = None) -> Dict[str, str]:
    # STEP 1: the inputs — height, reward, the pool's message,
    # the anypool tag and whether the block is segwit (the
    # template then carries a witness commitment)
    # ========================================================
    height = int(template["height"])
    coinbase_value = int(template["coinbasevalue"])
    message_bytes = config.COINBASE_MESSAGE.encode('utf-8')
    tag = None if SOFTWARE_TAG is None else f"{SOFTWARE_TAG}/{config.ANYPOOL_RELEASE}"

    witness_commitment_hex = template.get("default_witness_commitment")
    has_witness = witness_commitment_hex is not None


    # STEP 2: fixed fields of a coinbase transaction
    # ==============================================
    version_le = "01000000"
    input_count = "01"
    prevout_hash = "00" * 32     # Coinbase spends nothing
    prevout_index = "ffffffff"
    sequence = "ffffffff"
    locktime = "00000000"

    # Under BIP54 the coinbase is timelocked to its block, as
    # Bitcoin Core's own templates do it: nLockTime at the
    # previous height, and a sequence one below final so that
    # the locktime counts. height - 1 is always below the
    # block's height, so the coinbase stays final.
    timelocked = bip54_active(template)
    if timelocked:
        sequence = "feffffff"
        locktime = struct.pack('<I', height - 1).hex()


    # STEP 3: the scriptSig — height push, the job nonce, room
    # for extranonce1 (4 bytes) and extranonce2
    # (EXTRANONCE2_SIZE), then the message
    # =========================================================
    height_push = bip34_height_push(height)
    if job_nonce is not None and len(bytes.fromhex(job_nonce)) != 4:
        raise ValueError(f"job nonce must be 4 bytes, got '{job_nonce}'")
    script_head = height_push.hex() + (job_nonce or "")
    scriptsig_len = len(script_head) // 2 + 4 + EXTRANONCE2_SIZE + len(message_bytes)
    scriptsig_len_vi = to_varint(scriptsig_len)


    # STEP 4: output 0 — the full block reward to the pool's
    # payout address. The script format (P2WPKH vs legacy
    # P2PKH) is decided by the active coin's address scheme.
    # ======================================================
    outputs = []
    payout_script = coins.active().address_scheme.payout_script(config.REWARD_ADDR, config.COIN_NETWORK)
    payout_output = (
        struct.pack('<Q', coinbase_value).hex() +
        to_varint(len(bytes.fromhex(payout_script))) +
        payout_script
    )
    outputs.append(payout_output)


    # STEP 5: output 1 — the anypool tag (software/release)
    # =====================================================
    if tag is not None:
        outputs.append(op_return_output(tag.encode('utf-8')))


    # STEP 6: last output — the witness commitment (zero value),
    # required for segwit blocks
    # ==========================================================
    if witness_commitment_hex:
        witness_output = (
            "0000000000000000" +
            to_varint(len(bytes.fromhex(witness_commitment_hex))) +
            witness_commitment_hex  # Use as-is from template
        )
        outputs.append(witness_output)

    output_count_vi = to_varint(len(outputs))


    # STEP 7: TXID serialization (always without witness data)
    # — this is what miners hash and what goes into the merkle
    # tree.
    # ========================================================
    coinb1_txid = version_le + input_count + prevout_hash + prevout_index + scriptsig_len_vi + script_head
    coinb2_txid = (
        message_bytes.hex() +
        sequence +
        output_count_vi +
        "".join(outputs) +
        locktime
    )


    # STEP 8: full serialization — identical unless the block
    # is segwit, in which case the marker/flag bytes ("00"
    # "01") and the witness reserved value are added for block
    # submission.
    # ========================================================
    if has_witness:
        coinb1_full = version_le + "00" + "01" + input_count + prevout_hash + prevout_index + scriptsig_len_vi + script_head
        coinb2_full = (
            message_bytes.hex() +
            sequence +
            output_count_vi +
            "".join(outputs) +
            "01200000000000000000000000000000000000000000000000000000000000000000" +  # witness stack: one 32-byte reserved value
            locktime
        )
    else:
        coinb1_full = coinb1_txid
        coinb2_full = coinb2_txid


    display.debug_box("Coinbase components", [
        "Height:".ljust(25) +                 str(height),
        "Job nonce:".ljust(25) +              str(job_nonce),
        "Coinbase value:".ljust(25) +         str(coinbase_value),
        "Message bytes:".ljust(25) +          str(message_bytes),
        "Software tag:".ljust(25) +           str(tag),
        "Witness commitment hex:".ljust(25) + str(witness_commitment_hex),
        "Has witness:".ljust(25) +            str(has_witness),
        "BIP54 timelock:".ljust(25) +         str(timelocked),
    ])


    return {
        "coinb1_txid": coinb1_txid,
        "coinb2_txid": coinb2_txid,
        "coinb1_full": coinb1_full,
        "coinb2_full": coinb2_full,
    }
