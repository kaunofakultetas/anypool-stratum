############################################################
#  [*] Tests — Coinbase Builder
#
#  Covers families/bitcoin/coinbase.py. The central assertion:
#  build_coinbase_parts() fed with the block 1777 template
#  must reproduce, byte for byte, the coinb1/coinb2 halves
#  the pool sent to the ASIC that mined the accepted block.
#  Around it, the two encoders the coinbase is written with:
#  the Bitcoin varint and the BIP34 height push.
#
#  TestSoftwareTag covers the anypool OP_RETURN tag, which is
#  off for the rest of the suite (tests/__init__.py).
#
#  TestExtranonce2Size covers the extranonce2 size the pool
#  ships with, pinned to the replayed blocks' 4 bytes for the
#  rest of the suite (tests/__init__.py).
#
#  TestJobNonce covers the per-job nonce the pool puts in
#  every coinbase; the replayed blocks predate it, so the
#  rest of the suite builds coinbases without one.
#
#  TestBip54Timelock covers the coinbase timelock BIP54
#  demands (BTC testnet5), and that every template not
#  listing the rule gets the coinbase it got before.
#
#  Used by:
#    - unittest discovery (run inside the stratum container)
############################################################


import asyncio
import unittest
from unittest import mock

from anypool.families.bitcoin import coinbase
from anypool.families.bitcoin.coinbase import (bip34_height_push, bip54_active, build_coinbase_parts,
                                               op_return_output, to_varint)
from anypool.families.bitcoin.connection import StratumConnection
from anypool.families.bitcoin.shares import validate_share_params
from tests import SHIPPED_EXTRANONCE2_SIZE, vectors
from tests.test_connection import FakeWriter
from tests.test_server import make_server


RELEASE = "20261103"

# Zero value, OP_RETURN, one push of the tag
TAG_OUTPUT = "0000000000000000" + "12" + "6a10" + b"anypool/20261103".hex()








############################################################
# TestToVarint
############################################################
#
# to_varint(), the Bitcoin variable-length integer that
# script lengths, output counts and a block's transaction
# count are written with — each of its four widths, at the
# boundaries where it switches.
############################################################

class TestToVarint(unittest.TestCase):






    ############################################################
    # test_encoding_ranges
    ############################################################
    #
    # All four encoding ranges of the Bitcoin varint.
    ############################################################

    def test_encoding_ranges(self):
        self.assertEqual(to_varint(0), "00")
        self.assertEqual(to_varint(252), "fc")
        self.assertEqual(to_varint(253), "fdfd00")
        self.assertEqual(to_varint(65535), "fdffff")
        self.assertEqual(to_varint(65536), "fe00000100")
        self.assertEqual(to_varint(0x100000000), "ff0000000001000000")








############################################################
# TestBip34HeightPush
############################################################
#
# bip34_height_push(), the push of the block height that
# BIP34 makes the coinbase scriptSig open with: the real
# block's push, and the CScriptNum encoding's corner cases.
############################################################

class TestBip34HeightPush(unittest.TestCase):






    ############################################################
    # test_block_1777_height
    ############################################################
    #
    # Block 1777's height push, as seen at the end of the real
    # coinb1: a length byte of two, then the height in
    # little-endian byte order.
    ############################################################

    def test_block_1777_height(self):
        self.assertEqual(bip34_height_push(1777).hex(), "02f106")






    ############################################################
    # test_corner_cases
    ############################################################
    #
    # CScriptNum corner cases: zero, and the sign-bit padding
    # byte when the top byte has its high bit set.
    ############################################################

    def test_corner_cases(self):
        self.assertEqual(bip34_height_push(0), b"\x00")
        self.assertEqual(bip34_height_push(1).hex(), "0101")
        # 128 has the high bit set -> needs a 0x00 padding byte
        self.assertEqual(bip34_height_push(128).hex(), "028000")
        self.assertEqual(bip34_height_push(255).hex(), "02ff00")
        self.assertEqual(bip34_height_push(256).hex(), "020001")








############################################################
# TestBuildCoinbaseParts
############################################################
#
# build_coinbase_parts() against block 1777's real coinbase
# in both serializations, and the two collapsing into one
# when the template carries no witness commitment.
############################################################

class TestBuildCoinbaseParts(unittest.TestCase):






    ############################################################
    # test_block_1777_parts
    ############################################################
    #
    # Byte-for-byte reproduction of the coinbase halves that
    # built KNF block 1777 (both txid and witness variants).
    ############################################################

    def test_block_1777_parts(self):
        parts = build_coinbase_parts(vectors.TEMPLATE)

        self.assertEqual(parts["coinb1_txid"], vectors.COINB1)
        self.assertEqual(parts["coinb2_txid"], vectors.COINB2)
        self.assertEqual(parts["coinb1_full"], vectors.COINB1_FULL)

        # The witness variant of coinb2 is coinb2 with the witness
        # stack (0x01 items, one 32-byte reserved value) inserted
        # right before the 4-byte locktime
        witness_stack = "01200000000000000000000000000000000000000000000000000000000000000000"
        expected_coinb2_full = vectors.COINB2[:-8] + witness_stack + vectors.COINB2[-8:]
        self.assertEqual(parts["coinb2_full"], expected_coinb2_full)






    ############################################################
    # test_no_witness_template
    ############################################################
    #
    # Without a witness commitment in the template, the txid and
    # full serializations must be identical (non-segwit block).
    ############################################################

    def test_no_witness_template(self):
        template = dict(vectors.TEMPLATE)
        del template["default_witness_commitment"]

        parts = build_coinbase_parts(template)

        self.assertEqual(parts["coinb1_txid"], parts["coinb1_full"])
        self.assertEqual(parts["coinb2_txid"], parts["coinb2_full"])








############################################################
# coinbase_outputs
############################################################
#
# The outputs of a whole coinbase (either serialization),
# each as hex.
#
# Used by:
#   - TestSoftwareTag (below)
############################################################

def coinbase_outputs(transaction_hex):
    data = bytes.fromhex(transaction_hex)

    def varint(at):
        first = data[at]
        if first < 0xfd:
            return first, at + 1
        width = {0xfd: 2, 0xfe: 4, 0xff: 8}[first]
        return int.from_bytes(data[at + 1:at + 1 + width], "little"), at + 1 + width

    at = 4
    if data[at:at + 2] == b"\x00\x01":
        at += 2
    _, at = varint(at)
    at += 36
    script_length, at = varint(at)
    at += script_length + 4

    count, at = varint(at)
    outputs = []
    for _ in range(count):
        start = at
        script_length, at = varint(at + 8)
        at += script_length
        outputs.append(data[start:at].hex())
    return outputs








############################################################
# whole_coinbase
############################################################
#
# One serialization of the coinbase, completed with block
# 1777's extranonces.
#
# Used by:
#   - TestSoftwareTag (below)
############################################################

def whole_coinbase(parts, variant):
    return parts[f"coinb1_{variant}"] + vectors.EXTRANONCE1 + vectors.EXTRANONCE2 + parts[f"coinb2_{variant}"]








############################################################
# TestSoftwareTag
############################################################
#
# The anypool tag output, switched on for each case.
############################################################

class TestSoftwareTag(unittest.TestCase):






    ############################################################
    # setUp
    ############################################################
    #
    # Tag on, at RELEASE.
    ############################################################

    def setUp(self):
        for patch in (mock.patch.object(coinbase, "SOFTWARE_TAG", "anypool"),
                      mock.patch("anypool.config.ANYPOOL_RELEASE", RELEASE)):
            patch.start()
            self.addCleanup(patch.stop)






    ############################################################
    # test_the_tag_sits_between_the_payout_and_the_commitment
    ############################################################
    #
    # Payout, tag, then the witness commitment, still last.
    ############################################################

    def test_the_tag_sits_between_the_payout_and_the_commitment(self):
        outputs = coinbase_outputs(whole_coinbase(build_coinbase_parts(vectors.TEMPLATE), "txid"))
        commitment = vectors.TEMPLATE["default_witness_commitment"]

        self.assertEqual(len(outputs), 3)
        self.assertIn(outputs[0], vectors.COINB2)
        self.assertEqual(outputs[1], TAG_OUTPUT)
        self.assertEqual(outputs[2], "0000000000000000" + to_varint(len(commitment) // 2) + commitment)






    ############################################################
    # test_both_serializations_carry_the_tag
    ############################################################
    #
    # In what miners hash and in what the node receives.
    ############################################################

    def test_both_serializations_carry_the_tag(self):
        parts = build_coinbase_parts(vectors.TEMPLATE)

        self.assertEqual(coinbase_outputs(whole_coinbase(parts, "full")),
                         coinbase_outputs(whole_coinbase(parts, "txid")))
        self.assertIn(TAG_OUTPUT, parts["coinb2_txid"])






    ############################################################
    # test_a_coinbase_without_witness_carries_the_tag_last
    ############################################################
    #
    # Without segwit: payout, then tag.
    ############################################################

    def test_a_coinbase_without_witness_carries_the_tag_last(self):
        template = dict(vectors.TEMPLATE)
        del template["default_witness_commitment"]

        outputs = coinbase_outputs(whole_coinbase(build_coinbase_parts(template), "txid"))

        self.assertEqual(len(outputs), 2)
        self.assertEqual(outputs[1], TAG_OUTPUT)






    ############################################################
    # test_the_tag_names_the_release_the_image_was_built_as
    ############################################################
    #
    # The tag names ANYPOOL_RELEASE (dev for a local build).
    ############################################################

    def test_the_tag_names_the_release_the_image_was_built_as(self):
        with mock.patch("anypool.config.ANYPOOL_RELEASE", "dev"):
            parts = build_coinbase_parts(vectors.TEMPLATE)

        self.assertIn(op_return_output(b"anypool/dev"), parts["coinb2_txid"])
        self.assertNotIn(b"anypool/20261103".hex(), parts["coinb2_txid"])






    ############################################################
    # test_a_tag_too_long_for_one_push_is_refused
    ############################################################
    #
    # More than one direct push (75 bytes) is refused.
    ############################################################

    def test_a_tag_too_long_for_one_push_is_refused(self):
        self.assertEqual(op_return_output(b"x" * 75)[16:22], "4d6a4b")
        with self.assertRaises(ValueError):
            op_return_output(b"x" * 76)








############################################################
# TestExtranonce2Size
############################################################
#
# The extranonce2 size the pool ships with, switched on for
# each case: big enough for the rental proxies, and the same
# size in what mining.subscribe announces, the room the
# coinbase leaves and what mining.submit must carry.
############################################################

class TestExtranonce2Size(unittest.IsolatedAsyncioTestCase):






    ############################################################
    # setUp
    ############################################################
    #
    # The shipped size on, in place of the suite's 4 bytes.
    ############################################################

    def setUp(self):
        patch = mock.patch.object(coinbase, "EXTRANONCE2_SIZE", SHIPPED_EXTRANONCE2_SIZE)
        patch.start()
        self.addCleanup(patch.stop)






    ############################################################
    # test_the_size_suits_rental_proxies
    ############################################################
    #
    # Braiins Hashpower refuses a pool with fewer than 7 bytes;
    # a cgminer-based ASIC takes at most 8.
    ############################################################

    def test_the_size_suits_rental_proxies(self):
        self.assertGreaterEqual(SHIPPED_EXTRANONCE2_SIZE, 7)
        self.assertLessEqual(SHIPPED_EXTRANONCE2_SIZE, 8)






    ############################################################
    # test_subscribe_announces_the_size
    ############################################################
    #
    # The third entry of the mining.subscribe result.
    ############################################################

    async def test_subscribe_announces_the_size(self):
        server, _ = make_server()
        writer = FakeWriter()
        connection = StratumConnection(asyncio.StreamReader(), writer, server)

        await connection.process_message({"id": 1, "method": "mining.subscribe", "params": ["test-miner/1.0"]})

        self.assertEqual(writer.frames[0]["id"], 1)
        self.assertEqual(writer.frames[0]["result"][2], SHIPPED_EXTRANONCE2_SIZE)






    ############################################################
    # test_the_coinbase_leaves_room_for_the_size
    ############################################################
    #
    # Completed with an extranonce2 of the shipped size, the
    # coinbase must still parse: a scriptSig length that left
    # room for fewer bytes would shift every output after it.
    ############################################################

    def test_the_coinbase_leaves_room_for_the_size(self):
        parts = build_coinbase_parts(vectors.TEMPLATE)
        extranonce2 = "00" * SHIPPED_EXTRANONCE2_SIZE
        commitment = vectors.TEMPLATE["default_witness_commitment"]

        for variant in ("txid", "full"):
            transaction = parts[f"coinb1_{variant}"] + vectors.EXTRANONCE1 + extranonce2 + parts[f"coinb2_{variant}"]
            outputs = coinbase_outputs(transaction)

            self.assertEqual(len(outputs), 2)
            self.assertIn(outputs[0], vectors.COINB2)
            self.assertEqual(outputs[1], "0000000000000000" + to_varint(len(commitment) // 2) + commitment)






    ############################################################
    # test_a_share_must_carry_the_size
    ############################################################
    #
    # mining.submit with an extranonce2 of the shipped size
    # passes the parameter check; the old 4 bytes do not.
    ############################################################

    def test_a_share_must_carry_the_size(self):
        def share(extranonce2):
            return ["x", "00000001", extranonce2, vectors.SHARE_NTIME, vectors.SHARE_NONCE]

        self.assertTrue(validate_share_params(share("00" * SHIPPED_EXTRANONCE2_SIZE)))
        self.assertFalse(validate_share_params(share("00" * 4)))








############################################################
# TestJobNonce
############################################################
#
# The 4-byte job nonce build_coinbase_parts() puts between
# the height push and the extranonces.
############################################################

class TestJobNonce(unittest.TestCase):






    ############################################################
    # test_the_nonce_follows_the_height_push
    ############################################################
    #
    # coinb1 ends with the height push and the nonce; coinb2,
    # everything after the extranonces, is untouched.
    ############################################################

    def test_the_nonce_follows_the_height_push(self):
        plain = build_coinbase_parts(vectors.TEMPLATE)
        parts = build_coinbase_parts(vectors.TEMPLATE, "a1b2c3d4")
        height_push = bip34_height_push(vectors.TEMPLATE["height"]).hex()

        for variant in ("txid", "full"):
            self.assertTrue(parts[f"coinb1_{variant}"].endswith(height_push + "a1b2c3d4"))
            self.assertEqual(parts[f"coinb2_{variant}"], plain[f"coinb2_{variant}"])






    ############################################################
    # test_the_scriptsig_length_counts_the_nonce
    ############################################################
    #
    # Completed with the extranonces, the coinbase must still
    # parse: a scriptSig length that left out the nonce would
    # shift every output after it.
    ############################################################

    def test_the_scriptsig_length_counts_the_nonce(self):
        parts = build_coinbase_parts(vectors.TEMPLATE, "a1b2c3d4")
        commitment = vectors.TEMPLATE["default_witness_commitment"]

        for variant in ("txid", "full"):
            outputs = coinbase_outputs(whole_coinbase(parts, variant))

            self.assertEqual(len(outputs), 2)
            self.assertIn(outputs[0], vectors.COINB2)
            self.assertEqual(outputs[1], "0000000000000000" + to_varint(len(commitment) // 2) + commitment)






    ############################################################
    # test_a_nonce_that_is_not_4_bytes_is_refused
    ############################################################
    #
    # The layout has room for exactly 4 bytes.
    ############################################################

    def test_a_nonce_that_is_not_4_bytes_is_refused(self):
        for nonce in ("a1b2c3", "a1b2c3d4e5"):
            with self.assertRaises(ValueError):
                build_coinbase_parts(vectors.TEMPLATE, nonce)








############################################################
# coinbase_sequence_and_locktime
############################################################
#
# The input sequence and the locktime of a whole coinbase
# (either serialization), as integers. A coinbase has one
# input and a scriptSig of at most 100 bytes, so both its
# input count and its script length are a single byte.
#
# Used by:
#   - TestBip54Timelock (below)
############################################################

def coinbase_sequence_and_locktime(transaction_hex):
    data = bytes.fromhex(transaction_hex)

    at = 4
    if data[at:at + 2] == b"\x00\x01":
        at += 2
    at += 1 + 36
    at += 1 + data[at]

    sequence = int.from_bytes(data[at:at + 4], "little")
    locktime = int.from_bytes(data[-4:], "little")
    return sequence, locktime








# The rules a BTC testnet5 node lists in its template (Bitcoin
# Core PR #35861, 2026-11-29): BIP54 active as
# "!consensuscleanup"
TESTNET5_RULES = ["csv", "!segwit", "taproot", "!consensuscleanup"]

# Rules of templates without BIP54: Bitcoin Core on mainnet,
# testnet3 and testnet4, and a Litecoin-family node with MWEB
OTHER_RULES = (
    ["csv", "!segwit", "taproot"],
    ["csv", "!segwit", "testdummy", "taproot", "mweb"],
)








############################################################
# TestBip54Timelock
############################################################
#
# The BIP54 coinbase timelock: nLockTime at height - 1 and a
# non-final sequence where the template lists the rule, the
# untouched coinbase everywhere else.
############################################################

class TestBip54Timelock(unittest.TestCase):






    ############################################################
    # test_the_rule_is_read_from_the_template
    ############################################################
    #
    # With or without the "!" prefix; absent, empty or None
    # rules (old daemons) mean no BIP54.
    ############################################################

    def test_the_rule_is_read_from_the_template(self):
        self.assertTrue(bip54_active({"rules": TESTNET5_RULES}))
        self.assertTrue(bip54_active({"rules": ["consensuscleanup"]}))

        for rules in OTHER_RULES:
            self.assertFalse(bip54_active({"rules": rules}))
        self.assertFalse(bip54_active({"rules": []}))
        self.assertFalse(bip54_active({"rules": None}))
        self.assertFalse(bip54_active({}))






    ############################################################
    # test_the_coinbase_is_timelocked_to_its_block
    ############################################################
    #
    # Under BIP54: sequence 0xfffffffe and nLockTime height - 1
    # in both serializations; coinb1 and the outputs are the
    # same as without it.
    ############################################################

    def test_the_coinbase_is_timelocked_to_its_block(self):
        template = dict(vectors.TEMPLATE, rules=TESTNET5_RULES)
        plain = build_coinbase_parts(vectors.TEMPLATE)
        parts = build_coinbase_parts(template)

        for variant in ("txid", "full"):
            whole = whole_coinbase(parts, variant)

            self.assertEqual(coinbase_sequence_and_locktime(whole), (0xfffffffe, template["height"] - 1))
            self.assertEqual(parts[f"coinb1_{variant}"], plain[f"coinb1_{variant}"])
            self.assertEqual(coinbase_outputs(whole), coinbase_outputs(whole_coinbase(plain, variant)))






    ############################################################
    # test_other_templates_keep_their_coinbase
    ############################################################
    #
    # Without the rule, whatever else the template lists, the
    # coinbase is block 1777's, byte for byte: final sequence,
    # zero locktime.
    ############################################################

    def test_other_templates_keep_their_coinbase(self):
        for rules in (None,) + OTHER_RULES:
            template = dict(vectors.TEMPLATE)
            if rules is not None:
                template["rules"] = rules

            parts = build_coinbase_parts(template)

            self.assertEqual(parts["coinb1_txid"], vectors.COINB1)
            self.assertEqual(parts["coinb2_txid"], vectors.COINB2)
            self.assertEqual(parts["coinb1_full"], vectors.COINB1_FULL)
            self.assertEqual(coinbase_sequence_and_locktime(whole_coinbase(parts, "txid")), (0xffffffff, 0))








if __name__ == "__main__":
    unittest.main()
