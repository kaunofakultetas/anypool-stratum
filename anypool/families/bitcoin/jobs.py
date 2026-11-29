############################################################
#  [*] Mining Jobs
#
#  Everything about the unit of work a miner receives:
#
#    build_job()  — turns a getblocktemplate result into the
#                   job dict that mining.notify is built from
#                   (stratum-ready prevhash, coinbase halves,
#                   merkle branch, version/nbits/ntime).
#
#    JobManager   — remembers every job by its id so a share
#                   can be validated against the EXACT job
#                   the miner worked on, tracks the current
#                   job, and decides whether a fresh template
#                   actually contains new work.
#
#  A job dict carries these keys:
#
#    job_id         — 8-hex-char sequence number
#    prevhash       — word-swapped LE, stratum wire format
#    coinb1/coinb2  — coinbase halves, txid serialization
#    coinb1_full/coinb2_full — with witness, for submission
#    merkle_branch  — sibling hashes proving the coinbase
#    version/nbits/ntime — big-endian hex, as sent to miners
#    height         — block height being mined
#    seen_shares    — every share already submitted for this
#                     job (the duplicate guard)
#    template       — the raw getblocktemplate result (block
#                     submission, longpollid, MWEB data)
#
#  families/bitcoin/server.py additionally snapshots the difficulty
#  state the job was issued under (pool_difficulty,
#  pool_target, network_difficulty, network_target), so a
#  late share is judged against the difficulty the miner was
#  actually given — not the state of a newer job.
#
#  Used by:
#    - families/bitcoin/server.py — create_job() builds and
#      stores jobs, process_share() looks them up
#    - families/bitcoin/connection.py — handle_subscribe()
#      sends the current job
#    - families/bitcoin/runner.py — longpoll_loop() reads the
#      current job's longpollid
############################################################


import time
from typing import Dict, Optional

from anypool import display
from anypool.crypto.hashing import reverse_hex, reverse_hex_4b_chunks, sha256d
from anypool.crypto.merkle import calculate_merkle_branch
from anypool.families.bitcoin import coinbase
from anypool.families.bitcoin.coinbase import build_coinbase_parts


# How many historical jobs to keep around for late shares.
# Anything older is genuinely stale (the chain tip moved) and
# would be rejected anyway; without a cap the dict grows for
# the lifetime of the process.
MAX_STORED_JOBS = 10








############################################################
# stratum_prevhash
############################################################
#
# Converts the previous block hash from the big-endian form
# getblocktemplate reports into the word-swapped form the
# stratum protocol transmits: full byte reversal to LE, then
# each 4-byte word flipped back.
#
# Used by:
#   - build_job() and JobManager.is_same_work() (below) —
#     the latter is create_job()'s "did the tip move?" check
#   - tests/test_server.py — expected follow-up job fields
#   - tests/test_jobs.py — test_stratum_prevhash
############################################################

def stratum_prevhash(prevhash_be: str) -> str:
    prevhash_le = reverse_hex(prevhash_be)
    return reverse_hex_4b_chunks(prevhash_le)








############################################################
# build_job
############################################################
#
# Assembles one complete mining job from a template:
#
#   1. Convert prevhash/version/nbits/ntime into the formats
#      miners expect on the wire.
#   2. Build the coinbase halves (see coinbase.py), carrying
#      job_nonce when given — the pool always gives one
#      (JobManager.next_job_nonce) so no two jobs share a
#      merkle root.
#   3. Compute the merkle branch that proves the coinbase.
#      A placeholder extranonce is used here — the branch is
#      composed of the OTHER transactions' hashes, so it is
#      identical for every miner regardless of extranonce.
#
# Used by:
#   - families/bitcoin/server.py — create_job()
############################################################

def build_job(template: Dict, job_id: str, job_nonce: Optional[str] = None) -> Dict:
    # STEP 1: field conversions for the stratum wire format
    # =====================================================
    prevhash_final = stratum_prevhash(template["previousblockhash"])
    version_be = f"{template['version']:08x}"
    nbits_be = f"{int(template['bits'], 16):08x}"
    ntime_be = f"{template['curtime']:08x}"


    # STEP 2: all template transactions (txids as reported, flipped
    # to LE). Daemons older than Bitcoin Core 0.13 have no "txid"
    # field — for them "hash" is the txid (no segwit, so identical).
    # ==============================================================
    template_txs = template.get("transactions", [])
    template_txids_be = [t.get("txid") or t["hash"] for t in template_txs]
    template_txids_le = [bytes.fromhex(txid)[::-1].hex() for txid in template_txids_be]

    display.debug_box("DEBUG - jobs.build_job()", [
        "Total transactions in template: ".ljust(35) + str(len(template_txs)),
    ])


    # STEP 3: coinbase halves + merkle branch. The placeholder
    # extranonce only fills the coinbase for hashing position 0
    # — the resulting BRANCH does not depend on it.
    # =========================================================
    coinbase_parts = build_coinbase_parts(template, job_nonce)
    placeholder_extranonce1 = "00000000"
    placeholder_extranonce2 = "00" * coinbase.EXTRANONCE2_SIZE
    placeholder_coinbase_hex = coinbase_parts["coinb1_txid"] + placeholder_extranonce1 + placeholder_extranonce2 + coinbase_parts["coinb2_txid"]
    coinbase_txid_le = sha256d(bytes.fromhex(placeholder_coinbase_hex)).hex()

    all_txids_le = [coinbase_txid_le] + template_txids_le
    merkle_branch_le = calculate_merkle_branch(all_txids_le, 0)

    display.debug_box("DEBUG - jobs.build_job() merkle", [
        "Coinbase txid (placeholder): ".ljust(35) + reverse_hex(coinbase_txid_le),
        "All txids: ".ljust(35) +                   str(all_txids_le),
        "Calculated merkle branch: ".ljust(35) +    str(merkle_branch_le),
    ], color="red")


    # STEP 4: the job dict itself
    # ===========================
    return {
        "job_id": job_id,
        "prevhash": prevhash_final,
        "coinb1": coinbase_parts["coinb1_txid"],       # For stratum protocol (TXID version)
        "coinb2": coinbase_parts["coinb2_txid"],       # For stratum protocol (TXID version)
        "coinb1_full": coinbase_parts["coinb1_full"],  # For block submission (with witness)
        "coinb2_full": coinbase_parts["coinb2_full"],  # For block submission (with witness)
        "merkle_branch": merkle_branch_le,
        "version": version_be,
        "nbits": nbits_be,
        "ntime": ntime_be,
        "height": template["height"],

        # Every share submitted for this job, for duplicate
        # detection — pruned together with the job itself
        "seen_shares": set(),

        # Kept whole for block submission (tx data, mweb, ...)
        "template": template,
    }








############################################################
# JobManager
############################################################
#
# The job store of one pool process. Jobs are kept by id,
# oldest first, so a share is always judged against the
# exact job the miner was given — even moments after a
# newer one went out — while anything beyond
# MAX_STORED_JOBS is dropped. It also tracks the current
# job, the one every broadcast and new subscriber gets, and
# the id counter. Each job carries its own duplicate-share
# record, so pruning a job forgets its shares with it.
#
# Used by:
#   - families/bitcoin/server.py — StratumServer owns one:
#     create_job() fills it, process_share() reads it,
#     broadcast_new_job() sends its current job
#   - families/bitcoin/connection.py — handle_subscribe()
#     reads the current job
#   - families/bitcoin/runner.py — longpoll_loop() reads the
#     current job's longpollid
############################################################

class JobManager:






    ############################################################
    # __init__
    ############################################################
    #
    # Starts with an empty job store; job ids are a simple
    # incrementing counter rendered as 8 hex chars.
    #
    # Used by:
    #   - families/bitcoin/server.py — StratumServer.__init__()
    ############################################################

    def __init__(self):
        self.jobs: Dict[str, Dict] = {}
        self.current_job: Optional[Dict] = None
        self.job_seq = 0

        # time.monotonic() when the current job was stored — the
        # wall-clock age current_job_age() reports
        self.current_job_since: Optional[float] = None

        # The last job nonce handed out (next_job_nonce); seeded
        # from the clock so a restarted pool does not hand out
        # the nonces of the run before it
        self.job_nonce = int(time.time())






    ############################################################
    # next_job_id
    ############################################################
    #
    # Hands out the next unique job id: the sequence counter,
    # bumped by one and rendered as 8 zero-padded hex chars.
    #
    # Used by:
    #   - families/bitcoin/server.py — create_job()
    ############################################################

    def next_job_id(self) -> str:
        self.job_seq += 1
        return f"{self.job_seq:08x}"






    ############################################################
    # next_job_nonce
    ############################################################
    #
    # Hands out the next job nonce for the coinbase (see
    # coinbase.py): 4 bytes as 8 hex chars, one up from the
    # last. Job ids restart at 1 with every pool start, so the
    # nonce counts on from the clock instead — no job of this
    # run repeats the coinbase of a job of the run before.
    #
    # Used by:
    #   - families/bitcoin/server.py — create_job()
    ############################################################

    def next_job_nonce(self) -> str:
        self.job_nonce = (self.job_nonce + 1) & 0xffffffff
        return f"{self.job_nonce:08x}"






    ############################################################
    # is_same_work
    ############################################################
    #
    # True when a freshly fetched template describes the work
    # we are already mining: same chain tip, same MWEB data,
    # same network target. The caller then keeps the current
    # job — miners would needlessly restart on identical work
    # — until it grows stale; create_job() re-issues the same
    # work under a new job id then, without asking miners to
    # drop what they are hashing.
    #
    # Used by:
    #   - families/bitcoin/server.py — create_job()
    ############################################################

    def is_same_work(self, template: Dict, current_network_target: Optional[int]) -> bool:
        if self.current_job is None:
            return False

        return (
            self.current_job.get("prevhash") == stratum_prevhash(template["previousblockhash"])
            and self.current_job.get("template").get("mweb") == template.get("mweb")
            and current_network_target == int(template["target"], 16)
        )






    ############################################################
    # store
    ############################################################
    #
    # Registers a new job as the current one and prunes the
    # oldest entries beyond MAX_STORED_JOBS. Old jobs are kept
    # at all so that a share submitted moments after a new job
    # broadcast can still be validated against what the miner
    # actually hashed. Starts the clock current_job_age() reads.
    #
    # Used by:
    #   - families/bitcoin/server.py — create_job()
    ############################################################

    def store(self, job: Dict) -> None:
        self.jobs[job["job_id"]] = job
        self.current_job = job
        self.current_job_since = time.monotonic()

        while len(self.jobs) > MAX_STORED_JOBS:
            oldest_id = next(iter(self.jobs))
            del self.jobs[oldest_id]






    ############################################################
    # current_job_age
    ############################################################
    #
    # Seconds since the current job was stored, by the local
    # monotonic clock. Unlike the job's ntime it keeps growing
    # when the node's curtime stands still — on testnet3 the
    # median time past can run an hour ahead of the clock, and
    # getblocktemplate then pins curtime to mintime until the
    # next block.
    #
    # Used by:
    #   - families/bitcoin/server.py — create_job()
    ############################################################

    def current_job_age(self) -> float:
        return time.monotonic() - self.current_job_since






    ############################################################
    # get
    ############################################################
    #
    # Looks a job up by id; None means the job is stale or
    # never existed and the share must be rejected.
    #
    # Used by:
    #   - families/bitcoin/server.py — process_share()
    ############################################################

    def get(self, job_id: str) -> Optional[Dict]:
        return self.jobs.get(job_id)






    ############################################################
    # register_share
    ############################################################
    #
    # Duplicate-share guard. Returns True the FIRST time this
    # exact combination of extranonce1, extranonce2, ntime,
    # nonce and version bits is submitted for the job, False
    # on every resubmission — without this, one winning share
    # could be replayed forever to inflate a miner's
    # accepted-share count. Version bits are part of the key
    # because a version-rolling miner legitimately reuses a
    # nonce under different bits.
    #
    # Used by:
    #   - families/bitcoin/server.py — process_share()
    ############################################################

    def register_share(self, job: Dict, extra_nonce1: str, extra_nonce2: str,
                       ntime: str, nonce: str, version_bits: str = "00000000") -> bool:
        share_key = (extra_nonce1, extra_nonce2, ntime, nonce, version_bits)

        if share_key in job["seen_shares"]:
            return False

        job["seen_shares"].add(share_key)
        return True
