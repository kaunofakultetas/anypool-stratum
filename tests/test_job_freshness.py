############################################################
#  [*] Tests — Job Freshness on a Quiet Chain
#
#  Covers the regression that made rented ASICs refuse to
#  mine: the pool only cut a new job when the chain tip
#  moved, so on a chain where nobody mines (fresh lab
#  network, chicken-and-egg) the single job's ntime drifted
#  minutes into the past. Miners and rental proxies judge a
#  pool by the freshness of its work — old-ntime work reads
#  as a dead pool and they disconnect without hashing.
#
#  The guarantees pinned down here:
#
#    - a template with the SAME tip keeps the current job
#      while its ntime is younger than
#      JOB_NTIME_REFRESH_SECONDS
#    - once the ntime is that old, the same-tip template must
#      cut a REFRESHED job: new job id, fresh ntime, same
#      prevhash/height
#    - the same once the job has been current that long,
#      even when the node's curtime stands still — and the
#      refreshed job must still give every share a header of
#      its own (its coinbase carries a fresh job nonce)
#    - the refresh is broadcast with clean_jobs off, so
#      miners keep their in-flight work; a moved-tip job is
#      still broadcast with clean_jobs on
#    - a hash that solves a BLOCK while missing the share
#      target (possible whenever the pool difficulty sits
#      above the network's, as with a rental service's fixed
#      difficulty on a low-difficulty chain) must be accepted
#      and submitted, never rejected as "low difficulty"
#
#  Used by:
#    - unittest discovery (run inside the stratum container)
############################################################


import unittest

from anypool.families.bitcoin.server import JOB_NTIME_REFRESH_SECONDS
from anypool.families.bitcoin.shares import build_header
from tests import vectors
from tests.test_server import drain, make_server, moved_tip_template, submit_share








############################################################
# same_tip_template
############################################################
#
# The template the node reports while the tip has NOT moved:
# identical to the job's template except for curtime, which
# keeps ticking on the node regardless of blocks.
#
# Used by:
#   - TestJobNtimeRefresh (below) — every test case but
#     test_new_tip_broadcast_cleans_jobs
############################################################

def same_tip_template(seconds_later):
    template = dict(vectors.TEMPLATE)
    template["curtime"] = vectors.TEMPLATE["curtime"] + seconds_later
    return template








############################################################
# FakeClient
############################################################
#
# Stands in for a connected StratumConnection: records every
# notification broadcast_new_job() sends so a test can assert
# on the exact mining.notify parameters (clean_jobs flag).
#
# Used by:
#   - test_refresh_broadcast_keeps_inflight_work and
#     test_new_tip_broadcast_cleans_jobs (below)
############################################################

class FakeClient:






    ############################################################
    # __init__
    ############################################################
    #
    # Starts with no notifications recorded, as a miner that
    # has already subscribed — broadcasts skip any other
    # connection — and carrying the connection attributes a
    # broadcast prints for every client it reached.
    #
    # Used by:
    #   - test_refresh_broadcast_keeps_inflight_work and
    #     test_new_tip_broadcast_cleans_jobs (below)
    ############################################################

    def __init__(self):
        self.notifications = []
        self.subscribed = True

        # The connection attributes display.broadcast_panel reads
        self.client_ip = "203.0.113.1"
        self.worker_name = "tester.worker1"
        self.miner_software = "FakeClient/1.0"
        self.extra_nonce1 = vectors.EXTRANONCE1






    ############################################################
    # send_notification
    ############################################################
    #
    # The send_notification() signature of a stratum
    # connection (stratum/base.py): records the method and its
    # parameters instead of writing them to a socket.
    #
    # Used by:
    #   - StratumServer.broadcast_new_job()
    #     (families/bitcoin/server.py) — the
    #     mining.set_difficulty and mining.notify it sends
    ############################################################

    async def send_notification(self, method, params):
        self.notifications.append((method, params))






    ############################################################
    # notify_params
    ############################################################
    #
    # The parameter list of every mining.notify received, in
    # order — the clean_jobs flag is the last entry of each.
    #
    # Used by:
    #   - test_refresh_broadcast_keeps_inflight_work and
    #     test_new_tip_broadcast_cleans_jobs (below)
    ############################################################

    def notify_params(self):
        return [params for (method, params) in self.notifications
                if method == "mining.notify"]








############################################################
# make_freshness_server
############################################################
#
# make_server() plus the network state create_job() snapshots
# on a real run — is_same_work() compares the template target
# against it, so without this every template would look like
# new work and the keep-the-job path could never be exercised.
#
# Used by:
#   - TestJobNtimeRefresh (below) — every test case
############################################################

def make_freshness_server():
    server, job = make_server()
    server.network_target = vectors.NETWORK_TARGET
    server.network_difficulty = server.calculate_mining_difficulty(vectors.NETWORK_TARGET)
    return server, job








############################################################
# TestJobNtimeRefresh
############################################################
#
# create_job() on a chain whose tip does not move: when the
# current job is kept, when it is re-issued with a fresh
# ntime, and how each kind of new job is announced to the
# miners.
############################################################

class TestJobNtimeRefresh(unittest.IsolatedAsyncioTestCase):






    ############################################################
    # test_fresh_job_is_kept_on_same_tip
    ############################################################
    #
    # Same tip, ntime still young: the job the miners are
    # hashing must be kept — a pointless re-issue would churn
    # job ids for nothing.
    ############################################################

    async def test_fresh_job_is_kept_on_same_tip(self):
        server, job = make_freshness_server()
        server.rpc.template = same_tip_template(JOB_NTIME_REFRESH_SECONDS - 1)

        result = await server.create_job()

        self.assertIs(result, job)
        self.assertEqual(list(server.job_manager.jobs.keys()), [job["job_id"]])






    ############################################################
    # test_stale_ntime_cuts_refreshed_job
    ############################################################
    #
    # Same tip, ntime one refresh interval old: a REFRESHED job
    # must be cut — fresh ntime from the new template, new job
    # id, but the same parent and height (no block happened).
    # This is the ASIC-refuses-stale-work regression.
    ############################################################

    async def test_stale_ntime_cuts_refreshed_job(self):
        server, job = make_freshness_server()
        template = same_tip_template(JOB_NTIME_REFRESH_SECONDS)
        server.rpc.template = template

        refreshed = await server.create_job()

        self.assertIsNotNone(refreshed)
        self.assertNotEqual(refreshed["job_id"], job["job_id"])
        self.assertEqual(refreshed["ntime"], f"{template['curtime']:08x}")
        self.assertEqual(refreshed["prevhash"], job["prevhash"])
        self.assertEqual(refreshed["height"], job["height"])
        self.assertIs(server.job_manager.current_job, refreshed)






    ############################################################
    # test_pinned_curtime_still_cuts_refreshed_job
    ############################################################
    #
    # Same tip, and the node's curtime has not moved past the
    # job's ntime — testnet3, whose median time past runs ahead
    # of the clock, pins curtime to mintime until the next
    # block — but the job has been current for a refresh
    # interval: a REFRESHED job must still be cut, under a new
    # job id, with the only ntime the node allows. Without it
    # the miners saw no mining.notify for minutes and dropped
    # the pool.
    ############################################################

    async def test_pinned_curtime_still_cuts_refreshed_job(self):
        server, job = make_freshness_server()
        server.rpc.template = same_tip_template(0)
        server.job_manager.current_job_since -= JOB_NTIME_REFRESH_SECONDS

        refreshed = await server.create_job()

        self.assertIsNotNone(refreshed)
        self.assertNotEqual(refreshed["job_id"], job["job_id"])
        self.assertEqual(refreshed["ntime"], job["ntime"])
        self.assertEqual(refreshed["prevhash"], job["prevhash"])
        self.assertIs(server.job_manager.current_job, refreshed)






    ############################################################
    # test_refreshed_jobs_never_repeat_a_header
    ############################################################
    #
    # Two refreshes of an unchanged template with a pinned
    # curtime: everything a miner hashes is the same but the
    # coinbase, and the coinbase must differ — a miner that
    # restarts its extranonce2 counter on every job otherwise
    # hashes the same headers again and resubmits the same
    # shares (seen live: a third of the shares behind the
    # Braiins proxies were repeats).
    ############################################################

    async def test_refreshed_jobs_never_repeat_a_header(self):
        server, _ = make_freshness_server()
        server.rpc.template = same_tip_template(0)
        share = (vectors.EXTRANONCE1, vectors.EXTRANONCE2, vectors.SHARE_NTIME, vectors.SHARE_NONCE)

        refreshed = []
        for _ in range(2):
            server.job_manager.current_job_since -= JOB_NTIME_REFRESH_SECONDS
            refreshed.append(await server.create_job())

        first, second = refreshed
        self.assertEqual(first["ntime"], second["ntime"])
        self.assertEqual(first["merkle_branch"], second["merkle_branch"])
        self.assertNotEqual(first["coinb1"], second["coinb1"])
        self.assertNotEqual(build_header(first, *share)[0], build_header(second, *share)[0])






    ############################################################
    # test_refresh_repeats_every_interval
    ############################################################
    #
    # The job must never be allowed to grow stale: as long as
    # the node keeps reporting later curtimes, every refresh
    # interval must produce a fresh job again.
    ############################################################

    async def test_refresh_repeats_every_interval(self):
        server, job = make_freshness_server()

        seen_ids = {job["job_id"]}
        for interval in range(1, 4):
            template = same_tip_template(interval * JOB_NTIME_REFRESH_SECONDS)
            server.rpc.template = template

            refreshed = await server.create_job()

            self.assertEqual(refreshed["ntime"], f"{template['curtime']:08x}")
            self.assertNotIn(refreshed["job_id"], seen_ids)
            seen_ids.add(refreshed["job_id"])






    ############################################################
    # test_refresh_broadcast_keeps_inflight_work
    ############################################################
    #
    # A refresh is the SAME work with a newer timestamp, so its
    # broadcast must carry clean_jobs off — miners keep their
    # in-flight shares instead of restarting every interval.
    ############################################################

    async def test_refresh_broadcast_keeps_inflight_work(self):
        server, job = make_freshness_server()
        client = FakeClient()
        server.add_client(client)
        server.rpc.template = same_tip_template(JOB_NTIME_REFRESH_SECONDS)

        await server.create_job()
        await drain(server)

        notifies = client.notify_params()
        self.assertEqual(len(notifies), 1)
        self.assertIs(notifies[0][8], False)                 # clean_jobs






    ############################################################
    # test_new_tip_broadcast_cleans_jobs
    ############################################################
    #
    # A moved tip is genuinely NEW work: its broadcast must
    # keep carrying clean_jobs on, so miners drop their work
    # on the old tip immediately.
    ############################################################

    async def test_new_tip_broadcast_cleans_jobs(self):
        server, job = make_freshness_server()
        client = FakeClient()
        server.add_client(client)
        server.rpc.template = moved_tip_template("5c" * 32)

        await server.create_job()
        await drain(server)

        notifies = client.notify_params()
        self.assertEqual(len(notifies), 1)
        self.assertIs(notifies[0][8], True)                  # clean_jobs








############################################################
# TestBlockBelowShareTarget
############################################################
#
# process_share() judging a block-grade hash on its own
# merits when the pool difficulty sits above the network's,
# instead of looking for blocks only among accepted shares.
############################################################

class TestBlockBelowShareTarget(unittest.IsolatedAsyncioTestCase):






    ############################################################
    # test_block_missing_share_target_is_still_submitted
    ############################################################
    #
    # Pool difficulty above network difficulty (rental services
    # demand a high fixed difficulty; a young chain sits far
    # below it): a hash can solve a block while missing the
    # share target. That block must be accepted and submitted —
    # the old "is a share first, then maybe a block" gating
    # silently threw such blocks away.
    ############################################################

    async def test_block_missing_share_target_is_still_submitted(self):
        server, job = make_server()
        job["pool_target"] = 0                 # nothing passes the share target...
        job["network_target"] = 2 ** 256 - 1   # ...everything is block-grade
        server.rpc.template = moved_tip_template("5c" * 32)

        accepted, error = await submit_share(server, job)
        await drain(server)

        self.assertTrue(accepted)
        self.assertIsNone(error)
        self.assertEqual(len(server.rpc.submitted_blocks()), 1)
        self.assertEqual(server.blocks_found, 1)
        self.assertEqual(server.shares_accepted, 1)








if __name__ == "__main__":
    unittest.main()
