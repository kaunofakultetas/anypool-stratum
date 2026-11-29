############################################################
#  [*] Tests — Bitcoin Runner Loops
#
#  Covers the longpoll loop of families/bitcoin/runner.py
#  when the node answers its longpoll at once. A node holds
#  a longpoll only while the longpollid still names its tip;
#  one that names an older tip is answered on the spot. When
#  create_job() then cuts no job from the answer, the current
#  job — and its longpollid — stays the old one, and
#  re-arming straight away hands the node the same stale id
#  again: a tight loop of template requests that floods the
#  node and the log for as long as the cut keeps failing.
#
#    - an answer that yields no new job waits a poll
#      interval before the loop re-arms
#    - an answer that yields a new job re-arms at once, on
#      the new job's longpollid — the wait costs a real new
#      tip nothing
#    - the job is cut from the template in the answer, with
#      no second request for it
#    - an answer for mempool changes alone (same tip, job
#      kept) re-arms at once too, on the answer's longpollid
#    - job cuts never overlap: one template request at a time
#
#  Used by:
#    - unittest discovery (run inside the stratum container)
############################################################


import asyncio
import unittest

from anypool.families.bitcoin.runner import longpoll_loop
from tests import vectors
from tests.test_connection import quiet
from tests.test_server import FakeNodeRPC, make_server, moved_tip_template


# Longpollids in the node's own format, the tip hash the
# request waits on followed by its mempool counter: the one
# the stored job carries, and the one of the template the
# node serves once its tip moved
STALE_LONGPOLLID = vectors.TEMPLATE["previousblockhash"] + "7"
NEW_LONGPOLLID = "5c" * 32 + "8"








############################################################
# InstantNode
############################################################
#
# A FakeNodeRPC that answers every call at once — the way a
# node answers a longpoll whose longpollid names an old tip:
# one network round trip, no waiting. Each call still yields
# to the event loop once, as a real round trip does, so a
# test can stop a loop that keeps calling it.
#
# Used by:
#   - TestLongpollLoop (below)
############################################################

class InstantNode(FakeNodeRPC):






    ############################################################
    # call
    ############################################################
    #
    # The NodeRPC.call() signature: yields once, then answers
    # as FakeNodeRPC does.
    #
    # Used by:
    #   - families/bitcoin/runner.py — longpoll_loop()
    #   - families/bitcoin/server.py — create_job(), through
    #     _fetch_template()
    #   - families/bitcoin/mweb.py — MwebWatch.observe(), run
    #     when a new tip's job is cut
    ############################################################

    async def call(self, method, params=None, timeout=10.0, wallet=None):
        await asyncio.sleep(0)
        return await super().call(method, params, timeout, wallet)








############################################################
# longpoll_ids
############################################################
#
# The longpollid of every longpoll request the node got, in
# order; plain template requests carry none and are left
# out.
#
# Used by:
#   - TestLongpollLoop (below)
############################################################

def longpoll_ids(node):
    return [params[0]["longpollid"] for params in node.calls_to("getblocktemplate")
            if params and "longpollid" in params[0]]








############################################################
# run_longpoll_for
############################################################
#
# Runs the longpoll loop against the server for the given
# seconds, then stops it.
#
# Used by:
#   - TestLongpollLoop (below)
############################################################

async def run_longpoll_for(server, seconds):
    loop_task = asyncio.ensure_future(longpoll_loop(server))
    await asyncio.sleep(seconds)
    loop_task.cancel()
    await asyncio.gather(loop_task, return_exceptions=True)








############################################################
# TestLongpollLoop
############################################################
#
# How soon the longpoll loop re-arms after the node answers.
############################################################

class TestLongpollLoop(unittest.IsolatedAsyncioTestCase):






    ############################################################
    # test_an_answer_without_a_new_job_waits_before_rearming
    ############################################################
    #
    # The node answers the stale longpollid at once, and the
    # template it serves next is one create_job() refuses (no
    # previousblockhash), so no job is cut. Within a fraction
    # of a second the loop must have asked the node exactly
    # once — the longpoll, whose answer create_job() cuts from —
    # and then be waiting out its poll interval.
    ############################################################

    async def test_an_answer_without_a_new_job_waits_before_rearming(self):
        with quiet():
            server, job = make_server()
        job["template"] = dict(job["template"], longpollid=STALE_LONGPOLLID)
        server.rpc = InstantNode()
        server.rpc.template = {}

        with quiet():
            await run_longpoll_for(server, seconds=0.3)

        self.assertEqual(len(server.rpc.calls_to("getblocktemplate")), 1,
                         "the longpoll loop re-armed at once on a stale longpollid")






    ############################################################
    # test_an_answer_with_a_new_job_rearms_at_once
    ############################################################
    #
    # The node answers because its tip moved, and create_job()
    # cuts the job for the new tip: the loop must re-arm right
    # away, on the new job's longpollid.
    ############################################################

    async def test_an_answer_with_a_new_job_rearms_at_once(self):
        with quiet():
            server, job = make_server()
        job["template"] = dict(job["template"], longpollid=STALE_LONGPOLLID)
        server.rpc = InstantNode()
        server.rpc.template = dict(moved_tip_template("5c" * 32), longpollid=NEW_LONGPOLLID)

        with quiet():
            await run_longpoll_for(server, seconds=0.3)

        self.assertEqual(longpoll_ids(server.rpc)[:2], [STALE_LONGPOLLID, NEW_LONGPOLLID])








    ############################################################
    # test_the_job_is_cut_from_the_answer
    ############################################################
    #
    # The node's answer to the longpoll IS the new tip's
    # template: the job must be cut from it, without a second
    # request that makes the node build and serialize the same
    # template again while the miners wait.
    ############################################################

    async def test_the_job_is_cut_from_the_answer(self):
        with quiet():
            server, job = make_server()
        job["template"] = dict(job["template"], longpollid=STALE_LONGPOLLID)
        server.rpc = InstantNode()
        server.rpc.template = dict(moved_tip_template("5c" * 32), longpollid=NEW_LONGPOLLID)

        with quiet():
            await run_longpoll_for(server, seconds=0.3)

        plain_requests = [p for p in server.rpc.calls_to("getblocktemplate")
                          if not (p and "longpollid" in p[0])]
        self.assertEqual(plain_requests, [])
        self.assertEqual(server.job_manager.current_job["template"]["previousblockhash"], "5c" * 32)
        self.assertEqual(server.job_manager.current_job["template"]["longpollid"], NEW_LONGPOLLID)






    ############################################################
    # test_a_mempool_answer_rearms_at_once
    ############################################################
    #
    # The node also answers when only its mempool changed: same
    # tip, so the current job is kept — and it still carries
    # the old longpollid. The loop must re-arm at once on the
    # answer's id instead of sitting out a poll interval deaf
    # to new blocks.
    ############################################################

    async def test_a_mempool_answer_rearms_at_once(self):
        with quiet():
            server, job = make_server()
        job["template"] = dict(job["template"], longpollid=STALE_LONGPOLLID)
        mempool_longpollid = vectors.TEMPLATE["previousblockhash"] + "9"
        server.rpc = InstantNode()
        server.rpc.template = dict(vectors.TEMPLATE, longpollid=mempool_longpollid)
        server.network_target = vectors.NETWORK_TARGET      # same work: the job is kept

        with quiet():
            await run_longpoll_for(server, seconds=0.3)

        self.assertIs(server.job_manager.current_job, job)
        self.assertEqual(longpoll_ids(server.rpc)[:2], [STALE_LONGPOLLID, mempool_longpollid])








############################################################
# SlowNode
############################################################
#
# A FakeNodeRPC whose template requests take a while, and
# which counts how many are in flight at once.
#
# Used by:
#   - TestJobCuts (below)
############################################################

class SlowNode(FakeNodeRPC):

    def __init__(self):
        super().__init__()
        self.in_flight = 0
        self.most_in_flight = 0

    async def call(self, method, params=None, timeout=10.0, wallet=None):
        if method != "getblocktemplate":
            return await super().call(method, params, timeout, wallet)
        self.in_flight += 1
        self.most_in_flight = max(self.most_in_flight, self.in_flight)
        try:
            await asyncio.sleep(0.05)
            return await super().call(method, params, timeout, wallet)
        finally:
            self.in_flight -= 1








############################################################
# TestJobCuts
############################################################
#
# create_job() called from several places at once — the
# refresh loop, the longpoll loop, a block submission.
############################################################

class TestJobCuts(unittest.IsolatedAsyncioTestCase):






    ############################################################
    # test_job_cuts_never_overlap
    ############################################################
    #
    # Overlapping cuts made the node build and serialize the
    # same template several times at once, and let a cut that
    # fetched before a new tip store its job after the new
    # tip's: one template request at a time.
    ############################################################

    async def test_job_cuts_never_overlap(self):
        with quiet():
            server, _ = make_server()
        server.rpc = SlowNode()
        server.rpc.template = moved_tip_template("5c" * 32)

        with quiet():
            await asyncio.gather(*(server.create_job() for _ in range(3)))

        self.assertEqual(server.rpc.most_in_flight, 1)
        self.assertEqual(len(server.rpc.calls_to("getblocktemplate")), 3)








if __name__ == "__main__":
    unittest.main()
