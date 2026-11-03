############################################################
#  [*] Tests — Job Broadcasts
#
#  Covers how both families push new work to their miners
#  (StratumServer.broadcast_new_job() and
#  CnStratumServer.broadcast_new_jobs()):
#
#    - work goes only to connections that subscribed (logged
#      in, in the CryptoNote dialect). A connection is on the
#      registry from the moment it is accepted, and pushing
#      jobs to a port scanner's silent socket is what kept
#      that socket busy until the kernel gave up on it; in
#      the CryptoNote family every such push also cut a job
#      that took a slot in the job store
#    - a miner that stopped reading holds up neither the
#      other miners' job nor the broadcast itself: the others
#      get the job at once, and the stalled one is dropped
#      once its send has waited SEND_TIMEOUT. A broadcast
#      used to send to one miner after another and wait on
#      each, so one full socket stalled every miner behind it
#      for as long as the peer kept its connection up
#
#  Miners are real connection objects of each dialect,
#  subscribed through their real handshake, writing into the
#  FakeWriter of tests/test_connection.py.
#
#  Used by:
#    - unittest discovery (run inside the stratum container)
############################################################


import asyncio
import unittest
from unittest import mock

from anypool.families.bitcoin.connection import StratumConnection
from anypool.families.cryptonote.connection import CnConnection
from anypool.stratum import base
from tests.test_cn_server import make_server as make_cn_server
from tests.test_connection import LOGIN, SUBSCRIBE, FakeWriter, quiet, until
from tests.test_server import make_server








############################################################
# InsertionOrderedClients
############################################################
#
# A client registry that keeps the order miners joined in.
# The pool's own registry is a set, whose order follows the
# objects' hashes; with this one a test decides which miner
# a broadcast reaches first — the stalled one, so a
# broadcast that waits on each miner in turn shows it on
# every run.
#
# Used by:
#   - TestStalledMiner (below) — the hold-up test cases
############################################################

class InsertionOrderedClients(dict):






    ############################################################
    # add
    ############################################################
    #
    # Registers a miner after every one already there.
    #
    # Used by:
    #   - stratum/base.py — BasePoolServer.add_client()
    ############################################################

    def add(self, client):
        self[client] = True






    ############################################################
    # discard
    ############################################################
    #
    # Forgets a miner, if registered.
    #
    # Used by:
    #   - stratum/base.py — BasePoolServer.remove_client()
    ############################################################

    def discard(self, client):
        self.pop(client, None)








############################################################
# connect
############################################################
#
# A connection of the given class, as the listener accepts
# it — registered with the server, nothing said yet — writing
# into a FakeWriter. Hands back the connection and its
# writer.
#
# Used by:
#   - every test case below
############################################################

def connect(server, connection_class):
    writer = FakeWriter()
    connection = connection_class(asyncio.StreamReader(), writer, server)
    server.add_client(connection)
    return connection, writer








############################################################
# methods_sent
############################################################
#
# The method of every notification a writer carried, in
# order — responses, which have none, left out.
#
# Used by:
#   - every test case below
############################################################

def methods_sent(writer):
    return [sent["method"] for sent in writer.frames if sent.get("method")]








############################################################
# TestBroadcastRecipients
############################################################
#
# Who a broadcast reaches: subscribed miners, and no other
# connection.
############################################################

class TestBroadcastRecipients(unittest.IsolatedAsyncioTestCase):






    ############################################################
    # test_a_bitcoin_job_reaches_only_subscribed_miners
    ############################################################
    #
    # A subscribed miner gets the difficulty and the job; a
    # connection that never sent mining.subscribe has no
    # extranonce1 to use a job with, and gets nothing.
    ############################################################

    async def test_a_bitcoin_job_reaches_only_subscribed_miners(self):
        with quiet():
            server, job = make_server()
            miner, miner_writer = connect(server, StratumConnection)
            probe, probe_writer = connect(server, StratumConnection)
            await miner.process_message(SUBSCRIBE)
            miner_writer.frames.clear()

            await server.broadcast_new_job()

        self.assertEqual(methods_sent(miner_writer), ["mining.set_difficulty", "mining.notify"])
        self.assertEqual(miner_writer.frames[-1]["params"][0], job["job_id"])
        self.assertEqual(probe_writer.frames, [])






    ############################################################
    # test_a_cryptonote_job_reaches_only_logged_in_miners
    ############################################################
    #
    # A logged-in miner gets a fresh job; a connection that
    # never logged in gets none — and no job is cut for it,
    # which would take a slot in the job store.
    ############################################################

    async def test_a_cryptonote_job_reaches_only_logged_in_miners(self):
        with quiet():
            server = make_cn_server()
            miner, miner_writer = connect(server, CnConnection)
            probe, probe_writer = connect(server, CnConnection)
            await miner.process_message(LOGIN)
            miner_writer.frames.clear()

            await server.broadcast_new_jobs()

        self.assertEqual(methods_sent(miner_writer), ["job"])
        self.assertEqual(probe_writer.frames, [])
        self.assertFalse([job for job in server.job_manager.jobs.values() if job["client"] is probe])








############################################################
# TestStalledMiner
############################################################
#
# A miner that subscribed and then stopped reading must
# cost the pool nothing but its own connection.
############################################################

class TestStalledMiner(unittest.IsolatedAsyncioTestCase):






    ############################################################
    # test_a_stalled_bitcoin_miner_does_not_hold_up_the_others
    ############################################################
    #
    # The stalled miner is the first one the broadcast
    # reaches. The healthy miner must still get the job at
    # once, long before the stalled send gives up.
    ############################################################

    async def test_a_stalled_bitcoin_miner_does_not_hold_up_the_others(self):
        with quiet():
            server, job = make_server()
            server.connected_clients = InsertionOrderedClients()
            stalled, stalled_writer = connect(server, StratumConnection)
            healthy, healthy_writer = connect(server, StratumConnection)
            await stalled.process_message(SUBSCRIBE)
            await healthy.process_message(SUBSCRIBE)
            stalled_writer.stalled = True
            healthy_writer.frames.clear()

            broadcast = asyncio.ensure_future(server.broadcast_new_job())
            reached = await until(lambda: "mining.notify" in methods_sent(healthy_writer), within=1.0)
            broadcast.cancel()
            await asyncio.gather(broadcast, return_exceptions=True)

        self.assertTrue(reached, "a miner that stopped reading held up the job for the others")






    ############################################################
    # test_a_stalled_bitcoin_miner_is_dropped
    ############################################################
    #
    # Once its send has waited SEND_TIMEOUT the stalled miner
    # is torn down and taken off the registry, the broadcast
    # finishes, and the healthy miner stays.
    ############################################################

    async def test_a_stalled_bitcoin_miner_is_dropped(self):
        with mock.patch.object(base, "SEND_TIMEOUT", 0.05), quiet():
            server, job = make_server()
            stalled, stalled_writer = connect(server, StratumConnection)
            healthy, healthy_writer = connect(server, StratumConnection)
            await stalled.process_message(SUBSCRIBE)
            await healthy.process_message(SUBSCRIBE)
            stalled_writer.stalled = True

            await asyncio.wait_for(server.broadcast_new_job(), timeout=1.0)

        self.assertTrue(stalled_writer.aborted)
        self.assertNotIn(stalled, server.connected_clients)
        self.assertIn(healthy, server.connected_clients)






    ############################################################
    # test_a_stalled_cryptonote_miner_does_not_hold_up_the_others
    ############################################################
    #
    # The CryptoNote counterpart: the stalled miner comes
    # first, and the healthy one must still get its job at
    # once.
    ############################################################

    async def test_a_stalled_cryptonote_miner_does_not_hold_up_the_others(self):
        with quiet():
            server = make_cn_server()
            server.connected_clients = InsertionOrderedClients()
            stalled, stalled_writer = connect(server, CnConnection)
            healthy, healthy_writer = connect(server, CnConnection)
            await stalled.process_message(LOGIN)
            await healthy.process_message(LOGIN)
            stalled_writer.stalled = True
            healthy_writer.frames.clear()

            broadcast = asyncio.ensure_future(server.broadcast_new_jobs())
            reached = await until(lambda: "job" in methods_sent(healthy_writer), within=1.0)
            broadcast.cancel()
            await asyncio.gather(broadcast, return_exceptions=True)

        self.assertTrue(reached, "a miner that stopped reading held up the job for the others")






    ############################################################
    # test_a_stalled_cryptonote_miner_is_dropped
    ############################################################
    #
    # The CryptoNote counterpart: after SEND_TIMEOUT the
    # stalled miner is torn down and off the registry, and the
    # healthy one stays.
    ############################################################

    async def test_a_stalled_cryptonote_miner_is_dropped(self):
        with mock.patch.object(base, "SEND_TIMEOUT", 0.05), quiet():
            server = make_cn_server()
            stalled, stalled_writer = connect(server, CnConnection)
            healthy, healthy_writer = connect(server, CnConnection)
            await stalled.process_message(LOGIN)
            await healthy.process_message(LOGIN)
            stalled_writer.stalled = True

            await asyncio.wait_for(server.broadcast_new_jobs(), timeout=1.0)

        self.assertTrue(stalled_writer.aborted)
        self.assertNotIn(stalled, server.connected_clients)
        self.assertIn(healthy, server.connected_clients)








if __name__ == "__main__":
    unittest.main()
