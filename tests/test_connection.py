############################################################
#  [*] Tests — Miner Connection Lifecycle
#
#  Covers the read loop and the send path every miner
#  connection runs (stratum/base.py), driven through both
#  dialects' connection classes. Pinned down after the
#  outage of 2026-11-03, when one dead socket froze the LTC
#  testnet pool for 23 minutes and grew it past 10 GB:
#
#    - a socket the kernel gave up on (ETIMEDOUT) ends its
#      connection at the first failed read; the stream keeps
#      that error and raises it on every later read, and the
#      loop used to take it for its own idle deadline and
#      read again — forever, never yielding the event loop
#    - a frame that is no JSON object (a port scanner's HTTP
#      request) closes the connection
#    - a connection that has not subscribed (logged in, in
#      the CryptoNote dialect) within HANDSHAKE_TIMEOUT of
#      connecting is closed, however much else it sends
#    - a subscribed miner that stays quiet past
#      READ_IDLE_TIMEOUT stays connected and is still served
#    - a peer that stopped reading is dropped once a reply to
#      it has waited SEND_TIMEOUT, and closing a connection
#      never waits on such a peer for longer
#
#  The dead socket is pinned twice: with the error the
#  transport stores in the stream, and end to end, with a
#  loopback socket the kernel itself times out.
#
#  Used by:
#    - unittest discovery (run inside the stratum container)
#    - tests/test_broadcast.py — imports FakeWriter, the
#      handshakes, quiet() and until()
#    - tests/test_runner.py — imports quiet()
############################################################


import asyncio
import contextlib
import errno
import io
import json
import os
import socket
import unittest
from unittest import mock

from anypool.families.bitcoin.connection import StratumConnection
from anypool.families.cryptonote.connection import CnConnection
from anypool.stratum import base
from tests.test_cn_server import make_server as make_cn_server
from anypool.families.bitcoin.errors import ERROR_VERSION_ROLLING
from tests import vectors
from tests.test_server import make_server


# The request the Infrawatch scanner sent the pools before
# its sockets went silent, as the read loop received it
SCANNER_PROBE = (b"GET / HTTP/1.1\r\n"
                 b"Host: 192.0.2.1\r\n"
                 b"User-Agent: Mozilla/5.0 (compatible; Infrawatch/1.0; +https://infrawat.ch/)\r\n"
                 b"Accept: */*\r\n"
                 b"Connection: close\r\n"
                 b"\r\n")

# Each dialect's handshake — what subscribes a connection
SUBSCRIBE = {"id": 1, "method": "mining.subscribe", "params": ["test-miner/1.0"]}
LOGIN = {"id": 1, "method": "login", "params": {"login": "tester", "pass": "x", "agent": "test-miner/1.0"}}

# A request each dialect answers at any time, by id 2
EXTRANONCE_SUBSCRIBE = {"id": 2, "method": "mining.extranonce.subscribe", "params": []}
KEEPALIVED = {"id": 2, "method": "keepalived", "params": {}}

# How many failed reads ReadCounter allows before it ends the
# stream, so a loop that reads a dead socket again and again
# fails its test instead of hanging the run
RUNAWAY_READS = 1000








############################################################
# quiet
############################################################
#
# Swallows everything the pool prints — startup banners,
# panels, connection log lines — for the duration of a with
# block.
#
# Used by:
#   - the test cases below
#   - tests/test_broadcast.py, test_runner.py — every test
#     case
############################################################

def quiet():
    return contextlib.redirect_stdout(io.StringIO())








############################################################
# frame
############################################################
#
# One message as a miner puts it on the wire: a JSON line.
#
# Used by:
#   - the test cases below
############################################################

def frame(message):
    return json.dumps(message).encode() + b"\n"








############################################################
# until
############################################################
#
# Waits for a condition to come true, checking it every 10
# milliseconds. Hands back whether it did within the given
# seconds, so a regression fails its test instead of hanging
# the run.
#
# Used by:
#   - the test cases below
#   - tests/test_broadcast.py — the stalled-miner test cases
############################################################

async def until(condition, within):
    deadline = asyncio.get_running_loop().time() + within
    while not condition():
        if asyncio.get_running_loop().time() >= deadline:
            return False
        await asyncio.sleep(0.01)
    return True








############################################################
# ended_within
############################################################
#
# Whether a connection's handle() task finished on its own
# within the given seconds. One still running is cancelled —
# twice if need be, as a cleanup stuck in a graceful close
# swallows the first cancellation — so no task outlives its
# test.
#
# Used by:
#   - run_until_closed() (below)
#   - the test cases below that start handle() themselves
############################################################

async def ended_within(task, within):
    done, _ = await asyncio.wait({task}, timeout=within)
    while not task.done():
        task.cancel()
        await asyncio.wait({task}, timeout=1.0)
    return bool(done)








############################################################
# run_until_closed
############################################################
#
# Runs one connection's read loop and hands back whether it
# closed the connection by itself within the given seconds.
#
# Used by:
#   - the test cases below
############################################################

async def run_until_closed(connection, within):
    return await ended_within(asyncio.ensure_future(connection.handle()), within)








############################################################
# bitcoin_connection
############################################################
#
# A Bitcoin-dialect connection on the given stream pair,
# served by a StratumServer that already holds the block 1777
# job (tests/test_server.py).
#
# Used by:
#   - dialects() (below)
#   - the stalled-peer test cases below
############################################################

def bitcoin_connection(reader, writer):
    server, _ = make_server()
    return StratumConnection(reader, writer, server)








############################################################
# cryptonote_connection
############################################################
#
# A CryptoNote-dialect connection on the given stream pair,
# served by a CnStratumServer that already holds the captured
# template (tests/test_cn_server.py).
#
# Used by:
#   - dialects() (below)
############################################################

def cryptonote_connection(reader, writer):
    return CnConnection(reader, writer, make_cn_server())








############################################################
# dialects
############################################################
#
# Both dialects the read loop serves, each with its name, the
# builder of a connection under test, the handshake that
# subscribes it and a request it answers by id 2. The loop is
# shared, so every lifecycle test runs it through both.
#
# Used by:
#   - the test cases below
############################################################

def dialects():
    return (("bitcoin", bitcoin_connection, SUBSCRIBE, EXTRANONCE_SUBSCRIBE),
            ("cryptonote", cryptonote_connection, LOGIN, KEEPALIVED))








############################################################
# FakeWriter
############################################################
#
# Stands in for a connection's asyncio StreamWriter: every
# frame written is kept, decoded, in `frames`. A writer
# marked `stalled` plays a peer that stopped reading — its
# socket buffers are full, so neither drain() nor the flush
# of a graceful close ever finishes — until abort() tears
# the transport down. abort() also ends the connection's
# stream, as a real transport does when it goes.
#
# Used by:
#   - the test cases below
#   - tests/test_broadcast.py — connect()
############################################################

class FakeWriter:






    ############################################################
    # __init__
    ############################################################
    #
    # A writer whose peer still reads, optionally bound to the
    # stream reader its abort() has to end.
    #
    # Used by:
    #   - the test cases below
    #   - tests/test_broadcast.py — connect()
    ############################################################

    def __init__(self, reader=None):
        self.reader = reader
        self.frames = []
        self.stalled = False
        self.closed = False
        self.aborted = False
        self.gone = asyncio.Event()

        # A StreamWriter reaches abort() through its transport;
        # this fake is both
        self.transport = self






    ############################################################
    # get_extra_info
    ############################################################
    #
    # Answers the peer address a connection logs its miner by.
    #
    # Used by:
    #   - stratum/base.py — BaseStratumConnection.__init__()
    ############################################################

    def get_extra_info(self, name):
        return ("203.0.113.9", 40000) if name == "peername" else None






    ############################################################
    # write
    ############################################################
    #
    # Keeps one outgoing frame, decoded.
    #
    # Used by:
    #   - stratum/base.py — BaseStratumConnection.send_message()
    ############################################################

    def write(self, data):
        self.frames.append(json.loads(data))






    ############################################################
    # drain
    ############################################################
    #
    # Returns at once while the peer reads. Once it stalled,
    # waits until the transport is aborted and then fails the
    # way a real drain fails on a lost connection.
    #
    # Used by:
    #   - stratum/base.py — BaseStratumConnection.send_message()
    ############################################################

    async def drain(self):
        if self.stalled:
            await self.gone.wait()
            raise ConnectionResetError("Connection lost")






    ############################################################
    # is_closing
    ############################################################
    #
    # True once the writer was closed or aborted.
    #
    # Used by:
    #   - stratum/base.py — BaseStratumConnection._close()
    #   - the test cases below
    ############################################################

    def is_closing(self):
        return self.closed or self.aborted






    ############################################################
    # close
    ############################################################
    #
    # Starts a graceful close; wait_closed() finishes it.
    #
    # Used by:
    #   - stratum/base.py — BaseStratumConnection._close()
    ############################################################

    def close(self):
        self.closed = True






    ############################################################
    # wait_closed
    ############################################################
    #
    # A graceful close flushes what is still buffered first:
    # immediate while the peer reads, never for a stalled peer
    # — only an abort ends it then.
    #
    # Used by:
    #   - stratum/base.py — BaseStratumConnection._close()
    ############################################################

    async def wait_closed(self):
        if self.stalled:
            await self.gone.wait()






    ############################################################
    # abort
    ############################################################
    #
    # Tears the transport down at once: pending drains and
    # closes give up, and the connection's stream ends.
    #
    # Used by:
    #   - stratum/base.py — through `transport`, by
    #     BaseStratumConnection.send_message() and _close()
    #     once a peer has not taken its data for SEND_TIMEOUT
    ############################################################

    def abort(self):
        self.aborted = True
        self.gone.set()
        if self.reader is not None:
            self.reader.feed_eof()








############################################################
# ReadCounter
############################################################
#
# Wraps a connection's stream reader and counts the reads
# that failed. After RUNAWAY_READS of them it reports the
# stream as ended, so a loop that keeps reading a dead
# socket — without ever yielding, beyond the reach of any
# asyncio timeout — still ends and fails its test.
#
# Used by:
#   - TestDeadSocket (below)
############################################################

class ReadCounter:






    ############################################################
    # __init__
    ############################################################
    #
    # Wraps the reader, with no failed read counted yet.
    #
    # Used by:
    #   - TestDeadSocket (below)
    ############################################################

    def __init__(self, reader):
        self.reader = reader
        self.failed_reads = 0






    ############################################################
    # readline
    ############################################################
    #
    # The wrapped reader's readline(), counting every call
    # that raised.
    #
    # Used by:
    #   - stratum/base.py — BaseStratumConnection._read_line()
    ############################################################

    async def readline(self):
        try:
            return await self.reader.readline()
        except Exception:
            self.failed_reads += 1
            if self.failed_reads >= RUNAWAY_READS:
                return b""
            raise








############################################################
# TestDeadSocket
############################################################
#
# A socket the kernel gave up on must end its connection at
# the first failed read — with the event loop free the whole
# time — however the error reached the stream.
############################################################

class TestDeadSocket(unittest.IsolatedAsyncioTestCase):






    ############################################################
    # test_a_stored_socket_timeout_ends_the_connection
    ############################################################
    #
    # The error recv() raises once the kernel gave up on the
    # peer, stored in the stream as the transport stores it.
    # Since Python 3.11 it is the same class as an expired
    # asyncio deadline; the loop used to take it for one and
    # read again, and the stream raised it again at once —
    # a busy loop that leaked memory on every pass.
    ############################################################

    async def test_a_stored_socket_timeout_ends_the_connection(self):
        for dialect, build, _, _ in dialects():
            with self.subTest(dialect=dialect):
                reader = asyncio.StreamReader()
                reader.set_exception(OSError(errno.ETIMEDOUT, os.strerror(errno.ETIMEDOUT)))
                counter = ReadCounter(reader)
                writer = FakeWriter(reader)

                with quiet():
                    connection = build(counter, writer)
                    await connection.handle()

                self.assertEqual(counter.failed_reads, 1, "the read loop kept reading a dead socket")
                self.assertNotIn(connection, connection.server.connected_clients)
                self.assertTrue(writer.is_closing())






    ############################################################
    # test_a_socket_the_kernel_timed_out_ends_the_connection
    ############################################################
    #
    # The outage end to end, on the loopback: a miner
    # subscribes, then stops reading behind a tiny receive
    # buffer while the pool keeps sending. TCP_USER_TIMEOUT
    # lets the kernel give up on it after 300 milliseconds of
    # a closed window rather than the ~16 minutes of the
    # default retransmission budget the scanners hit; the
    # pool's connection must then end on its first failed
    # read, with the kernel's ETIMEDOUT in its stream.
    ############################################################

    @unittest.skipUnless(hasattr(socket, "TCP_USER_TIMEOUT"), "TCP_USER_TIMEOUT is Linux-only")
    async def test_a_socket_the_kernel_timed_out_ends_the_connection(self):
        loop = asyncio.get_running_loop()
        with quiet():
            server, _ = make_server()
        accepted = loop.create_future()

        async def serve(reader, writer):
            writer.get_extra_info("socket").setsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT, 300)
            counter = ReadCounter(reader)
            accepted.set_result((counter, writer, asyncio.current_task()))
            await StratumConnection(counter, writer, server).handle()

        listener = await asyncio.start_server(serve, "127.0.0.1", 0)
        self.addCleanup(listener.close)

        peer = socket.socket()
        self.addCleanup(peer.close)
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        peer.setblocking(False)

        with quiet():
            await loop.sock_connect(peer, listener.sockets[0].getsockname())
            await loop.sock_sendall(peer, frame(SUBSCRIBE))
            counter, writer, task = await asyncio.wait_for(accepted, timeout=5.0)

            # Far more than the peer's window and both socket buffers
            # hold: the pool's sends pile up until the kernel gives up
            writer.write(b"\n" * (8 << 20))
            await asyncio.wait_for(task, timeout=15.0)

        error = counter.reader.exception()
        self.assertIsInstance(error, TimeoutError)
        self.assertEqual(error.errno, errno.ETIMEDOUT)
        self.assertEqual(counter.failed_reads, 1, "the read loop kept reading a dead socket")
        self.assertEqual(len(server.connected_clients), 0)








############################################################
# TestNonMinerTraffic
############################################################
#
# What connects to a stratum port without being a miner —
# scanners, HTTP probes, sockets that never speak — must not
# keep its connection.
############################################################

class TestNonMinerTraffic(unittest.IsolatedAsyncioTestCase):






    ############################################################
    # test_an_http_request_closes_the_connection
    ############################################################
    #
    # The scanner's HTTP request, after which it went silent:
    # each line used to be logged as invalid JSON and the
    # connection kept, so job broadcasts went to the silent
    # socket until the kernel gave up on it. No miner sends a
    # frame that is no JSON object; the first one closes the
    # connection, and nothing is ever sent to it.
    ############################################################

    async def test_an_http_request_closes_the_connection(self):
        for dialect, build, _, _ in dialects():
            with self.subTest(dialect=dialect):
                reader = asyncio.StreamReader()
                reader.feed_data(SCANNER_PROBE)
                writer = FakeWriter(reader)

                with quiet():
                    connection = build(reader, writer)
                    closed = await run_until_closed(connection, within=1.0)

                self.assertTrue(closed, "the connection stayed open after an HTTP request")
                self.assertNotIn(connection, connection.server.connected_clients)
                self.assertEqual(writer.frames, [])






    ############################################################
    # test_a_connection_that_never_subscribes_is_closed
    ############################################################
    #
    # A socket that connects and says nothing used to be kept
    # forever: the read deadline only logged it and read on.
    # It must be closed once HANDSHAKE_TIMEOUT has passed.
    ############################################################

    async def test_a_connection_that_never_subscribes_is_closed(self):
        for dialect, build, _, _ in dialects():
            with self.subTest(dialect=dialect), mock.patch.object(base, "HANDSHAKE_TIMEOUT", 0.05):
                reader = asyncio.StreamReader()
                writer = FakeWriter(reader)

                with quiet():
                    connection = build(reader, writer)
                    closed = await run_until_closed(connection, within=1.0)

                self.assertTrue(closed, "a connection that never subscribed stayed open")
                self.assertNotIn(connection, connection.server.connected_clients)






    ############################################################
    # test_a_connection_that_talks_but_never_subscribes_is_closed
    ############################################################
    #
    # The handshake deadline runs from the connect, not per
    # read: a peer that keeps sending requests it is answered
    # for, but never subscribes, is closed at the deadline all
    # the same.
    ############################################################

    async def test_a_connection_that_talks_but_never_subscribes_is_closed(self):
        for dialect, build, _, request in dialects():
            with self.subTest(dialect=dialect), mock.patch.object(base, "HANDSHAKE_TIMEOUT", 0.2):
                reader = asyncio.StreamReader()
                writer = FakeWriter(reader)

                async def chatter():
                    while not reader.at_eof():
                        reader.feed_data(frame(request))
                        await asyncio.sleep(0.03)

                with quiet():
                    connection = build(reader, writer)
                    talking = asyncio.ensure_future(chatter())
                    closed = await run_until_closed(connection, within=1.5)
                    talking.cancel()

                self.assertTrue(closed, "a peer that kept talking without subscribing stayed open")
                self.assertTrue(writer.frames)         # it was answered while it lasted








############################################################
# TestQuietMiner
############################################################
#
# The read deadline of a subscribed miner only logs it: at a
# high pool difficulty a slow miner may go a long time
# without a share.
############################################################

class TestQuietMiner(unittest.IsolatedAsyncioTestCase):






    ############################################################
    # test_a_subscribed_miner_outlives_the_idle_deadline
    ############################################################
    #
    # A subscribed miner silent for several READ_IDLE_TIMEOUT
    # periods keeps its connection, and the next request it
    # sends is answered.
    ############################################################

    async def test_a_subscribed_miner_outlives_the_idle_deadline(self):
        for dialect, build, handshake, request in dialects():
            with self.subTest(dialect=dialect), mock.patch.object(base, "READ_IDLE_TIMEOUT", 0.05):
                reader = asyncio.StreamReader()
                writer = FakeWriter(reader)

                with quiet():
                    connection = build(reader, writer)
                    task = asyncio.ensure_future(connection.handle())
                    reader.feed_data(frame(handshake))
                    await asyncio.sleep(0.3)
                    still_open = not task.done()

                    reader.feed_data(frame(request))
                    answered = await until(lambda: any(sent.get("id") == 2 for sent in writer.frames), within=1.0)
                    reader.feed_eof()
                    ended = await ended_within(task, within=1.0)

                self.assertTrue(still_open, "a quiet subscribed miner was dropped")
                self.assertTrue(answered)
                self.assertTrue(ended)








############################################################
# TestStalledPeer
############################################################
#
# A peer that stopped reading must cost its connection, not
# hold it open: no wait on its full socket outlasts
# SEND_TIMEOUT.
############################################################

class TestStalledPeer(unittest.IsolatedAsyncioTestCase):






    ############################################################
    # test_a_reply_the_peer_does_not_take_drops_it
    ############################################################
    #
    # A subscribed miner stops reading, then sends a request:
    # the answer cannot be delivered, and once it has waited
    # SEND_TIMEOUT the connection is torn down — rather than
    # its read loop waiting on the full socket forever.
    ############################################################

    async def test_a_reply_the_peer_does_not_take_drops_it(self):
        with mock.patch.object(base, "SEND_TIMEOUT", 0.05), quiet():
            reader = asyncio.StreamReader()
            writer = FakeWriter(reader)
            connection = bitcoin_connection(reader, writer)
            task = asyncio.ensure_future(connection.handle())

            reader.feed_data(frame(SUBSCRIBE))
            await until(lambda: len(writer.frames) >= 3, within=1.0)
            writer.stalled = True
            reader.feed_data(frame(EXTRANONCE_SUBSCRIBE))
            ended = await ended_within(task, within=1.0)

        self.assertTrue(ended, "the connection waited on a peer that stopped reading")
        self.assertTrue(writer.aborted)
        self.assertNotIn(connection, connection.server.connected_clients)






    ############################################################
    # test_closing_never_waits_on_a_peer_that_stopped_reading
    ############################################################
    #
    # A miner that stopped reading hangs up its own side. The
    # graceful close would flush what is still buffered for
    # it first, which never happens; after SEND_TIMEOUT the
    # transport is aborted and the connection's task ends.
    ############################################################

    async def test_closing_never_waits_on_a_peer_that_stopped_reading(self):
        with mock.patch.object(base, "SEND_TIMEOUT", 0.05), quiet():
            reader = asyncio.StreamReader()
            writer = FakeWriter(reader)
            connection = bitcoin_connection(reader, writer)
            task = asyncio.ensure_future(connection.handle())

            reader.feed_data(frame(SUBSCRIBE))
            await until(lambda: len(writer.frames) >= 3, within=1.0)
            writer.stalled = True
            reader.feed_eof()
            ended = await ended_within(task, within=1.0)

        self.assertTrue(ended, "closing waited on a peer that stopped reading")
        self.assertTrue(writer.aborted)









############################################################
# TestVersionRollingWithoutConfigure
############################################################
#
# Which version bits a share may roll: the mask agreed in
# mining.configure, or — for a miner that never asked — the
# coin's whole BIP320 mask. Each case runs as the BTC pool
# (KNF, the suite's coin, declines rolling) unless it says
# otherwise.
############################################################

class TestVersionRollingWithoutConfigure(unittest.IsolatedAsyncioTestCase):

    # The server and job are built as the suite's pool; only
    # the conversation runs as the given coin. The share is
    # never judged (process_share is a stub): what is under
    # test is whether the version gate lets it through.
    async def submit(self, bits, configure_mask=None, coin="BTC"):
        with quiet():
            server, job = make_server()
        server.process_share = mock.AsyncMock(return_value=(True, None))
        writer = FakeWriter()
        connection = StratumConnection(asyncio.StreamReader(), writer, server)
        with mock.patch("anypool.config.COIN", coin), quiet():
            if configure_mask is not None:
                await connection.process_message({"id": 1, "method": "mining.configure", "params": [
                    ["version-rolling"], {"version-rolling.mask": configure_mask}]})
            await connection.process_message({"id": 2, "method": "mining.submit", "params": [
                "x", job["job_id"], vectors.EXTRANONCE2, vectors.SHARE_NTIME, vectors.SHARE_NONCE, bits]})
        return server.process_share, writer.frames[-1]

    async def test_a_miner_that_never_configured_may_roll_inside_bip320(self):
        process_share, reply = await self.submit("017e4000")
        process_share.assert_awaited_once()
        self.assertIs(reply["result"], True)

    async def test_bits_outside_bip320_are_still_refused(self):
        process_share, reply = await self.submit("20000000")
        process_share.assert_not_awaited()
        self.assertEqual(reply["error"], ERROR_VERSION_ROLLING)

    async def test_a_negotiated_mask_still_binds(self):
        process_share, reply = await self.submit("017e4000", configure_mask="00ffe000")
        process_share.assert_not_awaited()
        self.assertEqual(reply["error"], ERROR_VERSION_ROLLING)

    async def test_a_coin_without_rolling_refuses_any_bits(self):
        process_share, reply = await self.submit("00002000", coin="KNF")
        process_share.assert_not_awaited()
        self.assertEqual(reply["error"], ERROR_VERSION_ROLLING)








if __name__ == "__main__":
    unittest.main()
