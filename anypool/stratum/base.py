############################################################
#  [*] Shared Stratum Plumbing
#
#  The protocol-neutral half of the miner-facing layer. Both
#  stratum dialects this pool speaks — Bitcoin stratum v1
#  (mining.subscribe/notify/submit) and the CryptoNote
#  dialect (login/getjob/submit) — are newline-delimited
#  JSON-RPC over raw TCP, so everything below the message
#  vocabulary is identical and lives here exactly once:
#
#    BaseStratumConnection — socket lifecycle, line framing,
#        JSON encode/decode, wire debug logging. Subclasses
#        implement process_message() with their dialect.
#
#    BasePoolServer — the connected-client registry, share/
#        block statistics and safe fire-and-forget background
#        tasks. Subclasses add job state and share judgment.
#
#  The stratum port faces the internet, and most of what
#  connects to it is no miner — port scanners, HTTP probes,
#  sockets that never say a word. A connection earns the
#  pool's work and patience only by subscribing: until it
#  does, broadcasts skip it and HANDSHAKE_TIMEOUT runs, and a
#  frame that is no JSON object closes it at once. No peer,
#  subscribed or not, is waited on longer than SEND_TIMEOUT.
#
#  Used by:
#    - families/bitcoin/connection.py, server.py
#    - families/cryptonote/connection.py, server.py
############################################################


import asyncio
import json

from anypool import config


# Seconds from the connect within which a connection must
# subscribe (log in, in the CryptoNote dialect) or be closed,
# whatever else it sends meanwhile. Miners send their
# handshake the moment they connect; what has not subscribed
# this long is a scanner or a dead socket — and as broadcasts
# skip it, no traffic would ever make the kernel notice a
# dead one.
HANDSHAKE_TIMEOUT = 60.0

# Seconds a subscribed miner may stay silent before the read
# loop logs it. Not fatal: at a high pool difficulty a slow
# miner can go this long without a share, and a dead one is
# caught anyway — its broadcasts go unanswered until the
# kernel gives up on the socket.
READ_IDLE_TIMEOUT = 1800.0

# Seconds a send may wait for the peer to take its data. A
# write only waits once the socket's buffers are full, which
# a miner that reads never lets happen; a peer that stopped
# reading would hold its sender forever — a broadcast, or its
# own read loop — so it is torn down instead.
SEND_TIMEOUT = 10.0








############################################################
# BaseStratumConnection
############################################################
#
# One miner's TCP connection with the dialect left out. It
# holds the stream pair, the identity fields the display
# panels read (client_ip, worker_name, miner_software), the
# authorized flag the dialects gate on and the subscribed
# flag their handshakes set; it runs the read loop that
# turns newline-framed JSON into process_message() calls and
# writes every outgoing frame through send_message(). A
# subclass adds only its dialect's state, its
# process_message() and the moment it counts as subscribed —
# the loop, the framing, the deadlines and the cleanup on
# disconnect exist once, here, so both families behave the
# same on the wire.
#
# Used by:
#   - families/bitcoin/connection.py    — StratumConnection
#   - families/cryptonote/connection.py — CnConnection
############################################################

class BaseStratumConnection:






    ############################################################
    # __init__
    ############################################################
    #
    # Binds the connection to its TCP stream. Dialect-specific
    # state (extranonces, rolling masks, client ids) belongs
    # to the subclass __init__.
    #
    # Used by:
    #   - families/bitcoin/connection.py    — StratumConnection.__init__()
    #   - families/cryptonote/connection.py — CnConnection.__init__()
    ############################################################

    def __init__(self, reader, writer, server):
        self.reader = reader
        self.writer = writer
        self.server = server

        self.authorized = False
        self.worker_name = None
        self.miner_software = "Unknown"

        # Set by the dialect once its handshake handed the miner
        # what it needs to work: mining.subscribe in the Bitcoin
        # dialect, a successful login in the CryptoNote one.
        # Broadcasts only go to subscribed connections, and it
        # switches the read deadline from HANDSHAKE_TIMEOUT to
        # READ_IDLE_TIMEOUT.
        self.subscribed = False

        # When HANDSHAKE_TIMEOUT runs out — set as handle() starts
        self.handshake_deadline = None

        self.client_ip = writer.get_extra_info('peername')[0]






    ############################################################
    # handle
    ############################################################
    #
    # The connection's main loop: read one line at a time and
    # dispatch it, until the miner disconnects or the
    # connection breaks or misbehaves. How each read ends
    # decides what comes next:
    #
    #   - a line holding a JSON object goes to
    #     process_message(); a blank line is skipped
    #   - any other frame closes the connection — no miner
    #     sends one; scanners send HTTP requests
    #   - an empty read means the peer closed
    #   - an expired read deadline closes a connection that
    #     has not subscribed by HANDSHAKE_TIMEOUT; a subscribed
    #     miner that went quiet is only logged and read on
    #   - a socket error ends the connection, the kernel's
    #     ETIMEDOUT included (see _read_line)
    #
    # Cleanup always runs: the client leaves the registry and
    # the socket is closed (_close).
    #
    # Used by:
    #   - families/bitcoin/connection.py    — handle_client()
    #   - families/cryptonote/connection.py — handle_client()
    ############################################################

    async def handle(self):
        try:
            self.server.add_client(self)
            self.handshake_deadline = asyncio.get_running_loop().time() + HANDSHAKE_TIMEOUT

            while True:
                try:
                    data = await self._read_line()
                except Exception as conn_error:
                    if "Broken pipe" in str(conn_error) or "Connection reset" in str(conn_error):
                        print(f"[CONNECTION] {self.client_ip} disconnected")
                    else:
                        print(f"[CONNECTION] {self.client_ip} error: {conn_error}")
                    break

                if data is None:
                    if not self.subscribed:
                        print(f"[CONNECTION] {self.client_ip} did not subscribe within "
                              f"{HANDSHAKE_TIMEOUT:g}s, closing")
                        break
                    print(f"[CONNECTION] {self.client_ip} timeout, continuing...")
                    continue

                # Empty read means the client closed the connection
                if not data:
                    print(f"[CONNECTION] {self.client_ip} closed connection")
                    break

                raw_message = data.decode(errors="replace").strip()
                if not raw_message:
                    continue

                if config.DEBUG:
                    print(f"[WIRE-IN ] {self.client_ip} >> {raw_message[:400]}")

                # Undecodable bytes and invalid JSON both raise ValueError
                try:
                    message = json.loads(data.decode())
                except ValueError:
                    message = None
                if not isinstance(message, dict):
                    print(f"[CONNECTION] {self.client_ip} sent a frame that is no JSON object, "
                          f"closing: {raw_message[:200]}")
                    break

                await self.process_message(message)

        except Exception as e:
            print(f"[CONNECTION] {self.client_ip or 'unknown'} handler error: {e}")

        finally:
            # Always deregister and close, whatever happened above
            self.server.remove_client(self)
            await self._close()






    ############################################################
    # _read_line
    ############################################################
    #
    # Waits for the miner's next line — the line, or an empty
    # one once the peer closed — but only until this
    # connection's read deadline: the HANDSHAKE_TIMEOUT
    # deadline fixed at the connect while it has not
    # subscribed, READ_IDLE_TIMEOUT of silence after. An
    # expired deadline comes back as None.
    #
    # That deadline is told apart from a TimeoutError raised
    # by the read itself. Since Python 3.11 that is the same
    # class as the ETIMEDOUT a socket raises once the kernel
    # gave up on an unanswering peer, and the stream keeps the
    # error and raises it again on every later read, at once.
    # Taken for an expired deadline, it turned the read loop
    # into a busy loop that never yielded the event loop and
    # leaked memory on every pass — on 2026-11-03 one scanner's
    # socket froze the LTC testnet pool and grew it past 10 GB.
    # Only an expired deadline is None; the socket's error is
    # raised like any other.
    #
    # Used by:
    #   - handle() (above)
    ############################################################

    async def _read_line(self):
        if self.subscribed:
            timer = asyncio.timeout(READ_IDLE_TIMEOUT)
        else:
            timer = asyncio.timeout_at(self.handshake_deadline)

        try:
            async with timer:
                return await self.reader.readline()
        except TimeoutError:
            if timer.expired():
                return None
            raise






    ############################################################
    # _close
    ############################################################
    #
    # Closes the socket once handle() is done with it. A
    # graceful close flushes what is still buffered first,
    # which a peer that stopped reading never lets finish, so
    # after SEND_TIMEOUT the transport is aborted instead —
    # the connection's task ends either way. A connection
    # whose transport is already going is left as it is.
    #
    # Used by:
    #   - handle() (above) — its cleanup
    ############################################################

    async def _close(self):
        try:
            if not self.writer.is_closing():
                self.writer.close()
                async with asyncio.timeout(SEND_TIMEOUT):
                    await self.writer.wait_closed()

        # The expired wait, or the socket's own TimeoutError
        # surfacing through wait_closed() — the transport goes
        # in both cases
        except TimeoutError:
            self.writer.transport.abort()

        except Exception as e:
            print(f"[CLEANUP] Error closing connection: {e}")






    ############################################################
    # process_message
    ############################################################
    #
    # The dialect: every family connection implements its own
    # method dispatch here.
    #
    # Used by:
    #   - handle() above
    ############################################################

    async def process_message(self, message):
        raise NotImplementedError






    ############################################################
    # send_response
    ############################################################
    #
    # A JSON-RPC response to a request id the miner sent, in
    # the bare id/result/error shape Bitcoin miners expect.
    # CnConnection overrides it: CryptoNote miners want the
    # full JSON-RPC 2.0 envelope.
    #
    # Used by:
    #   - families/bitcoin/connection.py — every handler
    ############################################################

    async def send_response(self, message_id, result=None, error=None):
        await self.send_message({"id": message_id, "result": result, "error": error})






    ############################################################
    # send_notification
    ############################################################
    #
    # A server-pushed JSON-RPC notification (id null). Only
    # the Bitcoin dialect uses these; the CryptoNote dialect
    # pushes its custom job frames through send_message.
    #
    # Used by:
    #   - families/bitcoin/connection.py — set_difficulty +
    #     notify after subscribe
    #   - families/bitcoin/server.py     — _send_job(), for
    #     broadcast_new_job()
    ############################################################

    async def send_notification(self, method, params):
        await self.send_message({"id": None, "method": method, "params": params})






    ############################################################
    # send_message
    ############################################################
    #
    # Serializes one frame as a single JSON line and drains
    # the socket. Send errors are re-raised so callers treat
    # the client as disconnected.
    #
    # The drain waits only while the socket's buffers are
    # full — never for a miner that reads. A peer that stopped
    # reading would keep it waiting forever, and with it a
    # broadcast or the peer's own read loop, so after
    # SEND_TIMEOUT the transport is aborted (which also ends
    # the connection's read loop) and the send fails. A
    # TimeoutError the drain raises itself is the socket's own
    # ETIMEDOUT and is passed on as it is (see _read_line).
    #
    # Used by:
    #   - send_response / send_notification (above)
    #   - families/cryptonote/connection.py — CnConnection's
    #     send_response() override and push_job()
    ############################################################

    async def send_message(self, message):
        try:
            data = json.dumps(message) + "\n"
            if config.DEBUG:
                print(f"[WIRE-OUT] {self.client_ip} << {data.strip()[:400]}")
            self.writer.write(data.encode())

            timer = asyncio.timeout(SEND_TIMEOUT)
            try:
                async with timer:
                    await self.writer.drain()
            except TimeoutError:
                if not timer.expired():
                    raise
                self.writer.transport.abort()
                raise ConnectionError(f"{self.client_ip} took no data for {SEND_TIMEOUT:g}s, dropped") from None

        except Exception as e:
            print(f"[SEND] Failed to send message to client: {e}")
            raise  # Re-raise to let caller handle cleanup








############################################################
# BasePoolServer
############################################################
#
# The family-neutral half of a pool server: the registry of
# connected clients, whose subscribed members every broadcast
# goes to, the lifetime share and block counters, and the
# strong references that keep fire-and-forget background
# tasks alive. Job state, node access and share judgment
# differ per family and live in the subclasses; connections
# join and leave the registry through add_client() and
# remove_client().
#
# Used by:
#   - families/bitcoin/server.py    — StratumServer
#   - families/cryptonote/server.py — CnStratumServer
############################################################

class BasePoolServer:






    ############################################################
    # __init__
    ############################################################
    #
    # Zeroes the client registry, statistics and background-
    # task bookkeeping shared by every family server.
    #
    # Used by:
    #   - families/bitcoin/server.py    — StratumServer.__init__()
    #   - families/cryptonote/server.py — CnStratumServer.__init__()
    ############################################################

    def __init__(self):

        # Lifetime statistics
        self.shares_submitted = 0
        self.shares_accepted = 0
        self.shares_rejected = 0
        self.blocks_found = 0

        # Every accepted connection, subscribed or not — the
        # broadcasts pick their recipients through
        # subscribed_clients()
        self.connected_clients = set()

        # Strong references to in-flight background tasks (block
        # submissions, job broadcasts): the event loop itself only
        # keeps weak ones, so a fire-and-forget task could otherwise
        # be garbage-collected mid-flight.
        self.background_tasks = set()






    ############################################################
    # add_client
    ############################################################
    #
    # Puts a freshly accepted connection on the registry;
    # broadcasts reach it once it has subscribed.
    #
    # Used by:
    #   - BaseStratumConnection.handle() — on connect
    ############################################################

    def add_client(self, client) -> None:
        self.connected_clients.add(client)
        print(f"[CLIENTS] Added client. Total: {len(self.connected_clients)}")






    ############################################################
    # remove_client
    ############################################################
    #
    # Takes a connection off the registry, and so off every
    # later broadcast. Safe to call twice — the disconnect and
    # send-failure paths race.
    #
    # Used by:
    #   - BaseStratumConnection.handle() — cleanup
    #   - families/bitcoin/server.py    — broadcast_new_job(),
    #     when a send fails
    #   - families/cryptonote/server.py — broadcast_new_jobs(),
    #     when a send fails
    ############################################################

    def remove_client(self, client) -> None:
        self.connected_clients.discard(client)
        print(f"[CLIENTS] Removed client. Total: {len(self.connected_clients)}")






    ############################################################
    # subscribed_clients
    ############################################################
    #
    # The connected miners new work goes to: those that
    # finished their dialect's handshake. A connection joins
    # the registry the moment it is accepted, but has no use
    # for work before it subscribes — and pushing work to a
    # scanner's silent socket is what kept such sockets busy
    # until the kernel gave up on them.
    #
    # Used by:
    #   - families/bitcoin/server.py    — create_job(),
    #     broadcast_new_job()
    #   - families/cryptonote/server.py — broadcast_new_jobs()
    ############################################################

    def subscribed_clients(self) -> list:
        return [client for client in self.connected_clients if client.subscribed]






    ############################################################
    # _spawn
    ############################################################
    #
    # Runs a coroutine as a fire-and-forget background task while
    # keeping a strong reference until it finishes — asyncio only
    # holds weak references to tasks, so an unreferenced task can
    # be garbage-collected mid-flight.
    #
    # Used by:
    #   - families/bitcoin/server.py    — create_job() (job
    #     broadcast, MWEB watch), _start_block_submission()
    #   - families/cryptonote/server.py — create_job() (job
    #     broadcast), _start_block_submission()
    ############################################################

    def _spawn(self, coro) -> asyncio.Task:
        task = asyncio.create_task(coro)
        self.background_tasks.add(task)
        task.add_done_callback(self.background_tasks.discard)
        return task






    ############################################################
    # _print_stats
    ############################################################
    #
    # One-line lifetime counters, printed after every processed
    # share and again when a background block submission gets
    # accepted (that is the moment blocks_found moves).
    #
    # Used by:
    #   - families/bitcoin/server.py    — process_share(),
    #     _submit_block_task()
    #   - families/cryptonote/server.py — process_share(),
    #     _submit_block_task()
    ############################################################

    def _print_stats(self) -> None:
        if self.shares_submitted == 0:
            return
        print(f"[STATS] Shares: {self.shares_accepted}/{self.shares_submitted} ({100*self.shares_accepted/self.shares_submitted:.1f}%) | Blocks: {self.blocks_found}")
