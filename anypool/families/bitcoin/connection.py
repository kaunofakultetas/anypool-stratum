############################################################
#  [*] Stratum Client Connection
#
#  One StratumConnection per connected miner. Owns the raw
#  TCP stream and speaks the line-delimited JSON-RPC dialect
#  of the stratum v1 protocol:
#
#    mining.subscribe  — miner announces itself; we answer
#                        with its unique extranonce1 and send
#                        the current difficulty + job
#    mining.configure  — BIP310 extension negotiation; only
#                        version-rolling is ever granted
#    mining.authorize  — miner names its worker
#    mining.submit     — miner submits a share; forwarded to
#                        StratumServer.process_share()
#
#  mining.extranonce.subscribe and mining.suggest_difficulty
#  only get an acknowledgement; any other request is answered
#  with a "not supported" error.
#
#  Framing and connection lifecycle live in the shared base
#  (anypool/stratum/base.py) — this file is only the dialect:
#  message dispatch and the mining.* handlers. All mining
#  decisions (share judgment, targets, job state) belong to
#  server.py; a submit is only turned away here when its
#  params are malformed or its version bits leave the
#  negotiated mask.
#
#  Used by:
#    - families/bitcoin/runner.py — handle_client() is the
#      asyncio.start_server connection callback
############################################################


import random

from anypool import coins
from anypool.families.bitcoin import coinbase
from anypool.families.bitcoin.shares import validate_share_params, version_bits_allowed
from anypool.families.bitcoin.errors import ERROR_OTHER, ERROR_UNAUTHORIZED, ERROR_VERSION_ROLLING
from anypool.stratum.base import BaseStratumConnection








############################################################
# StratumConnection
############################################################
#
# One connected miner as the Bitcoin dialect sees it. The
# shared base owns the socket, the read loop, the worker
# name and the authorized flag; this class adds what
# stratum v1 settles per connection: the subscription id,
# the extranonce1 the server assigned (it makes this
# miner's coinbase, and so its work, unique) and the
# version-rolling mask agreed through mining.configure. It
# keeps no mining state of its own — every share goes to
# the server for its verdict.
#
# Used by:
#   - handle_client() (bottom of this file) — one per
#     accepted TCP connection
############################################################

class StratumConnection(BaseStratumConnection):






    ############################################################
    # __init__
    ############################################################
    #
    # Socket lifecycle and framing come from the shared base;
    # this adds the Bitcoin-dialect state and asks the server
    # for a unique extranonce1 — this is what makes every
    # miner's coinbase (and thus merkle root) distinct.
    #
    # Used by:
    #   - handle_client() (bottom of this file)
    ############################################################

    def __init__(self, reader, writer, server):
        super().__init__(reader, writer, server)

        self.subscription_id = None

        # Unique per connection, prepended to every coinbase
        self.extra_nonce1 = server.next_extranonce1()

        # BIP310 version-rolling mask negotiated via
        # mining.configure (0 when the coin declines rolling).
        # A miner that never asks rolls inside the coin's whole
        # BIP320 mask instead — see allowed_version_mask()
        self.version_rolling_mask = 0
        self.version_rolling_negotiated = False






    ############################################################
    # process_message
    ############################################################
    #
    # Routes one parsed stratum message to its handler.
    # mining.extranonce.subscribe and mining.suggest_difficulty
    # get a plain acknowledgement; an unknown method is logged
    # and, when it carries an id, answered with a "not
    # supported" error, since an unanswered request makes
    # many miners stall. A handler that raises is only
    # logged — the connection carries on.
    #
    # Used by:
    #   - stratum/base.py — BaseStratumConnection.handle()
    ############################################################

    async def process_message(self, message):
        method = message.get("method")
        params = message.get("params", [])
        msg_id = message.get("id")

        try:
            if method == "mining.subscribe":
                await self.handle_subscribe(msg_id, params)
            elif method == "mining.authorize":
                await self.handle_authorize(msg_id, params)
            elif method == "mining.submit":
                await self.handle_submit(msg_id, params)
            elif method == "mining.extranonce.subscribe":
                # Required by proxies like MiningRigRentals: they refuse a
                # pool that leaves this request unanswered. We never change
                # extranonce1 mid-connection, so a plain ACK is sufficient.
                print(f"[EXTRANONCE] {self.client_ip} subscribed to extranonce updates")
                await self.send_response(msg_id, True)
            elif method == "mining.suggest_difficulty":
                # ACK so the miner does not stall waiting for a reply.
                # The pool keeps its own difficulty; the ASIC just needs
                # an answer to move on.
                print(f"[SUGGEST_DIFF] {self.client_ip} suggested difficulty: {params}")
                await self.send_response(msg_id, True)
            elif method == "mining.configure":
                await self.handle_configure(msg_id, params)
            else:
                print(f"[DEBUG] Unknown method from {self.client_ip}: {method}")
                # Never leave a request hanging — an unanswered id makes
                # many miners stall or drop the connection.
                if msg_id is not None:
                    await self.send_response(msg_id, None, [-3, f"Method '{method}' not supported", None])

        except Exception as e:
            print(f"[PROCESS] {self.client_ip} error processing {method}: {e}")






    ############################################################
    # handle_subscribe
    ############################################################
    #
    # The stratum handshake. Replies with the subscription
    # ids, this connection's extranonce1 and the extranonce2
    # size (coinbase.EXTRANONCE2_SIZE — rental proxies need
    # 7 bytes or more), then immediately pushes the current
    # difficulty and job — cutting the first job itself when
    # none exists yet — so the miner can start hashing
    # without waiting for the next broadcast.
    #
    # From the reply on the connection counts as subscribed:
    # broadcasts include it and the handshake deadline is off
    # (stratum/base.py).
    #
    # Used by:
    #   - process_message() (above)
    ############################################################

    async def handle_subscribe(self, msg_id, params):

        # First param is the miner's user agent, e.g. "cpuminer/2.5.1"
        if params and len(params) > 0 and params[0]:
            self.miner_software = params[0]
        print(f"[SUBSCRIBE] {self.client_ip} - {self.miner_software} subscribing")

        self.subscription_id = f"{random.randint(0, 0xffffffff):08x}"
        response = [
            [["mining.set_difficulty", self.subscription_id], ["mining.notify", self.subscription_id]],
            self.extra_nonce1,
            coinbase.EXTRANONCE2_SIZE
        ]

        # Subscribed before the reply goes out: send_response()
        # writes it before it first yields, so a broadcast can
        # only ever follow the extranonce1 the miner needs for it
        self.subscribed = True
        await self.send_response(msg_id, response)

        # Push current difficulty right away
        await self.send_notification("mining.set_difficulty", [self.server.pool_difficulty])

        # Make sure a job exists, then push it
        if not self.server.job_manager.current_job:
            await self.server.create_job()

        job = self.server.job_manager.current_job
        if job:
            job_params = [
                job["job_id"],
                job["prevhash"],       # Already stratum wire format — don't reverse
                job["coinb1"],
                job["coinb2"],
                job["merkle_branch"],
                job["version"],
                job["nbits"],
                job["ntime"],
                True                   # clean_jobs: drop any previous work
            ]
            await self.send_notification("mining.notify", job_params)






    ############################################################
    # handle_configure
    ############################################################
    #
    # BIP310 protocol extension negotiation. version-rolling
    # (AsicBoost) is granted when the active coin allows it:
    # the negotiated mask is the intersection of the miner's
    # requested mask and the coin's mask, and submitted shares
    # may then flip exactly those header version bits. Modern
    # SHA256 ASICs refuse to mine without this.
    #
    # Every other requested extension is declined with false —
    # the spec-correct way to make miners fall back to plain
    # stratum instead of stalling on a missing response.
    #
    # The params are the list of requested extension names,
    # then an object of their parameters; a missing or
    # unreadable version-rolling.mask counts as all 32 bits.
    #
    # Used by:
    #   - process_message() (above)
    ############################################################

    async def handle_configure(self, msg_id, params):
        requested = params[0] if params and isinstance(params[0], list) else []
        options = params[1] if len(params) > 1 and isinstance(params[1], dict) else {}
        print(f"[CONFIGURE] {self.client_ip} requested extensions: {requested}")

        result = {ext: False for ext in requested}

        coin_mask = coins.active().version_rolling_mask
        if "version-rolling" in requested:
            self.version_rolling_negotiated = True
        if "version-rolling" in requested and coin_mask != 0:
            try:
                miner_mask = int(options.get("version-rolling.mask", "ffffffff"), 16)
            except (ValueError, TypeError):
                miner_mask = 0xFFFFFFFF

            self.version_rolling_mask = coin_mask & miner_mask
            result["version-rolling"] = True
            result["version-rolling.mask"] = f"{self.version_rolling_mask:08x}"
            print(f"[CONFIGURE] {self.client_ip} version-rolling granted, mask {self.version_rolling_mask:08x}")

        await self.send_response(msg_id, result)






    ############################################################
    # handle_authorize
    ############################################################
    #
    # Records the worker name. No password check — this pool
    # accepts any worker (fine for a private/teaching pool,
    # do NOT expose publicly as-is).
    #
    # Used by:
    #   - process_message() (above)
    ############################################################

    async def handle_authorize(self, msg_id, params):
        if len(params) >= 1:
            self.worker_name = params[0]
            self.authorized = True
            print(f"[AUTHORIZE] {self.client_ip} authorized worker: {self.worker_name}")
            await self.send_response(msg_id, True)
        else:
            await self.send_response(msg_id, False)






    ############################################################
    # allowed_version_mask
    ############################################################
    #
    # The version bits a share on this connection may roll:
    # the mask agreed in mining.configure when the miner asked
    # for version rolling, else the coin's whole BIP320 mask.
    # Miners and rental proxies that roll without asking exist
    # (a Starminer BM1370 behind MiningRigRentals rolled inside
    # 1fffe000 without ever sending mining.configure, and every
    # one of its shares bounced). build_header() applies the
    # coin's mask either way, so such a share hashes the header
    # the miner hashed; bits outside BIP320 — or any bits on a
    # coin that declines rolling — are still refused.
    #
    # Used by:
    #   - handle_submit() (below)
    ############################################################

    def allowed_version_mask(self) -> int:
        if self.version_rolling_negotiated:
            return self.version_rolling_mask
        return coins.active().version_rolling_mask






    ############################################################
    # handle_submit
    ############################################################
    #
    # Receives one share. Miners that skipped mining.authorize
    # are auto-authorized from the worker name in the submit —
    # some miner software submits before authorizing. After
    # parameter validation the share is judged by the server
    # and the verdict is sent back; rejections carry a standard
    # stratum error tuple so the miner's own log shows WHY
    # (stale job, duplicate, low difficulty, ...).
    #
    # The params are the worker name, job id, extranonce2,
    # ntime and nonce, with the BIP310 version-rolling bits as
    # an optional sixth entry.
    #
    # Used by:
    #   - process_message() (above)
    ############################################################

    async def handle_submit(self, msg_id, params):

        # Auto-authorize if the miner never sent mining.authorize
        if not self.authorized and len(params) >= 1:
            self.worker_name = params[0]
            self.authorized = True

        # Only an empty params list gets here — any submit that
        # names a worker was authorized just above
        if not self.authorized:
            await self.send_response(msg_id, False, ERROR_UNAUTHORIZED)
            return

        if not validate_share_params(params):
            print(f"[SUBMIT] {self.client_ip} rejected malformed submit params: {params}")
            await self.send_response(msg_id, False, ERROR_OTHER)
            return

        worker_name, job_id, extra_nonce2, ntime, nonce = params[:5]

        # Optional 6th param: BIP310 version-rolling bits. They must
        # stay inside the mask negotiated via mining.configure
        # (mask 0 when never negotiated -> only zero bits pass).
        version_bits = params[5] if len(params) == 6 else "00000000"
        if not version_bits_allowed(version_bits, self.allowed_version_mask()):
            print(f"[SUBMIT] {self.client_ip} version bits {version_bits} outside allowed mask {self.allowed_version_mask():08x}")
            await self.send_response(msg_id, False, ERROR_VERSION_ROLLING)
            return

        try:
            accepted, error = await self.server.process_share(
                worker_name, job_id, self.extra_nonce1, extra_nonce2, ntime, nonce,
                version_bits
            )
            await self.send_response(msg_id, accepted, error)
        except Exception as e:
            print(f"[SUBMIT] {self.client_ip} share processing error: {e}")
            await self.send_response(msg_id, False, ERROR_OTHER)








############################################################
# handle_client
############################################################
#
# The asyncio.start_server callback: wraps every accepted
# TCP connection in a StratumConnection and runs its loop
# until disconnect.
#
# Used by:
#   - families/bitcoin/runner.py — run(), as the connection
#     callback of the stratum listener
############################################################

async def handle_client(reader, writer, server):
    connection = StratumConnection(reader, writer, server)
    await connection.handle()
