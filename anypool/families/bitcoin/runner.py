############################################################
#  [*] Bitcoin Family — Runner
#
#  The event loops of a Bitcoin-family pool:
#
#    - the TCP listener accepting miner connections on
#      STRATUM_PORT (handled by connection.handle_client)
#    - the job refresh loop polling getblocktemplate every
#      5 seconds (safety net)
#    - the longpoll loop, which keeps a getblocktemplate
#      request hanging at the node so a new chain tip
#      triggers a job cut IMMEDIATELY instead of after up
#      to 5 seconds of hashing stale work
#
#  Used by:
#    - main.py — main() runs run(), picked through
#      families.active()
############################################################


import asyncio

from anypool import coins, config
from anypool.families.bitcoin.connection import handle_client
from anypool.families.bitcoin.server import StratumServer


# Seconds between getblocktemplate polls
JOB_REFRESH_INTERVAL = 5








############################################################
# job_refresh_loop
############################################################
#
# Polls the node forever. create_job() itself decides whether
# the template contains new work, so calling it every few
# seconds is cheap — no new job is cut (and no broadcast is
# sent) unless the work changed or the current job's ntime
# has grown stale (JOB_NTIME_REFRESH_SECONDS in server.py).
#
# Used by:
#   - run() (below)
############################################################

async def job_refresh_loop(server: StratumServer):
    while True:
        await asyncio.sleep(JOB_REFRESH_INTERVAL)
        await server.create_job()








############################################################
# longpoll_loop
############################################################
#
# Instant new-block detection. Every block template carries a
# "longpollid"; sending it back in another getblocktemplate
# call makes the node HOLD that request open and only answer
# once the chain tip moves. The moment it answers we cut a
# new job — from the template in the answer itself, not a
# second request for the same one — so miners stop hashing
# stale work within milliseconds of a new block instead of
# waiting for the next 5-second poll.
#
# IMPORTANT: the longpoll call runs without any timeout, on
# purpose. Bitcoin Core-style nodes never notice a client
# that gives up on a longpoll — the abandoned request keeps
# occupying one of the node's few RPC worker threads
# forever. A client-side timeout therefore leaks one node
# thread per recycle until the whole RPC work queue is
# saturated ("work queue depth exceeded"). Letting the
# request hang indefinitely means exactly ONE node thread is
# ever held by longpoll.
#
# Any error (node restart, dropped connection, no job yet)
# just waits a poll interval and retries — the
# job_refresh_loop keeps the pool alive regardless.
#
# So does an answer that cut no new job. The node holds a
# longpoll only while its longpollid names the current tip;
# when create_job() fails to cut the job for a new tip, the
# current job keeps the old longpollid, which the node
# answers at once — re-arming straight away would be a
# tight loop of template requests for as long as the cut
# keeps failing. An answer that did cut a job re-arms right
# away, on the longpollid of the answer.
#
# Used by:
#   - run() (below)
############################################################

async def longpoll_loop(server: StratumServer):
    longpollid = None

    while True:

        if longpollid is None:
            job = server.job_manager.current_job
            longpollid = job["template"].get("longpollid") if job else None

        if not longpollid:
            await asyncio.sleep(JOB_REFRESH_INTERVAL)
            continue

        try:
            answer = await server.rpc.call(
                "getblocktemplate",
                coins.active().gbt_request(longpollid=longpollid),
                timeout=None,
            )
        except Exception:
            # Node hiccup or dropped connection — just re-arm
            longpollid = None
            await asyncio.sleep(JOB_REFRESH_INTERVAL)
            continue

        # The node answered with a complete template: the tip
        # (probably) moved. Cut the job from that very template —
        # create_job() re-checks and dedupes false alarms.
        template = answer if isinstance(answer, dict) else {}
        job = await server.create_job(template)

        # Re-arm at once on the longpollid the node just answered
        # with. It names the current tip and mempool, so the node
        # holds it — also after an answer for mempool changes
        # alone, whose job (the same work, kept) still carries the
        # old id: re-arming on that one sat out a whole poll
        # interval, deaf to new blocks. Only an answer that cut
        # no job, or carries no new id, waits.
        answered = template.get("longpollid")
        if job and answered and answered != longpollid:
            longpollid = answered
        else:
            longpollid = None
            await asyncio.sleep(JOB_REFRESH_INTERVAL)








############################################################
# run
############################################################
#
# Boot sequence: create the server (prints the startup
# banner) -> cut the initial job -> open the stratum port ->
# run listener, refresh loop and longpoll loop concurrently.
# The node RPC session is closed when they end.
#
# Used by:
#   - main.py — main(), through families.active()
############################################################

async def run():
    server = StratumServer()

    # Cut the initial job so the first miner to connect
    # receives work immediately
    initial_job = await server.create_job()
    if initial_job:
        # Dead call: no miner can be connected before the port
        # opens below, so this returns at once — the first miner
        # gets the job from handle_subscribe() instead
        await server.broadcast_new_job()

    # Open the stratum port for miners
    stratum_server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, server),
        "0.0.0.0",
        config.STRATUM_PORT
    )

    print(f"[SERVER] Ready for connections on port {config.STRATUM_PORT}")

    try:
        await asyncio.gather(
            stratum_server.serve_forever(),
            job_refresh_loop(server),
            longpoll_loop(server)
        )
    finally:
        await server.rpc.close()
