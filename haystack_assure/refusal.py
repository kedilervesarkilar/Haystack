"""Refusing a request in such a way that the refusal arrives.

The proxies answer only to whoever was given their path. A request to any other path is
refused, and nothing of it is read first: whoever is not let in does not get to make
this process read, hold or wait for what they send.

That leaves a difficulty. A server that answers and closes while the client is still
sending has unread data on the connection, and some systems then reset it: the client
sees a broken connection and never the answer. So the answer is sent first, the sending
side is closed, and what the client goes on sending is taken off the wire and thrown
away, for a bounded time and a bounded amount. How the request framed its body, by
length, in chunks or wrongly, makes no difference, because none of it is interpreted.
"""

from __future__ import annotations

import socket
import time
from http.server import BaseHTTPRequestHandler

# The bounds. A client that takes longer than this over its request, or pauses for
# longer in the middle of it, may still lose the answer: without a bound, anyone who
# is refused could hold a thread of this process for as long as they liked.
_LINGER_SECONDS = 10.0  # how long the rest of a refused request is taken in
_LINGER_BYTES = 64 * 1024 * 1024  # and how much of it
_QUIET_SECONDS = 2.0  # a client that sends nothing for this long is done


def refuse(handler: BaseHTTPRequestHandler, status: int = 403, reason: str = "forbidden") -> None:
    """Answer `status` to a request that is not let in, then discard what follows it."""
    handler.close_connection = True
    try:
        handler.send_error(status, reason)
        handler.wfile.flush()
        connection = handler.connection
        connection.shutdown(socket.SHUT_WR)
        connection.settimeout(_QUIET_SECONDS)
        deadline, left = time.monotonic() + _LINGER_SECONDS, _LINGER_BYTES
        while left > 0 and time.monotonic() < deadline:
            received = connection.recv(min(65536, left))
            if not received:
                break
            left -= len(received)
    except OSError:
        pass  # the client went away or fell silent; there is nobody left to answer
