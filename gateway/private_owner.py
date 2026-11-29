import os
import socket
import stat
import threading
from pathlib import Path
from urllib.parse import urlsplit

import uvicorn
from starlette.applications import Starlette
from starlette.datastructures import Headers
from starlette.responses import PlainTextResponse


def owner_app(auth, middleware):
    if not auth.owner_origin:
        raise ValueError("A private owner origin is required")
    expected_host = urlsplit(auth.owner_origin).netloc
    app = Starlette(routes=auth.owner_routes(), middleware=middleware)

    async def serve(scope, receive, send):
        if scope["type"] == "http":
            headers = Headers(scope=scope)
            hosts = headers.getlist("host")
            forwarded_hosts = headers.getlist("x-forwarded-host")
            valid_host = (hosts == [expected_host] and forwarded_hosts in ([], [expected_host])
                          or hosts == ["localhost"] and forwarded_hosts == [expected_host])
            if (not valid_host
                    or headers.getlist("tailscale-user-login") != [auth.owner_login]
                    or (scope["method"] == "POST" and headers.getlist("origin") not in ([], [auth.owner_origin]))):
                response = PlainTextResponse("Forbidden", 403, headers={"Cache-Control": "no-store"})
                return await response(scope, receive, send)
            if not scope["path"].startswith(auth.cookie_path):
                return await PlainTextResponse("Not found", 404)(scope, receive, send)
            path = scope["path"][len(auth.owner_prefix):]
            scope = {**scope, "path": path, "raw_path": path.encode("utf-8")}
        return await app(scope, receive, send)

    return serve


def start_owner_server(auth, middleware):
    path = Path(os.environ.get("MCP_OWNER_SOCKET", "/state/owner.sock"))
    if os.path.lexists(path):
        if not stat.S_ISSOCK(path.lstat().st_mode):
            raise ValueError("Owner socket path is already in use")
        path.unlink()
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    os.chmod(path, 0o660)
    config = uvicorn.Config(owner_app(auth, middleware), proxy_headers=False, access_log=False, lifespan="off")
    server = uvicorn.Server(config)
    threading.Thread(target=server.run, kwargs={"sockets": [listener]}, name="private-owner", daemon=True).start()
