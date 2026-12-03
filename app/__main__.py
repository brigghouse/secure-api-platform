"""Production entry point: `python -m app`.

Runs uvicorn with JSON logs, without its access log (the app logs each request with
its request ID instead) and without the `server` banner.
"""

from __future__ import annotations

import os

import uvicorn

from .observability import LOG_CONFIG


def main() -> None:
    uvicorn.run(
        "app.asgi:app",
        # All interfaces inside the container; which host port reaches it is decided outside.
        host=os.environ.get("HOST", "0.0.0.0"),  # noqa: S104  # nosec B104
        port=int(os.environ.get("PORT", "8000")),
        log_config=LOG_CONFIG,
        access_log=False,
        server_header=False,
        proxy_headers=True,
        # Only trust X-Forwarded-For from these addresses (set to the ingress/proxy range).
        forwarded_allow_ips=os.environ.get("FORWARDED_ALLOW_IPS", "127.0.0.1"),
    )


if __name__ == "__main__":
    main()
