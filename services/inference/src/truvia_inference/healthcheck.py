"""Container HEALTHCHECK without curl: ``python -m truvia_inference.healthcheck``.

Exits 0 when ``GET /health/live`` on the local server answers 200, otherwise 1.
"""

import sys
import urllib.request
from http.client import HTTPException


def main() -> int:
    try:
        # The port the Dockerfile's CMD binds.
        with urllib.request.urlopen("http://127.0.0.1:8000/health/live", timeout=2) as response:
            return 0 if response.status == 200 else 1
    except OSError, HTTPException:  # URLError and HTTPError are OSErrors
        return 1


if __name__ == "__main__":
    sys.exit(main())
