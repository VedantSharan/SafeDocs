"""Development entry point: `python run.py`.

Debug mode is off unless FLASK_DEBUG=1 is set; the Werkzeug debugger must
never be exposed outside a developer machine.
"""

import os

from safedocs import create_app

app = create_app()


if __name__ == "__main__":
    debug = os.getenv("FLASK_DEBUG", "0").strip().lower() in {"1", "true", "yes", "on"}
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5000")), debug=debug)
