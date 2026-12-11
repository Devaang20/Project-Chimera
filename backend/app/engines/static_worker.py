# Static worker: runs the static engine on one file and prints JSON (started as a separate process)

import json
import sys

from app.engines.static_engine import analyze

if __name__ == "__main__":
    json.dump(analyze(sys.argv[1]), sys.stdout)
