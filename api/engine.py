"""
The one place where the API reaches the engine.

The engine is the code under src/: it reads a log and finds the attacks, and
the command line (src/main.py) is built on it. The API copies nothing from
it. It imports the engine's own modules here, and every other file of the API
uses them through this one:

    from api import engine
    engine.detection.analyze(...)

So the question "which code does the API run?" has one answer, in one file:
the same code the command line runs.
"""

import sys
from pathlib import Path

# The folders, found from where this file lies (leonis/api/engine.py).
PROJECT_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = PROJECT_DIR / "src"

# The engine's modules import each other by plain name ("import parsing").
# That works for the command line because Python puts the folder of the
# script it runs (src/) on its search path. The API is started from another
# place, so nothing has put src/ there: it is done here, once, before the
# imports below. No other line of the API touches the search path.
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

# These imports have to come after the lines above.
import detection  # noqa: E402
import parsing  # noqa: E402
import reporting  # noqa: E402
import selftest  # noqa: E402
import webrules  # noqa: E402

# src/main.py is the command line. The API never runs it; it borrows the
# functions that check what a user typed (a threshold, a year, a login path),
# so that the API refuses exactly what the command line refuses. It is
# imported as `cli`, because "main" says little about what it holds.
import main as cli  # noqa: E402
