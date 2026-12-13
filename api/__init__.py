"""
The API of Leonis: a thin web wrapper around the engine in src/.

It holds no detection logic, no report logic and no storage. It is an
optional layer: the command line (src/main.py) works without it and without
anything it needs installed.

    engine.py    the one place where the API reaches the engine
    app.py       the application: its endpoints and its answers
    uploads.py   the size limits, and copying an upload into a private temporary file
    forms.py     turning the fields of the upload form into the settings of an analysis
    tests/       the API's own tests

Run it from the leonis/ folder, on this machine only:
    .venv/bin/python -m uvicorn api.app:app --host 127.0.0.1 --port 8000 --timeout-graceful-shutdown 5
"""
