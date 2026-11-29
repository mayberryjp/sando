from contextlib import contextmanager
from contextvars import ContextVar


_context = ContextVar("synthetic_detection", default=None)


def is_synthetic():
    return _context.get() is not None


def fail_synthetic(message):
    state = _context.get()
    if state is not None:
        state["error"] = message
        raise RuntimeError(message)


@contextmanager
def synthetic_execution():
    state = {"error": None}
    token = _context.set(state)
    try:
        yield
        if state["error"] is not None:
            raise RuntimeError(state["error"])
    finally:
        _context.reset(token)
