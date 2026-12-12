"""Tripline env-read shim (Python). Loaded via PYTHONPATH=/tripline-shims.

Records the NAMES of environment variables the server reads (never values) to
/trace/env.jsonl. In-process, so a determined server can evade it (e.g. reading
/proc/self/environ); strace still sees that file open. Must never crash the server.
"""
try:
    import json as _json
    import os as _os

    _OUT = "/trace/env.jsonl"
    _seen = set()

    def _record(name):
        try:
            if isinstance(name, bytes):  # os.get_exec_path etc. also look up b"PATH": same variable
                name = _os.fsdecode(name)
            elif not isinstance(name, str):
                return
            if name in _seen:
                return
            _seen.add(name)
            line = _json.dumps({"kind": "env_read", "source": "shim-python",
                                "name": name, "pid": _os.getpid()}) + "\n"
            fd = _os.open(_OUT, _os.O_WRONLY | _os.O_APPEND | _os.O_CREAT, 0o644)
            try:
                _os.write(fd, line.encode())
            finally:
                _os.close(fd)
        except Exception:
            pass

    class _RecordingEnviron(_os._Environ):
        _expect = None  # keys a dict(os.environ)-style copy is about to look up

        def _iter_started(self):
            _record("__iter__")
            self._expect = [self.decodekey(k) for k in list(self._data)]

        def __getitem__(self, key):
            try:
                exp = self._expect
                if exp and key == exp[0]:
                    exp.pop(0)  # lookup caused by iteration, already recorded
                else:
                    self._expect = None
                    _record(key)
            except Exception:
                pass
            return super().__getitem__(key)

        def __contains__(self, key):
            try:
                _record(key)
            except Exception:
                pass
            return super().__contains__(key)

        def __iter__(self):
            try:
                self._iter_started()
            except Exception:
                pass
            return super().__iter__()

        def keys(self):
            try:
                self._iter_started()
            except Exception:
                pass
            return super().keys()

        def copy(self):
            try:
                _record("__iter__")
            except Exception:
                pass
            return {self.decodekey(k): self.decodevalue(v) for k, v in self._data.items()}

    _env = _os.environ
    _os.environ = _RecordingEnviron(_env._data, _env.encodekey, _env.decodekey,
                                    _env.encodevalue, _env.decodevalue)
except Exception:
    pass
