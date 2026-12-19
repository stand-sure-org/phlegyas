"""Evaluate an OPA policy compiled to Wasm (``opa build -t wasm``), in-process.

Only ``policy.wasm`` is used, never the bundle (which also carries the Rego source). The
evaluator speaks OPA's Wasm ABI 1.2+ fast path, ``opa_eval``:

    opa_eval(0, entrypoint_id, data, input_addr, input_len, heap_ptr, 0) -> JSON result addr

Fail closed, always: a module that is not Wasm, lacks the OPA exports, needs a host built-in
(``http.send`` and the like: the ``builtins`` export is not empty), runs out of fuel, aborts,
or returns something that is not JSON raises :class:`PolicyError`. Callers treat that as "no
rules". Compiling the module is not fuel-metered; callers bound its size
(``askgate.MAX_WASM_BYTES``). Memory is capped, every evaluation gets a fixed fuel budget, and the heap is reset to
its post-load mark before each call so repeated evaluation never grows it.

``wasmtime`` is imported lazily: only callers that evaluate rules pay for it.
"""

from __future__ import annotations

import json
from typing import Any

MAX_INPUT_BYTES = 64 * 1024
MAX_RESULT_BYTES = 256 * 1024
MAX_MEMORY_PAGES = 256  # 16 MiB
DEFAULT_FUEL = 50_000_000  # per evaluation; the spike's small rules use well under 1%
_LOAD_FUEL = 50_000_000
_REQUIRED_EXPORTS = (
    "opa_eval",
    "opa_malloc",
    "opa_json_parse",
    "opa_json_dump",
    "opa_heap_ptr_get",
    "opa_heap_ptr_set",
    "builtins",
    "entrypoints",
    "opa_wasm_abi_version",
    "opa_wasm_abi_minor_version",
)


class PolicyError(Exception):
    """The module can't be loaded or evaluated; treat as no rules."""


class _Abort(Exception):
    pass


class Policy:
    """One instantiated policy module. Not thread-safe; cheap to build (about 10 ms)."""

    def __init__(self, wasm: bytes, *, fuel: int = DEFAULT_FUEL):
        try:
            import wasmtime
        except ImportError as exc:  # pragma: no cover - the runtime always ships it
            raise PolicyError(f"wasmtime is not installed: {exc}") from exc
        self._w = wasmtime
        self._fuel = fuel
        try:
            config = wasmtime.Config()
            config.consume_fuel = True
            self._store = wasmtime.Store(wasmtime.Engine(config))
            self._store.set_fuel(_LOAD_FUEL)
            module = wasmtime.Module(self._store.engine, bytes(wasm))
            self._instantiate(module)
            self.builtins = self._dump(self._x["builtins"](self._store))
            if self.builtins:
                names = ", ".join(sorted(self.builtins))
                raise PolicyError(f"policy needs host built-ins, refused: {names}")
            eps = self._dump(self._x["entrypoints"](self._store))
            if not isinstance(eps, dict) or not all(isinstance(v, int) for v in eps.values()):
                raise PolicyError("policy entrypoints export is malformed")
            self.entrypoints: dict[str, int] = eps
            self.abi = (
                self._x["opa_wasm_abi_version"].value(self._store),
                self._x["opa_wasm_abi_minor_version"].value(self._store),
            )
            if self.abi[0] != 1 or self.abi[1] < 2:
                raise PolicyError(f"unsupported OPA Wasm ABI {self.abi}")
            self._data = self._parse(b"{}")
            self._heap_mark = self._x["opa_heap_ptr_get"](self._store)
        except PolicyError:
            raise
        except (wasmtime.WasmtimeError, wasmtime.Trap, _Abort, KeyError, TypeError,
                ValueError, AttributeError) as exc:  # fmt: skip
            raise PolicyError(f"policy module refused: {exc}") from exc

    # ------------------------------------------------------------------

    def _instantiate(self, module: Any) -> None:
        w = self._w
        imports = []
        self._mem = None
        for imp in module.imports:
            if imp.module != "env":
                raise PolicyError(f"unexpected import {imp.module}.{imp.name}")
            if imp.name == "memory":
                low = imp.type.limits.min
                if low > MAX_MEMORY_PAGES:
                    raise PolicyError("policy asks for too much memory")
                self._mem = w.Memory(self._store, w.MemoryType(w.Limits(low, MAX_MEMORY_PAGES)))
                imports.append(self._mem)
            elif imp.name == "opa_abort":
                imports.append(w.Func(self._store, imp.type, self._abort, access_caller=False))
            elif imp.name.startswith("opa_builtin") or imp.name == "opa_println":
                imports.append(w.Func(self._store, imp.type, self._no_builtin))
            else:
                raise PolicyError(f"unexpected import env.{imp.name}")
        if self._mem is None:
            raise PolicyError("policy does not import memory")
        instance = w.Instance(self._store, module, imports)
        exports = instance.exports(self._store)
        missing = [name for name in _REQUIRED_EXPORTS if name not in exports]
        if missing:
            raise PolicyError(f"not an OPA policy module (missing {', '.join(missing)})")
        self._x = {name: exports[name] for name in _REQUIRED_EXPORTS}

    def _abort(self, addr: int) -> None:
        raise _Abort(self._cstr(addr, 1024, strict=False))

    @staticmethod
    def _no_builtin(*_args: Any) -> int:
        raise _Abort("policy called a host built-in")

    def _cstr(self, addr: int, limit: int = MAX_RESULT_BYTES, *, strict: bool = True) -> str:
        size = self._mem.data_len(self._store)
        if not 0 < addr < size:
            raise PolicyError("policy returned an address outside its memory")
        raw = bytes(self._mem.read(self._store, addr, min(size, addr + limit + 1)))
        end = raw.find(b"\x00")
        if end < 0:
            if strict:
                raise PolicyError("policy result is too large or unterminated")
            end = limit
        return raw[:end].decode("utf-8", errors="strict" if strict else "replace")

    def _dump(self, value_addr: int) -> Any:
        return json.loads(self._cstr(self._x["opa_json_dump"](self._store, value_addr)))

    def _write(self, data: bytes) -> int:
        addr = self._x["opa_malloc"](self._store, len(data))
        self._mem.write(self._store, data, addr)
        return addr

    def _parse(self, data: bytes) -> int:
        addr = self._x["opa_json_parse"](self._store, self._write(data), len(data))
        if not addr:
            raise PolicyError("policy could not parse its data")
        return addr

    # ------------------------------------------------------------------

    def evaluate(self, entrypoint: str, input_doc: Any) -> Any:
        """The entrypoint's value for ``input_doc``; ``None`` when it is undefined."""
        if entrypoint not in self.entrypoints:
            raise PolicyError(f"policy has no entrypoint {entrypoint!r}")
        data = json.dumps(input_doc, separators=(",", ":")).encode()
        if len(data) > MAX_INPUT_BYTES:
            raise PolicyError("input too large")
        w = self._w
        try:
            self._store.set_fuel(self._fuel)
            self._x["opa_heap_ptr_set"](self._store, self._heap_mark)
            addr = self._write(data)
            heap = self._x["opa_heap_ptr_get"](self._store)
            result = self._x["opa_eval"](
                self._store, 0, self.entrypoints[entrypoint], self._data, addr, len(data), heap, 0
            )
            parsed = json.loads(self._cstr(result))
        except PolicyError:
            raise
        except (w.WasmtimeError, w.Trap, _Abort, ValueError, TypeError) as exc:
            raise PolicyError(f"policy evaluation failed: {exc}") from exc
        if not isinstance(parsed, list):
            raise PolicyError("policy result is not a result set")
        if not parsed:
            return None
        first = parsed[0]
        if not isinstance(first, dict) or "result" not in first:
            raise PolicyError("policy result is malformed")
        return first["result"]
