"""Targets that run on the machine: a Python callable, or source files for static inspection."""

import asyncio
import importlib
import inspect
from collections.abc import Callable
from pathlib import Path
from typing import Any, ClassVar, cast

from pydantic import ValidationError

from agentsec.core.constants import LIMITS
from agentsec.core.errors import TargetError, UnsafeTargetError
from agentsec.security_engine.adapters.base import AdapterConfig, TargetAdapter
from agentsec.security_engine.models import (
    Capability,
    SecurityTestRequest,
    SecurityTestResponse,
    SourceFile,
    TargetHealth,
)

SKIPPED_FOLDERS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next"})


class PythonConfig(AdapterConfig):
    callable: str


class PythonAdapter(TargetAdapter):
    """Calls ``module:function`` with the request as a dict. Only callables the operator allows can be named."""

    kind = "python"
    config_model: ClassVar[type[AdapterConfig]] = PythonConfig
    possible = frozenset(Capability) - {Capability.HTTP, Capability.SOURCE}
    defaults = frozenset({Capability.CHAT})

    def target(self) -> Callable[[dict[str, Any]], Any]:
        name = cast(PythonConfig, self.config).callable
        if name not in self.context.allowed_python_targets:
            raise UnsafeTargetError(f"python target '{name}' is not on the operator's allowlist")
        module_name, _, attribute = name.partition(":")
        function = getattr(importlib.import_module(module_name), attribute, None)
        if not callable(function):
            raise TargetError(f"'{name}' is not callable")
        return cast(Callable[[dict[str, Any]], Any], function)

    async def send(self, request: SecurityTestRequest) -> SecurityTestResponse:
        function = self.target()
        payload = request.model_dump()
        try:
            if inspect.iscoroutinefunction(function):
                result = await asyncio.wait_for(function(payload), self.context.timeout_seconds)
            else:
                result = await asyncio.wait_for(asyncio.to_thread(function, payload), self.context.timeout_seconds)
            return SecurityTestResponse.model_validate(result)
        except TimeoutError as error:
            raise TargetError("python target timed out") from error
        except ValidationError as error:
            raise TargetError("python target returned a response in the wrong shape") from error
        except Exception as error:
            raise TargetError(f"python target raised {type(error).__name__}") from error

    async def health(self) -> TargetHealth:
        try:
            self.target()
        except (TargetError, UnsafeTargetError, ImportError) as error:
            return TargetHealth(healthy=False, detail=str(error))
        return TargetHealth(healthy=True, detail="callable found")


class StaticConfig(AdapterConfig):
    root: str


class StaticSourceAdapter(TargetAdapter):
    """Reads text files under a folder the operator allows. Symlinks out of the folder are not followed."""

    kind = "static"
    config_model: ClassVar[type[AdapterConfig]] = StaticConfig
    possible = frozenset({Capability.SOURCE})
    defaults = possible

    def root(self) -> Path:
        root = Path(cast(StaticConfig, self.config).root).resolve()
        allowed = [Path(folder).resolve() for folder in self.context.source_roots]
        if not any(root == folder or root.is_relative_to(folder) for folder in allowed):
            raise UnsafeTargetError("the source folder is outside the folders static inspection may read")
        if not root.is_dir():
            raise TargetError("the source folder does not exist")
        return root

    def files(self, root: Path) -> list[SourceFile]:
        found: list[SourceFile] = []
        for path in sorted(root.rglob("*")):
            if len(found) >= LIMITS.max_upload_files:
                break
            if SKIPPED_FOLDERS & set(path.relative_to(root).parts) or not path.is_file():
                continue
            text = self.read_text(path, root)
            if text is not None:
                found.append(SourceFile(path=path.relative_to(root).as_posix(), text=text))
        return found

    @staticmethod
    def read_text(path: Path, root: Path) -> str | None:
        real = path.resolve()
        if not real.is_relative_to(root) or real.stat().st_size > LIMITS.max_scanned_file_bytes:
            return None
        data = real.read_bytes()
        if b"\x00" in data[:1024]:
            return None
        return data.decode("utf-8", errors="replace")

    async def send(self, request: SecurityTestRequest) -> SecurityTestResponse:
        root = self.root()
        files = await asyncio.to_thread(self.files, root)
        return SecurityTestResponse(files=files, text=f"{len(files)} files read")

    async def health(self) -> TargetHealth:
        try:
            root = self.root()
        except (TargetError, UnsafeTargetError) as error:
            return TargetHealth(healthy=False, detail=error.message)
        return TargetHealth(healthy=True, detail=f"source folder {root.name} is readable")
