"""Outbound connection policy for security tests and providers (SSRF protection).

``validate_url`` checks a URL when it is saved; ``GuardedNetworkBackend`` checks
the address actually dialled on every connect, which defeats DNS rebinding.
"""

import ipaddress
import socket
from collections.abc import Iterable
from typing import Any
from urllib.parse import SplitResult, urlsplit

import anyio
import httpcore
import httpx

from agentsec.core.constants import EGRESS, EgressRules
from agentsec.core.errors import UnsafeTargetError

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
SECURE_SCHEMES = frozenset({"https"})
INSECURE_SCHEMES = frozenset({"https", "http"})


def _normalize_host(host: str) -> str:
    return host.lower().rstrip(".")


def _literal_address(host: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


def _unmapped(address: IPAddress) -> IPAddress:
    mapped = getattr(address, "ipv4_mapped", None)
    return mapped if mapped is not None else address


class EgressPolicy:
    def __init__(
        self,
        *,
        allow_insecure_http: bool = False,
        trusted_hosts: Iterable[str] = (),
        rules: EgressRules = EGRESS,
    ) -> None:
        self._schemes = INSECURE_SCHEMES if allow_insecure_http else SECURE_SCHEMES
        self._trusted_hosts = frozenset(_normalize_host(host) for host in trusted_hosts)
        self._blocked_hosts = frozenset(rules.blocked_hostnames)
        self._blocked_suffixes = tuple(rules.blocked_hostname_suffixes)
        self._metadata = frozenset(ipaddress.ip_address(address) for address in rules.metadata_addresses)

    def is_trusted(self, host: str) -> bool:
        return _normalize_host(host) in self._trusted_hosts

    def validate_url(self, url: str) -> str:
        parts = urlsplit(url)
        self._check_url_shape(parts)
        host = _normalize_host(parts.hostname or "")
        if self.is_trusted(host):
            return url
        if host in self._blocked_hosts or host.endswith(self._blocked_suffixes):
            raise UnsafeTargetError(f"host '{host}' is internal")
        literal = _literal_address(host)
        if literal is not None:
            self.check_address(literal, host)
        return url

    def _check_url_shape(self, parts: SplitResult) -> None:
        if parts.scheme not in self._schemes:
            raise UnsafeTargetError(f"scheme '{parts.scheme}' is not allowed")
        if parts.username or parts.password:
            raise UnsafeTargetError("credentials in the URL are not allowed")
        if not parts.hostname:
            raise UnsafeTargetError("URL has no host")
        if parts.fragment:
            raise UnsafeTargetError("URL must not carry a fragment")
        try:
            parts.port  # noqa: B018 - reading it validates the port
        except ValueError as exc:
            raise UnsafeTargetError("URL port is invalid") from exc

    def check_address(self, address: IPAddress, host: str) -> None:
        effective = _unmapped(address)
        if effective in self._metadata:
            raise UnsafeTargetError("cloud metadata endpoints are never reachable")
        if self.is_trusted(host):
            return
        if not effective.is_global or effective.is_multicast:
            raise UnsafeTargetError(f"address for '{host}' is not public")

    async def resolve(self, host: str, port: int) -> list[IPAddress]:
        literal = _literal_address(host)
        addresses = [literal] if literal is not None else await _lookup(host, port)
        if not addresses:
            raise UnsafeTargetError(f"host '{host}' does not resolve")
        for address in addresses:
            self.check_address(address, host)
        return addresses


async def _lookup(host: str, port: int) -> list[IPAddress]:
    try:
        infos = await anyio.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise UnsafeTargetError(f"host '{host}' does not resolve") from exc
    return [ipaddress.ip_address(str(info[4][0]).split("%")[0]) for info in infos]


class GuardedNetworkBackend(httpcore.AsyncNetworkBackend):
    """Resolves and checks the destination on every connect, then dials the checked address."""

    def __init__(self, policy: EgressPolicy) -> None:
        self._policy = policy
        self._backend = httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        addresses = await self._policy.resolve(host, port)
        # TLS still verifies against the original host name: httpcore sends it as SNI.
        return await self._backend.connect_tcp(
            str(addresses[0]), port, timeout=timeout, local_address=local_address, socket_options=socket_options
        )

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options: Iterable[Any] | None = None
    ) -> httpcore.AsyncNetworkStream:
        raise UnsafeTargetError("unix sockets are not allowed")

    async def sleep(self, seconds: float) -> None:
        await self._backend.sleep(seconds)


def guarded_transport(policy: EgressPolicy) -> httpx.AsyncHTTPTransport:
    """An httpx transport whose every connection goes through the egress policy.

    ``trust_env`` is off so a proxy from the environment cannot bypass the check.
    """
    transport = httpx.AsyncHTTPTransport(trust_env=False)
    # httpx has no public hook for the network backend; replace the pool with one that uses ours.
    transport._pool = httpcore.AsyncConnectionPool(
        ssl_context=transport._pool._ssl_context,
        network_backend=GuardedNetworkBackend(policy),
    )
    return transport
