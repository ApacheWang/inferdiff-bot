"""Run one inferdiff doctor check in a short-lived, network-confined worker."""

from __future__ import annotations

import http.client
import io
import ipaddress
import json
import math
import os
import socket
import statistics
import subprocess
import sys
from dataclasses import dataclass
from inspect import signature
from types import SimpleNamespace
from urllib.parse import urlsplit


PROBE_IDS = tuple(f"C{number}" for number in range(1, 9))
PROTOCOL_PROBES = {"openai": PROBE_IDS, "anthropic": ("C9",), "gemini": ("C10",)}
AUTH_HEADERS = {"openai": "Authorization", "anthropic": "x-api-key", "gemini": "x-goog-api-key"}
GRADES = ("F", "E", "D", "C", "B", "A", "A+")
STATUSES = frozenset({"PASS", "WARN", "FAIL", "SKIP", "ERROR"})
NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))
MAX_WIRE_BYTES = 2 * 1024 * 1024
RelayTarget = tuple[str, str, str | None]
PinnedTarget = tuple[tuple[str, int], list[tuple]]


class UnsafeTarget(ValueError):
    """The relay address or URL is disallowed."""


class ProtocolUnavailable(RuntimeError):
    """The installed inferdiff does not support native protocol selection."""


@dataclass(frozen=True)
class CheckResult:
    grade: str
    probes: tuple[str, ...]
    p0_count: int = 0
    ttft_ms: float | None = None
    p1_probes: tuple[str, ...] = ()
    probe_ids: tuple[str, ...] = PROBE_IDS

    @property
    def passed(self) -> bool:
        return self.grade != "F"


def _failed_check(probe_ids: tuple[str, ...]) -> CheckResult:
    return CheckResult("F", ("ERROR",) * len(probe_ids), probe_ids=probe_ids)


FAILED_CHECK = _failed_check(PROBE_IDS)


def _require_native_protocol() -> None:
    try:
        from inferdiff import run_doctor

        if "protocol" in signature(run_doctor).parameters:
            return
    except (ImportError, TypeError, ValueError):
        pass
    raise ProtocolUnavailable


def _allowed_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        return not (ip.ipv4_mapped or ip.sixtofour or ip.teredo or ip.is_site_local
                    or any(ip in network for network in NAT64))
    return True


def _target(url: str, allow_private: bool) -> tuple[str, int]:
    if (not url or len(url) > 2000 or not url.isascii()
            or any(ord(char) <= 32 or ord(char) == 127 for char in url)
            or any(char in url for char in "\\?#")):
        raise UnsafeTarget
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        raise UnsafeTarget from None
    if (parsed.scheme not in {"https", "http"} or not host or port == 0
            or parsed.username is not None or parsed.password is not None or "%" in host):
        raise UnsafeTarget
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if not allow_private and (host.rstrip(".") == "localhost" or (ip is not None and not _allowed_ip(ip))):
        raise UnsafeTarget
    return host, port or (443 if parsed.scheme == "https" else 80)


def _resolve(host: str, port: int, allow_private: bool) -> list[tuple]:
    addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    if not addresses:
        raise OSError("Relay DNS returned no addresses")
    if not allow_private and any(not _allowed_ip(ipaddress.ip_address(info[4][0])) for info in addresses):
        raise UnsafeTarget
    return addresses


def _connect_pinned(origin: tuple[str, int], addresses: list[tuple], budget: _WireBudget):
    def connect(address, timeout, source_address=None):
        if address != origin or source_address is not None:
            raise OSError("Unexpected relay destination")
        if not budget.remaining:
            raise OSError("Relay response exceeded the wire budget")
        last_error = None
        for family, socktype, proto, _, sockaddr in addresses:
            connection = socket.socket(family, socktype, proto)
            try:
                connection.settimeout(timeout)
                connection.connect(sockaddr)
                return connection
            except OSError as error:
                connection.close()
                last_error = error
        raise OSError("Relay connection failed") from last_error

    return connect


@dataclass
class _WireBudget:
    remaining: int


class _LimitedReader(io.RawIOBase):
    def __init__(self, raw: io.RawIOBase, budget: _WireBudget):
        self.raw = raw
        self.budget = budget

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        if not self.budget.remaining:
            raise OSError("Relay response exceeded the wire budget")
        count = self.raw.readinto(memoryview(buffer)[:self.budget.remaining])
        self.budget.remaining -= count
        return count

    def close(self) -> None:
        try:
            self.raw.close()
        finally:
            super().close()


class RelayChecker:
    def __init__(self, allow_private: bool = False, *, timeout: float = 10, deadline: float = 60):
        self.allow_private = allow_private
        self.timeout = timeout
        self.deadline = deadline

    def validate(self, url: str) -> None:
        _target(url, self.allow_private)

    def __call__(self, url: str, model: str, api_key: str | None, *, protocol: str = "openai") -> CheckResult:
        if protocol not in PROTOCOL_PROBES:
            raise ValueError("Unknown relay protocol")
        if protocol != "openai":
            _require_native_protocol()
        return self._run(((url, model, api_key),), protocol=protocol)[0]

    def compare(self, left: RelayTarget, right: RelayTarget) -> tuple[CheckResult, CheckResult]:
        first, second = self._run((left, right))
        return first, second

    def _run(self, relays: tuple[RelayTarget, ...], *, protocol: str = "openai") -> tuple[CheckResult, ...]:
        for url, _, _ in relays:
            self.validate(url)
        probe_ids = PROTOCOL_PROBES[protocol]
        request = json.dumps([relays, self.allow_private, self.timeout, protocol]).encode("ascii")
        failure = (_failed_check(probe_ids),) * len(relays)
        # Do not inherit service secrets or inferdiff's API key fallbacks.
        env_names = ("PATH", "SYSTEMROOT", "WINDIR", "PYTHONPATH", "SSL_CERT_FILE", "SSL_CERT_DIR")
        environment = {name: os.environ[name] for name in env_names if name in os.environ}
        try:
            worker = subprocess.run(
                [sys.executable, "-B", "-m", "app.checker"], input=request,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=environment,
                timeout=self.deadline * len(relays), check=False,
            )
            if worker.returncode != 0:
                return failure
            data = json.loads(worker.stdout)
        except (OSError, subprocess.TimeoutExpired, ValueError):
            return failure
        if data is None:
            raise UnsafeTarget
        return tuple(CheckResult(grade, tuple(probes), p0, ttft, tuple(p1), probe_ids)
                     for grade, probes, p0, ttft, p1 in data)


def _pin(url: str, allow_private: bool) -> PinnedTarget:
    origin = _target(url, allow_private)
    return origin, _resolve(*origin, allow_private)


def _doctor(url: str, model: str, api_key: str | None, allow_private: bool, timeout: float,
            *, pinned: PinnedTarget | None = None, protocol: str = "openai") -> CheckResult:
    from inferdiff import run_doctor

    probe_ids = PROTOCOL_PROBES[protocol]
    origin, addresses = pinned if pinned is not None else _pin(url, allow_private)
    budget = _WireBudget(MAX_WIRE_BYTES)

    class LimitedResponse(http.client.HTTPResponse):
        def __init__(self, sock, *args, **kwargs):
            def makefile(mode):
                raw = sock.makefile(mode, buffering=0)
                return io.BufferedReader(_LimitedReader(raw, budget))

            super().__init__(SimpleNamespace(makefile=makefile), *args, **kwargs)

    # http.client retains the original URL host for Host, TLS SNI and certificate checks.
    # Both inferdiff versions use it directly and retain response frames in memory.
    create_connection = socket.create_connection
    response_class = http.client.HTTPConnection.response_class
    socket.create_connection = _connect_pinned(origin, addresses, budget)
    http.client.HTTPConnection.response_class = LimitedResponse
    try:
        # Supply raw keys as headers to avoid inferdiff interpreting them as environment references.
        headers = None
        if api_key is not None:
            headers = {AUTH_HEADERS[protocol]: f"Bearer {api_key}" if protocol == "openai" else api_key}
        options = {"protocol": protocol} if protocol != "openai" else {}
        report = run_doctor(base_url=url, model=model, headers=headers, profile="full", timeout=timeout, **options)
    finally:
        socket.create_connection = create_connection
        http.client.HTTPConnection.response_class = response_class

    if not budget.remaining:
        return _failed_check(probe_ids)

    probes = {probe.probe_id: probe for probe in report.results}
    statuses = tuple(probes[pid].status if pid in probes else "SKIP" for pid in probe_ids)
    ttfts = []
    for probe in report.results:
        for trace in probe.traces:
            ttft = trace.summary.timing.get("ttft_effective_ms")
            if isinstance(ttft, (int, float)) and math.isfinite(ttft) and ttft >= 0:
                ttfts.append(ttft)
    grade = report.grade if report.grade in GRADES else "F"
    statuses = tuple(status if status in STATUSES else "ERROR" for status in statuses)
    p1 = tuple(pid for pid in probe_ids if pid in probes
               and probes[pid].status == "WARN" and probes[pid].severity == "P1")
    return CheckResult(grade, statuses, report.p0_count, statistics.median(ttfts) if ttfts else None, p1, probe_ids)


def _worker() -> None:
    relays, allow_private, timeout, protocol = json.load(sys.stdin.buffer)
    targets = []
    try:
        # Resolve all targets before sending any probe. Each relay keeps its own DNS and wire budget.
        for url, _, _ in relays:
            try:
                targets.append(_pin(url, allow_private))
            except OSError:
                targets.append(None)
    except UnsafeTarget:
        print("null")
        return

    reports = []
    for relay, target in zip(relays, targets):
        result = _failed_check(PROTOCOL_PROBES[protocol])
        if target is not None:
            try:
                result = _doctor(*relay, allow_private, timeout, pinned=target, protocol=protocol)
            except Exception:
                # Upstream exceptions can contain credentials, response fragments, or request data.
                pass
        reports.append([result.grade, result.probes, result.p0_count, result.ttft_ms, result.p1_probes])
    print(json.dumps(reports))


if __name__ == "__main__":
    _worker()
