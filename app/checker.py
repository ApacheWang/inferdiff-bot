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
from types import SimpleNamespace
from urllib.parse import urlsplit


PROBE_IDS = tuple(f"C{number}" for number in range(1, 9))
GRADES = frozenset({"A+", "A", "B", "C", "D", "E", "F"})
STATUSES = frozenset({"PASS", "WARN", "FAIL", "SKIP", "ERROR"})
NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))
MAX_WIRE_BYTES = 2 * 1024 * 1024


class UnsafeTarget(ValueError):
    """The relay address or URL is disallowed."""


@dataclass(frozen=True)
class CheckResult:
    grade: str
    probes: tuple[str, ...]
    p0_count: int = 0
    ttft_ms: float | None = None

    @property
    def passed(self) -> bool:
        return self.grade != "F"


FAILED_CHECK = CheckResult("F", ("ERROR",) * len(PROBE_IDS))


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

    def __call__(self, url: str, model: str, api_key: str | None) -> CheckResult:
        self.validate(url)
        request = json.dumps([url, model, api_key, self.allow_private, self.timeout]).encode("ascii")
        # Do not inherit service secrets or inferdiff's OPENAI_API_KEY fallback.
        env_names = ("PATH", "SYSTEMROOT", "WINDIR", "PYTHONPATH", "SSL_CERT_FILE", "SSL_CERT_DIR")
        environment = {name: os.environ[name] for name in env_names if name in os.environ}
        try:
            worker = subprocess.run(
                [sys.executable, "-B", "-m", "app.checker"], input=request,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=environment,
                timeout=self.deadline, check=False,
            )
            if worker.returncode != 0:
                return FAILED_CHECK
            data = json.loads(worker.stdout)
        except (OSError, subprocess.TimeoutExpired, ValueError):
            return FAILED_CHECK
        if data is None:
            raise UnsafeTarget
        return CheckResult(data[0], tuple(data[1]), data[2], data[3])


def _doctor(url: str, model: str, api_key: str | None, allow_private: bool, timeout: float) -> CheckResult:
    from inferdiff import run_doctor

    origin = _target(url, allow_private)
    addresses = _resolve(*origin, allow_private)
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
        headers = {"Authorization": f"Bearer {api_key}"} if api_key is not None else None
        report = run_doctor(base_url=url, model=model, headers=headers, profile="full", timeout=timeout)
    finally:
        socket.create_connection = create_connection
        http.client.HTTPConnection.response_class = response_class

    if not budget.remaining:
        return FAILED_CHECK

    probes = {probe.probe_id: probe for probe in report.results}
    statuses = tuple(probes[pid].status if pid in probes else "SKIP" for pid in PROBE_IDS)
    ttfts = []
    for probe in report.results:
        for trace in probe.traces:
            ttft = trace.summary.timing.get("ttft_effective_ms")
            if isinstance(ttft, (int, float)) and math.isfinite(ttft) and ttft >= 0:
                ttfts.append(ttft)
    grade = report.grade if report.grade in GRADES else "F"
    statuses = tuple(status if status in STATUSES else "ERROR" for status in statuses)
    return CheckResult(grade, statuses, report.p0_count, statistics.median(ttfts) if ttfts else None)


def _worker() -> None:
    try:
        result = _doctor(*json.load(sys.stdin.buffer))
    except UnsafeTarget:
        print("null")
        return
    except Exception:
        # Upstream exceptions can contain credentials, response fragments, or request data.
        result = FAILED_CHECK
    print(json.dumps([result.grade, result.probes, result.p0_count, result.ttft_ms]))


if __name__ == "__main__":
    _worker()
