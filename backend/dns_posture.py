"""Public DNS posture lookups (SPF, DMARC, CAA) and hostname resolution.

Stdlib only. Tests inject ``resolver`` / ``resolve_host`` so nothing leaves the
process. Timeouts, NXDOMAIN, and offline environments never raise out of the
posture helpers — they return an error field instead.
"""
from __future__ import annotations

import ipaddress
import random
import socket
import struct
from typing import Callable

# Injectable for tests. Signature: (hostname: str) -> list[str] of IP strings.
ResolveHost = Callable[[str], list[str]]
# Injectable DNS query. Signature: (name: str, qtype: int) -> list[dict]
QueryFn = Callable[[str, int], list[dict]]

QTYPE_A = 1
QTYPE_NS = 2
QTYPE_CNAME = 5
QTYPE_SOA = 6
QTYPE_PTR = 12
QTYPE_MX = 15
QTYPE_TXT = 16
QTYPE_AAAA = 28
QTYPE_CAA = 257

_DEFAULT_TIMEOUT = 2.0
_resolve_host_impl: ResolveHost | None = None
_query_impl: QueryFn | None = None


def set_resolve_host(fn: ResolveHost | None) -> None:
    global _resolve_host_impl
    _resolve_host_impl = fn


def set_query(fn: QueryFn | None) -> None:
    global _query_impl
    _query_impl = fn


def testing_reset() -> None:
    set_resolve_host(None)
    set_query(None)


def resolve_host(hostname: str) -> list[str]:
    """Return every IPv4/IPv6 address for ``hostname``. Raises OSError on failure."""
    if _resolve_host_impl is not None:
        return list(_resolve_host_impl(hostname))
    found: list[str] = []
    seen: set[str] = set()
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError:
        raise
    for info in infos:
        addr = info[4][0]
        if addr not in seen:
            seen.add(addr)
            found.append(addr)
    return found


def query(name: str, qtype: int, timeout: float = _DEFAULT_TIMEOUT) -> list[dict]:
    if _query_impl is not None:
        return list(_query_impl(name, qtype))
    return _udp_query(name, qtype, timeout=timeout)


def _encode_name(name: str) -> bytes:
    out = bytearray()
    for label in (name or "").rstrip(".").split("."):
        raw = label.encode("idna")
        if not raw or len(raw) > 63:
            raise ValueError("invalid DNS label")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def _decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    cursor = offset
    end = offset
    hops = 0
    while True:
        if cursor >= len(packet):
            raise ValueError("truncated DNS name")
        length = packet[cursor]
        if length == 0:
            if not jumped:
                end = cursor + 1
            break
        if length & 0xC0 == 0xC0:
            if cursor + 1 >= len(packet):
                raise ValueError("truncated DNS pointer")
            pointer = ((length & 0x3F) << 8) | packet[cursor + 1]
            if not jumped:
                end = cursor + 2
            cursor = pointer
            jumped = True
            hops += 1
            if hops > 20:
                raise ValueError("DNS pointer loop")
            continue
        cursor += 1
        labels.append(packet[cursor:cursor + length].decode("ascii", "replace"))
        cursor += length
        if not jumped:
            end = cursor
    return ".".join(labels), end


def _parse_txt(rdata: bytes) -> str:
    parts: list[str] = []
    i = 0
    while i < len(rdata):
        n = rdata[i]
        i += 1
        parts.append(rdata[i:i + n].decode("utf-8", "replace"))
        i += n
    return "".join(parts)


def _parse_caa(rdata: bytes) -> dict:
    if len(rdata) < 2:
        return {"flags": 0, "tag": "", "value": ""}
    flags = rdata[0]
    tag_len = rdata[1]
    tag = rdata[2:2 + tag_len].decode("ascii", "replace")
    value = rdata[2 + tag_len:].decode("utf-8", "replace")
    return {"flags": flags, "tag": tag, "value": value}


def _udp_query(name: str, qtype: int, timeout: float = _DEFAULT_TIMEOUT) -> list[dict]:
    tid = random.randint(0, 65535)
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    question = _encode_name(name) + struct.pack("!HH", qtype, 1)
    packet = header + question
    nameservers = _nameservers()
    last_error: Exception | None = None
    for server in nameservers:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(timeout)
            sock.sendto(packet, (server, 53))
            data, _addr = sock.recvfrom(4096)
        except Exception as e:
            last_error = e
            continue
        finally:
            sock.close()
        try:
            return _parse_response(data, tid, qtype)
        except Exception as e:
            last_error = e
            continue
    if last_error:
        raise last_error
    return []


def _nameservers() -> list[str]:
    servers: list[str] = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    host = parts[1]
                    try:
                        ipaddress.ip_address(host)
                    except ValueError:
                        continue
                    if ":" not in host:
                        servers.append(host)
    except OSError:
        pass
    return servers or ["1.1.1.1", "8.8.8.8"]


def _parse_response(data: bytes, tid: int, qtype: int) -> list[dict]:
    if len(data) < 12:
        raise ValueError("short DNS response")
    resp_id, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    if resp_id != tid:
        raise ValueError("DNS transaction mismatch")
    rcode = flags & 0xF
    if rcode == 3:
        return []  # NXDOMAIN
    if rcode != 0:
        raise ValueError(f"DNS rcode {rcode}")
    offset = 12
    for _ in range(qd):
        _name, offset = _decode_name(data, offset)
        offset += 4
    records: list[dict] = []
    for _ in range(an):
        _name, offset = _decode_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlen]
        offset += rdlen
        item: dict = {"type": rtype}
        if rtype == QTYPE_TXT:
            item["text"] = _parse_txt(rdata)
        elif rtype == QTYPE_CAA:
            item.update(_parse_caa(rdata))
        elif rtype == QTYPE_A and len(rdata) == 4:
            item["address"] = socket.inet_ntoa(rdata)
        elif rtype == QTYPE_AAAA and len(rdata) == 16:
            item["address"] = socket.inet_ntop(socket.AF_INET6, rdata)
        records.append(item)
    return [row for row in records if row.get("type") == qtype]


def registrable_domain(hostname: str) -> str:
    """Best-effort registrable domain without a public-suffix list.

    ``www.example.test`` -> ``example.test``. Single-label names stay as-is.
    """
    host = (hostname or "").strip(".").lower()
    if not host or "." not in host:
        return host
    labels = host.split(".")
    if len(labels) == 2:
        return host
    # Common two-part public suffixes (co.uk, com.au, …) — keep three labels.
    two_part = {
        "co.uk", "org.uk", "ac.uk", "gov.uk",
        "com.au", "net.au", "org.au",
        "co.nz", "com.br", "co.jp",
    }
    tail2 = ".".join(labels[-2:])
    if tail2 in two_part and len(labels) >= 3:
        return ".".join(labels[-3:])
    return tail2


def _txt_records(name: str) -> tuple[list[str], str]:
    try:
        rows = query(name, QTYPE_TXT)
    except Exception as e:
        return [], type(e).__name__
    texts = []
    for row in rows:
        text = row.get("text")
        if isinstance(text, str) and text:
            texts.append(text)
    return texts, ""


def _caa_records(name: str) -> tuple[list[dict], str]:
    try:
        rows = query(name, QTYPE_CAA)
    except Exception as e:
        return [], type(e).__name__
    out = []
    for row in rows:
        if row.get("tag") or row.get("value"):
            out.append({
                "flags": row.get("flags", 0),
                "tag": row.get("tag") or "",
                "value": row.get("value") or "",
            })
    return out, ""


def _spf_status(records: list[str]) -> dict:
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    if not spf:
        return {"present": False, "record": "", "policy": "missing", "severity": "medium"}
    record = spf[0]
    low = record.lower()
    if "+all" in low.split() or low.rstrip().endswith("+all") or " +all" in f" {low}":
        policy, severity = "+all", "high"
    elif "?all" in low:
        policy, severity = "?all", "medium"
    elif "~all" in low:
        policy, severity = "~all", "low"
    elif "-all" in low:
        policy, severity = "-all", "info"
    else:
        policy, severity = "other", "low"
    return {"present": True, "record": record, "policy": policy, "severity": severity}


def _dmarc_status(records: list[str]) -> dict:
    dmarc = [r for r in records if r.lower().startswith("v=dmarc1")]
    if not dmarc:
        return {"present": False, "record": "", "policy": "missing", "severity": "medium"}
    record = dmarc[0]
    policy = "none"
    for part in record.split(";"):
        item = part.strip()
        if item.lower().startswith("p="):
            policy = item.split("=", 1)[1].strip().lower() or "none"
            break
    if policy == "none":
        severity = "low"
    elif policy in {"quarantine", "reject"}:
        severity = "info"
    else:
        severity = "low"
    return {"present": True, "record": record, "policy": policy, "severity": severity}


def lookup_posture(hostname: str) -> dict:
    """SPF / DMARC / CAA snapshot. Never raises."""
    host = (hostname or "").strip(".").lower()
    domain = registrable_domain(host) or host
    result = {
        "domain": domain,
        "host": host,
        "spf": {"present": False, "record": "", "policy": "unknown", "severity": "info", "error": ""},
        "dmarc": {"present": False, "record": "", "policy": "unknown", "severity": "info", "error": ""},
        "caa": {"present": False, "records": [], "severity": "info", "error": ""},
    }
    if not domain:
        result["spf"]["error"] = "no domain"
        return result

    txt, err = _txt_records(host or domain)
    if not err and not any(t.lower().startswith("v=spf1") for t in txt) and domain and domain != host:
        extra, extra_err = _txt_records(domain)
        if not extra_err:
            txt = txt + extra
    if err:
        result["spf"] = {
            "present": False, "record": "", "policy": "error", "severity": "info", "error": err,
        }
    else:
        result["spf"] = {**_spf_status(txt), "error": ""}

    dmarc_txt, dmarc_err = _txt_records(f"_dmarc.{host or domain}")
    if not dmarc_err and not any(t.lower().startswith("v=dmarc1") for t in dmarc_txt) and domain and domain != host:
        extra, extra_err = _txt_records(f"_dmarc.{domain}")
        if not extra_err:
            dmarc_txt = dmarc_txt + extra
    if dmarc_err:
        result["dmarc"] = {
            "present": False, "record": "", "policy": "error", "severity": "info", "error": dmarc_err,
        }
    else:
        result["dmarc"] = {**_dmarc_status(dmarc_txt), "error": ""}

    caa, caa_err = _caa_records(host or domain)
    if not caa_err and not caa and domain and domain != host:
        extra, extra_err = _caa_records(domain)
        if not extra_err:
            caa = extra
    if caa_err:
        result["caa"] = {"present": False, "records": [], "severity": "info", "error": caa_err}
    else:
        result["caa"] = {
            "present": bool(caa),
            "records": caa,
            "severity": "info" if caa else "low",
            "error": "",
        }
    return result
