"""Async DNS checking logic built on top of dnspython."""
import asyncio
import logging
import time

import dns.asyncresolver
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.resolver

from .config import settings

logger = logging.getLogger("dnscheck")

RECORD_TYPES = ["A", "AAAA", "MX", "TXT", "CNAME", "NS", "SOA"]


def _fmt_rr(rr) -> str:
    """Human-readable rendering of a single record."""
    if rr.rdtype == dns.rdatatype.TXT:
        return " ".join(
            s.decode("utf-8", "replace") if isinstance(s, bytes) else str(s)
            for s in rr.strings
        )
    if rr.rdtype == dns.rdatatype.MX:
        return f"{rr.preference} {rr.exchange}"
    if rr.rdtype == dns.rdatatype.SOA:
        return (f"mname={rr.mname} rname={rr.rname} serial={rr.serial} "
                f"refresh={rr.refresh} retry={rr.retry} expire={rr.expire} minimum={rr.minimum}")
    return rr.to_text()


async def resolve_ns_ips(domain: str) -> list[dict]:
    """Auto mode: discover authoritative NS servers for the domain and their IPs."""
    res = dns.asyncresolver.Resolver()
    res.timeout = settings.dns_timeout
    res.lifetime = settings.dns_timeout * 2
    servers = []
    try:
        ns_answer = await res.resolve(domain, "NS")
        names = [r.target.to_text(unicode=False) for r in ns_answer]
    except Exception as exc:  # noqa: BLE001
        logger.warning("NS discovery failed for %s: %s", domain, exc)
        return []

    async def _ip_for(name: str) -> dict | None:
        for rd in ("A", "AAAA"):
            try:
                ans = await res.resolve(name, rd)
                ip = ans[0].to_text()
                return {"name": name, "ip": ip}
            except Exception:  # noqa: BLE001
                continue
        return None

    results = await asyncio.gather(*(_ip_for(n) for n in names))
    for r in results:
        if r:
            servers.append(r)
    return servers


async def query_ns(server_ip: str, server_name: str, domain: str,
                   rtype: str) -> dict:
    """Send a direct DNS query for domain/rtype to a specific NS server."""
    row = {
        "name": server_name,
        "ip": server_ip,
        "result": "",
        "rcode": "",
        "time_ms": None,
        "error": None,
    }
    loop = asyncio.get_running_loop()

    def _sync_query() -> tuple[list[str], str]:
        qname = dns.name.from_text(domain)
        rd = dns.rdatatype.from_text(rtype)
        # Build an authoritative-style query (no recursion desired)
        msg = dns.message.make_query(qname, rd, want_dnssec=False)
        msg.flags &= ~dns.flags.RD
        kwargs = dict(timeout=settings.dns_timeout)
        try:
            resp = dns.query.udp(msg, server_ip, **kwargs)
            if resp.flags & dns.flags.TC:
                resp = dns.query.tcp(msg, server_ip, **kwargs)
        except OSError:
            resp = dns.query.tcp(msg, server_ip, **kwargs)
        answers: list[str] = []
        for rrset in resp.answer:
            if rrset.rdtype == rd:
                for rr in rrset:
                    answers.append(_fmt_rr(rr))
        return answers, dns.rcode.to_text(resp.rcode)

    start = time.perf_counter()
    try:
        answers, rcode = await loop.run_in_executor(None, _sync_query)
        row["time_ms"] = round((time.perf_counter() - start) * 1000, 1)
        row["rcode"] = rcode
        row["result"] = "\n".join(answers) if answers else ("—" if rcode == "NOERROR" else "")
        if settings.debug:
            logger.info("[DEBUG] %s @ %s (%s) -> %s records=%s",
                        domain, server_ip, rtype, rcode, answers)
    except dns.resolver.NXDOMAIN:
        row["time_ms"] = round((time.perf_counter() - start) * 1000, 1)
        row["rcode"] = "NXDOMAIN"
        row["result"] = "Домен не найден"
    except Exception as exc:  # noqa: BLE001
        row["time_ms"] = round((time.perf_counter() - start) * 1000, 1)
        row["error"] = f"{type(exc).__name__}: {exc}"
        row["result"] = "Ошибка / таймаут"
        if settings.debug:
            logger.info("[DEBUG] %s @ %s (%s) FAILED: %s", domain, server_ip, rtype, exc)
    return row


async def check_domain(domain: str, rtype: str, mode: str,
                       manual_servers: list[dict]) -> dict:
    """Run parallel checks against all selected NS servers."""
    if rtype not in RECORD_TYPES:
        raise ValueError(f"Неподдерживаемый тип записи: {rtype}")

    targets: list[dict] = []
    note = ""
    if mode == "auto":
        targets = await resolve_ns_ips(domain)
        if not targets:
            note = "Не удалось получить NS-серверы домена, использован список из настроек."
            targets = [{"name": s["name"], "ip": s["ip"]} for s in manual_servers]
    else:
        targets = [{"name": s["name"], "ip": s["ip"]} for s in manual_servers]

    if not targets:
        return {"domain": domain, "type": rtype, "mode": mode,
                "results": [], "note": note or "Нет доступных NS-серверов для проверки."}

    tasks = [query_ns(t["ip"], t["name"], domain, rtype) for t in targets]
    results = await asyncio.gather(*tasks)
    return {"domain": domain, "type": rtype, "mode": mode,
            "results": list(results), "note": note}
