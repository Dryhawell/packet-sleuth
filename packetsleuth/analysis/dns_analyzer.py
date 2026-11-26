"""Count DNS questions, answers, record types, and cache TTLs.

The counts describe messages already recognized in the capture. They do not
decide that a name is suspicious, and they do not ask a resolver.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass

from packetsleuth.models.enums import Protocol
from packetsleuth.models.packet import Packet
from packetsleuth.models.validation import ModelValidationError

DNS_NOTE = (
    "DNS counts come from messages recognized by their structure. "
    "Port 53 alone is not DNS. Only the first question and the first answer are recorded."
)
DNS_TTL_NOTE = (
    "Answer TTL is the cache lifetime in the DNS record, in seconds. "
    "It is not the IP header TTL."
)
NXDOMAIN_NOTE = (
    "The NXDOMAIN ratio is NXDOMAIN responses divided by DNS responses. "
    "The ratio is a statistic."
)
QUERY_NOTE = (
    "Query frequency counts question names on query messages and keeps the observed spelling. "
    "A response that repeats the name is not counted as another query."
)
_RCODES = {"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"}


@dataclass(frozen=True, slots=True)
class DnsNameCount:
    """How many query messages asked one observed name."""

    name: str
    message_count: int


@dataclass(frozen=True, slots=True)
class DnsTypeCount:
    """How many messages carried one DNS record type."""

    record_type: str
    message_count: int


@dataclass(frozen=True, slots=True)
class DnsRcodeCount:
    """How many responses carried one DNS response code."""

    rcode: str
    message_count: int


@dataclass(frozen=True, slots=True)
class DnsTtlObservation:
    """One observed DNS answer TTL and how many answers had it."""

    value: int
    message_count: int


@dataclass(frozen=True, slots=True)
class DnsAnalysis:
    """DNS facts computed from normalized packets."""

    dns_messages: int
    query_messages: int
    response_messages: int
    nxdomain_responses: int
    nxdomain_ratio: float | None
    query_names: tuple[DnsNameCount, ...]
    nxdomain_names: tuple[DnsNameCount, ...]
    question_types: tuple[DnsTypeCount, ...]
    answer_types: tuple[DnsTypeCount, ...]
    rcodes: tuple[DnsRcodeCount, ...]
    answer_ttls: tuple[DnsTtlObservation, ...]
    minimum_answer_ttl: int | None
    maximum_answer_ttl: int | None
    most_common_answer_ttl: int | None
    note: str = DNS_NOTE
    ttl_note: str = DNS_TTL_NOTE
    nxdomain_note: str = NXDOMAIN_NOTE
    query_note: str = QUERY_NOTE


def analyze_dns(packets: Sequence[Packet], *, limit: int | None = None) -> DnsAnalysis:
    """Summarize DNS messages in ``packets``.

    A query is a recognized DNS message without a response code or answer.
    Names are counted with their observed spelling. ``limit`` keeps the first
    rows of the name and type rankings. TTL rows stay complete and are ordered
    by the TTL value. When two TTLs are equally common, the smaller value is
    selected.
    """
    _require_packets(packets)
    _require_limit(limit)
    query_names: Counter[str] = Counter()
    nxdomain_names: Counter[str] = Counter()
    question_types: Counter[str] = Counter()
    answer_types: Counter[str] = Counter()
    rcodes: Counter[str] = Counter()
    ttls: Counter[int] = Counter()
    query_messages = 0
    response_messages = 0

    for packet in packets:
        if not _is_dns(packet):
            continue
        if packet.dns_query_type is not None:
            question_types[packet.dns_query_type] += 1
        if _is_response(packet):
            response_messages += 1
            rcode = _rcode(packet)
            if rcode is not None:
                rcodes[rcode] += 1
            if rcode == "NXDOMAIN" and packet.dns_query is not None:
                nxdomain_names[packet.dns_query] += 1
            if packet.dns_answer_type is not None:
                answer_types[packet.dns_answer_type] += 1
            if packet.dns_answer_ttl is not None:
                ttls[packet.dns_answer_ttl] += 1
        else:
            query_messages += 1
            if packet.dns_query is not None:
                query_names[packet.dns_query] += 1

    nxdomain_responses = rcodes["NXDOMAIN"]
    most_common = None
    if ttls:
        most_common = min(ttls, key=lambda value: (-ttls[value], value))
    return DnsAnalysis(
        dns_messages=query_messages + response_messages,
        query_messages=query_messages,
        response_messages=response_messages,
        nxdomain_responses=nxdomain_responses,
        nxdomain_ratio=None if response_messages == 0 else nxdomain_responses / response_messages,
        query_names=_name_rows(query_names, limit),
        nxdomain_names=_name_rows(nxdomain_names, limit),
        question_types=_type_rows(question_types, limit),
        answer_types=_type_rows(answer_types, limit),
        rcodes=_rcode_rows(rcodes),
        answer_ttls=tuple(
            DnsTtlObservation(value=value, message_count=ttls[value]) for value in sorted(ttls)
        ),
        minimum_answer_ttl=min(ttls) if ttls else None,
        maximum_answer_ttl=max(ttls) if ttls else None,
        most_common_answer_ttl=most_common,
    )


def _require_packets(packets: Sequence[Packet]) -> None:
    if isinstance(packets, (str, bytes)) or not isinstance(packets, Sequence):
        raise ModelValidationError("DNS analysis requires Packet records")
    if any(not isinstance(packet, Packet) for packet in packets):
        raise ModelValidationError("DNS analysis requires Packet records")


def _require_limit(limit: int | None) -> None:
    if limit is None:
        return
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ModelValidationError("limit must be a positive integer")


def _is_dns(packet: Packet) -> bool:
    return (
        Protocol.DNS in packet.layers
        or packet.dns_query is not None
        or packet.dns_response is not None
        or packet.dns_query_type is not None
        or packet.dns_rcode is not None
        or packet.dns_answer_type is not None
    )


def _is_response(packet: Packet) -> bool:
    return packet.dns_rcode is not None or packet.dns_answer_type is not None or packet.dns_response is not None


def _rcode(packet: Packet) -> str | None:
    if packet.dns_rcode is not None:
        return packet.dns_rcode
    if not packet.dns_response:
        return None
    token = packet.dns_response.split(" ", 1)[0].upper()
    if token in _RCODES:
        return token
    if token.startswith("RCODE") and token[5:].isdigit() and 0 <= int(token[5:]) <= 15:
        return token
    return None


def _name_rows(counts: Counter[str], limit: int | None) -> tuple[DnsNameCount, ...]:
    rows = [DnsNameCount(name=name, message_count=counts[name]) for name in counts]
    rows.sort(key=lambda item: (-item.message_count, item.name))
    return _limited(rows, limit)


def _type_rows(counts: Counter[str], limit: int | None) -> tuple[DnsTypeCount, ...]:
    rows = [DnsTypeCount(record_type=record_type, message_count=counts[record_type]) for record_type in counts]
    rows.sort(key=lambda item: (-item.message_count, item.record_type))
    return _limited(rows, limit)


def _rcode_rows(counts: Counter[str]) -> tuple[DnsRcodeCount, ...]:
    rows = [DnsRcodeCount(rcode=rcode, message_count=counts[rcode]) for rcode in counts]
    rows.sort(key=lambda item: (-item.message_count, item.rcode))
    return tuple(rows)


def _limited[T](rows: list[T], limit: int | None) -> tuple[T, ...]:
    if limit is None:
        return tuple(rows)
    return tuple(rows[:limit])
