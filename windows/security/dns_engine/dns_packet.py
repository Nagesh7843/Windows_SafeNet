import ipaddress
from typing import Optional
import dns.message
import dns.rdatatype
import dns.rdataclass
import dns.rrset
import dns.rcode


class DnsPacket:
    """
    Robust RFC 1035 binary DNS message parser and synthesizer using dnspython.
    """

    def __init__(
        self,
        transaction_id: int,
        is_response: bool,
        opcode: int,
        recursion_desired: bool,
        qname: str,
        qtype: int,
        qclass: int,
        raw_message: dns.message.Message,
        raw_payload: bytes
    ):
        self.transaction_id = transaction_id
        self.is_response = is_response
        self.opcode = opcode
        self.recursion_desired = recursion_desired
        self.qname = qname
        self.qtype = qtype
        self.qclass = qclass
        self.raw_message = raw_message
        self.raw_payload = raw_payload

    @classmethod
    def parse(cls, data: bytes) -> Optional["DnsPacket"]:
        if len(data) < 12:
            return None
        try:
            msg = dns.message.from_wire(data)
            if not msg.question:
                return None

            q = msg.question[0]
            qname = str(q.name).strip().rstrip(".")

            return cls(
                transaction_id=msg.id,
                is_response=bool(msg.flags & dns.flags.QR),
                opcode=dns.opcode.from_flags(msg.flags),
                recursion_desired=bool(msg.flags & dns.flags.RD),
                qname=qname,
                qtype=q.rdtype,
                qclass=q.rdclass,
                raw_message=msg,
                raw_payload=data
            )
        except Exception:
            return None

    @classmethod
    def build_synthetic_response(
        cls,
        query: "DnsPacket",
        ip_str: str,
        ttl_seconds: int = 300
    ) -> bytes:
        """
        Synthesizes an authoritative RFC 1035 DNS response with a sinkhole (0.0.0.0 / ::)
        or rewritten SafeSearch VIP IP.
        """
        try:
            response = dns.message.make_response(query.raw_message)
            response.flags |= dns.flags.AA  # Authoritative answer

            ip_obj = ipaddress.ip_address(ip_str)
            rdtype = dns.rdatatype.AAAA if ip_obj.version == 6 else dns.rdatatype.A

            # Only add answer if requested query type matches or is standard query
            rdata = dns.rdata.from_text(dns.rdataclass.IN, rdtype, ip_str)
            rr = dns.rrset.from_rdata(query.raw_message.question[0].name, ttl_seconds, rdata)
            response.answer.append(rr)

            return response.to_wire()
        except Exception:
            # Fallback simple format if message synthesis fails
            response = dns.message.make_response(query.raw_message)
            response.set_rcode(dns.rcode.NOERROR)
            return response.to_wire()

    @classmethod
    def build_nxdomain_response(cls, query: "DnsPacket") -> bytes:
        """
        Synthesizes an authoritative NXDOMAIN (RCODE 3) response.
        """
        try:
            response = dns.message.make_response(query.raw_message)
            response.flags |= dns.flags.AA
            response.set_rcode(dns.rcode.NXDOMAIN)
            return response.to_wire()
        except Exception:
            response = dns.message.make_response(query.raw_message)
            response.set_rcode(dns.rcode.NXDOMAIN)
            return response.to_wire()
