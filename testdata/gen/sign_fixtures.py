#!/usr/bin/env python3
"""Generate signed DNS fixtures for src/dnssec's end-to-end tests."""

# The captured fixtures in `fixtures_test.odin` are real traffic, which is the
# right thing to validate the ordinary path against: a canonicalisation bug
# cannot agree with itself and still pass. What they cannot supply is a zone
# nobody operates on purpose - a delegation whose every DS names an algorithm we
# do not implement, a key published with the revoke bit set, an opt-out span
# standing in for a proof. Those are generated here.
#
# Ed25519 (algorithm 15, RFC 8080) unless a scenario is about RSA: the signatures
# are short, the keys are 32 bytes, and there is no per-signature randomness, so a
# regenerated fixture is byte-identical. `RsaKey` keeps that property by deriving
# its primes from a seed, and PKCS#1 v1.5 has no randomness. The root is replaced by a trust anchor of this file's own
# making, printed alongside each scenario.
#
# Usage:
#     python3 sign_fixtures.py           # every scenario
#     python3 sign_fixtures.py <name>    # just one

import hashlib
import math
import struct
import sys

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

# Signatures are pinned to the window the Odin tests use for FIXTURE_TIME.
FIXTURE_TIME = 1785664800  # must match FIXTURE_TIME in src/dnssec/fixtures_test.odin
INCEPTION = FIXTURE_TIME - 86400 * 30
EXPIRATION = FIXTURE_TIME + 86400 * 3650

TTL = 3600
# A fixture reply is authoritative NOERROR with the query id the Odin harness
# expects: QR, AA, RD and RA set.
QID = 0x1234
FLAGS = 0x8580

ALG_ED25519 = 15
DIGEST_SHA256 = 2
CLASS_IN = 1

A, NS, SOA, CNAME, PTR, MX, TXT = 1, 2, 6, 5, 12, 15, 16
AAAA, SRV, SVCB, HTTPS = 28, 33, 64, 65
DNAME = 39
DS, RRSIG, NSEC, DNSKEY, NSEC3 = 43, 46, 47, 48, 50
NSEC3PARAM = 51


def wire_name(name):
    """A presentation-form name as length-prefixed labels, case preserved."""
    if name in (".", ""):
        return b"\x00"
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode()
        assert len(raw) <= 63, label
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def canonical_name(name):
    """The same, lowercased: the form RFC 4034 section 6.2 signs over."""
    return wire_name(name.lower())


class Key:
    """One Ed25519 zone key, used as both KSK and ZSK."""

    def __init__(self, zone, seed):
        """Derive the key deterministically, so a regenerated fixture matches."""
        self.zone = zone
        self.priv = ed25519.Ed25519PrivateKey.from_private_bytes(
            hashlib.sha256(seed.encode()).digest()
        )
        self.pub = self.priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        # A single key per zone, acting as both KSK and ZSK. A scenario that
        # needs a different shape sets these after construction.
        self.flags = 257
        self.protocol = 3
        self.algorithm = ALG_ED25519

    @property
    def rdata(self):
        """The DNSKEY RDATA, which both the key tag and the DS digest run over."""
        return struct.pack("!HBB", self.flags, self.protocol, self.algorithm) + self.pub

    @property
    def tag(self):
        """The key tag of RFC 4034 appendix B."""
        acc = 0
        for i, b in enumerate(self.rdata):
            acc += (b << 8) if i % 2 == 0 else b
        acc += (acc >> 16) & 0xFFFF
        return acc & 0xFFFF

    def ds(self):
        """The SHA-256 DS RDATA for this key, as its parent would publish it."""
        return digest_ds(self, DIGEST_SHA256)

    def ds_text(self):
        """The same DS in presentation form, for a trust anchor in the tests."""
        return "%s IN DS %d %d %d %s" % (
            self.zone,
            self.tag,
            self.algorithm,
            DIGEST_SHA256,
            self.ds()[4:].hex().upper(),
        )


def probable_prime(n):
    """Whether `n` passes Miller-Rabin to the first twelve prime bases."""
    # Certain below 2^64, and far past any doubt a fixture needs above it.
    bases = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    if n < 2:
        return False
    for b in bases:
        if n % b == 0:
            return n == b
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for b in bases:
        x = pow(b, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def seeded_prime(seed, bits):
    """A prime of exactly `bits` bits with its top two set, derived from `seed`."""
    n = int.from_bytes(hashlib.shake_256(seed.encode()).digest(bits // 8 + 1), "big")
    n = n & ((1 << bits) - 1) | (3 << (bits - 2)) | 1
    while not probable_prime(n):
        n += 2
    return n


class RsaKey(Key):
    """An RSA zone-signing key (RFC 3110, RFC 5702), its primes derived from a seed."""

    # `wide_exponent` makes the private exponent 65537 and the public one as
    # wide as the modulus.

    DIGESTINFO = {
        8: bytes.fromhex("3031300d060960864801650304020105000420"),
        10: bytes.fromhex("3051300d060960864801650304020305000440"),
    }

    def __init__(self, zone, seed, modulus_bits, e=65537, wide_exponent=False, algorithm=8):
        """Derive the key; the primes split `modulus_bits` evenly."""
        self.zone = zone
        self.flags = 256
        self.protocol = 3
        self.algorithm = algorithm
        attempt = 0
        while True:
            p = seeded_prime("%s-p%d" % (seed, attempt), modulus_bits // 2)
            q = seeded_prime("%s-q%d" % (seed, attempt), modulus_bits - modulus_bits // 2)
            lam = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
            attempt += 1
            if math.gcd(65537 if wide_exponent else e, lam) == 1:
                break
        self.n = p * q
        assert self.n.bit_length() == modulus_bits
        self.e, self.d = (pow(65537, -1, lam), 65537) if wide_exponent else (e, pow(e, -1, lam))
        exponent = self.e.to_bytes((self.e.bit_length() + 7) // 8, "big")
        length = bytes([len(exponent)]) if len(exponent) <= 255 else b"\x00" + struct.pack("!H", len(exponent))
        self.pub = length + exponent + self.n.to_bytes((modulus_bits + 7) // 8, "big")
        self.priv = self

    def sign(self, data):
        """RSASSA-PKCS1-v1_5 over `data` with the algorithm's digest."""
        k = (self.n.bit_length() + 7) // 8
        digest = (hashlib.sha512 if self.algorithm == 10 else hashlib.sha256)(data).digest()
        t = self.DIGESTINFO[self.algorithm] + digest
        em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
        s = pow(int.from_bytes(em, "big"), self.d, self.n)
        assert pow(s, self.e, self.n) == int.from_bytes(em, "big")
        return s.to_bytes(k, "big")


class RR:
    """One resource record, carrying its RDATA already encoded."""

    def __init__(self, name, rtype, rdata, ttl=3600):
        """Hold one record; `rdata` is already in wire form."""
        self.name, self.type, self.rdata, self.ttl = name, rtype, rdata, ttl

    def wire(self):
        """The record as it goes in a message section."""
        return (
            wire_name(self.name)
            + struct.pack("!HHI", self.type, CLASS_IN, self.ttl)
            + struct.pack("!H", len(self.rdata))
            + self.rdata
        )


def labels_of(name):
    """The labels of a presentation-form name, root and empties dropped."""
    return [label for label in name.rstrip(".").split(".") if label]


def signed_label_count(owner):
    """The Labels field an honest signature over `owner` carries."""
    # RFC 4034 section 3.1.3 counts the owner name's labels without a leading
    # asterisk, so a zone's own `*.example.com.` counts two rather than three.
    return len([label for label in labels_of(owner) if label != "*"])


def signing_owner(owner, labels):
    """The name a signature is computed under, which is `owner` unless it expands."""
    # A Labels field short of the owner's own count says a wildcard answered, and
    # RFC 4035 section 5.3.2 has the signature computed over that wildcard rather
    # than over the name it was expanded to.
    parts = labels_of(owner)
    if labels >= len(parts) or owner.startswith("*."):
        return owner
    return "*." + ".".join(parts[len(parts) - labels:]) + "."


def sign(rrset, key, signer=None, labels=None, covered=None, window=None, tag=None):
    """Build an RRSIG over `rrset`, which is one owner name and one type."""
    # The validity window comes from the module constants unless `window` names
    # an (inception, expiration) pair. Moving the clock lapses every signature
    # in a chain at once; a scenario that needs one step out of its window and
    # the rest inside signs that step differently. The TTLs are always the
    # module's.
    #
    # `signer` and `labels` default to the truthful values and are overridable
    # because two tests need a signature that is internally consistent with an
    # untruthful one - see `check_signature_test.odin`. `covered` signs the
    # set's RDATA as if it were that type, which is what its key holder can
    # make of any RDATA it likes. `tag` names a key other than the one signing,
    # which a forger does to have its signature tried at all.
    signer = signer if signer is not None else key.zone
    owner = rrset[0].name
    rtype = covered if covered is not None else rrset[0].type
    if labels is None:
        labels = signed_label_count(owner)
    prefix = (
        struct.pack("!HBBI", rtype, key.algorithm, labels, TTL)
        + struct.pack("!II", *(reversed(window) if window else (EXPIRATION, INCEPTION)))
        + struct.pack("!H", tag if tag is not None else key.tag)
        + canonical_name(signer)
    )

    # RFC 4034 section 6.3: the RRset in canonical order, duplicates dropped.
    sign_owner = signing_owner(owner, labels)

    body = b""
    for rdata in sorted({rr.rdata for rr in rrset}):
        body += (
            canonical_name(sign_owner)
            + struct.pack("!HHI", rtype, CLASS_IN, TTL)
            + struct.pack("!H", len(rdata))
            + rdata
        )

    signature = key.priv.sign(prefix + body)
    return RR(owner, RRSIG, prefix + signature, TTL)


def type_bitmap(types):
    """The NSEC type bit maps of RFC 4034 section 4.1.2."""
    windows = {}
    for rtype in types:
        window, bit = rtype >> 8, rtype & 0xFF
        windows.setdefault(window, bytearray(32))[bit // 8] |= 0x80 >> (bit % 8)
    out = b""
    for window in sorted(windows):
        bitmap = windows[window]
        length = max(i for i, byte in enumerate(bitmap) if byte) + 1
        out += bytes([window, length]) + bytes(bitmap[:length])
    return out


def nsec_rdata(next_name, types):
    """The next owner name and the types present at this one."""
    return wire_name(next_name) + type_bitmap(types)


B32HEX = "0123456789abcdefghijklmnopqrstuv"


def base32hex(raw):
    """Base 32 with the extended hex alphabet, which is how NSEC3 owners read."""
    bits = "".join(format(byte, "08b") for byte in raw)
    assert len(bits) % 40 == 0, "an SHA-1 hash is 20 bytes, so this always divides"
    return "".join(B32HEX[int(bits[i:i + 5], 2)] for i in range(0, len(bits), 5))


def nsec3_hash(name, salt, iterations):
    """RFC 5155 section 5: SHA-1 over the canonical name, salted and iterated."""
    # SHA-1 is not a choice here. It is the only hash algorithm NSEC3 has ever
    # been assigned (RFC 5155 appendix A.1, value 1), so a fixture hashed with
    # anything else is a record no validator would match. Nothing is being
    # authenticated by it either: what makes these records trustworthy is the
    # Ed25519 RRSIG over them.
    digest = hashlib.sha1(canonical_name(name) + salt).digest()  # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
    for _ in range(iterations):
        digest = hashlib.sha1(digest + salt).digest()  # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
    return digest


def nsec3_rdata(next_hash, types, salt, iterations, flags=0):
    """The NSEC3 RDATA of RFC 5155 section 3.2."""
    return (
        struct.pack("!BBH", 1, flags, iterations)
        + bytes([len(salt)]) + salt
        + bytes([len(next_hash)]) + next_hash
        + type_bitmap(types)
    )


def nsec3_chain(zone, nodes, salt, iterations, flags=0):
    """One NSEC3 record per name, in hash order, the last wrapping to the first."""
    # Keyed by the name each record speaks for, so a scenario can pick the one
    # its message needs without depending on where in the chain it landed.
    hashed = sorted(
        ((nsec3_hash(name, salt, iterations), name, types) for name, types in nodes),
        key=lambda entry: entry[0],
    )
    out = {}
    for i, (digest, name, types) in enumerate(hashed):
        owner = base32hex(digest) + "." + zone
        next_hash = hashed[(i + 1) % len(hashed)][0]
        out[name] = RR(owner, NSEC3, nsec3_rdata(next_hash, types, salt, iterations, flags))
    return out


def message(qname, qtype, answer, authority=(), additional=(), rcode=0):
    """One authoritative reply, as the fixture query callback returns it."""
    header = struct.pack(
        "!HHHHHH", QID, FLAGS | rcode, 1, len(answer), len(authority), len(additional)
    )
    out = header + wire_name(qname) + struct.pack("!HH", qtype, CLASS_IN)
    for section in (answer, authority, additional):
        for rr in section:
            out += rr.wire()
    return out


def emit(key, name, rtype, wire):
    """Print one `Fixture` literal, wrapped the way the Odin files are written."""
    text = wire.hex()
    lines = [text[i:i + 96] for i in range(0, len(text), 96)]
    body = '" +\n\t\t\t"'.join(lines)
    print("\t{")
    print('\t\tkey   = "%s",' % key)
    print('\t\tname  = "%s",' % name)
    print("\t\ttype  = .%s," % rtype)
    print('\t\twire  = "%s",' % body)
    print("\t},")


SCENARIOS = {}


def scenario(fn):
    """Register a scenario so it can be generated by name."""
    SCENARIOS[fn.__name__] = fn
    return fn


@scenario
def algorithm_downgrade():
    """Cover a delegation naming two DS algorithms, one of them unknown here."""
    # RFC 6840 section 5.11: a validator needs one DS it can follow, and the
    # presence of a DS for an algorithm it does not implement neither breaks the
    # delegation nor excuses it from checking the one it does. Getting this wrong
    # in either direction is a downgrade: refuse the whole set and a zone mid
    # rollover goes dark, accept the unknown one as sufficient and an attacker who
    # can strip the usable DS turns a signed zone insecure.
    root = Key(".", "downgrade-root")
    child = Key("dgtest.", "downgrade-child")

    # The real DS, plus one naming algorithm 253 - private use, and nothing this
    # build implements.
    unknown = struct.pack("!HBB", child.tag, 253, DIGEST_SHA256) + hashlib.sha256(b"nope").digest()

    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("dg_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))

    ds_set = [RR("dgtest.", DS, unknown), RR("dgtest.", DS, child.ds())]
    emit("dg_ds", "dgtest.", "DS", message("dgtest.", DS, ds_set + [sign(ds_set, root)]))

    child_keys = [RR("dgtest.", DNSKEY, child.rdata)]
    emit("dg_dnskey", "dgtest.", "DNSKEY",
         message("dgtest.", DNSKEY, child_keys + [sign(child_keys, child)]))

    answer = [RR("www.dgtest.", A, bytes([192, 0, 2, 1]))]
    emit("dg_answer", "www.dgtest.", "A",
         message("www.dgtest.", A, answer + [sign(answer, child)]))


@scenario
def dname_to_root():
    """Cover a signed DNAME whose target is the root."""
    # RFC 6672 section 2.2 puts no restriction on the target, so `a.drtest.`
    # under `drtest. DNAME .` becomes `a.`, synthesized unsigned (section
    # 3.4.1). `dr_answer_mismatched` is the same DNAME beside a CNAME it could
    # not have produced.
    root = Key(".", "dname-root")
    child = Key("drtest.", "dname-root-child")

    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("dr_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))
    ds_set = [RR("drtest.", DS, child.ds())]
    emit("dr_ds", "drtest.", "DS", message("drtest.", DS, ds_set + [sign(ds_set, root)]))
    child_keys = [RR("drtest.", DNSKEY, child.rdata)]
    emit("dr_dnskey", "drtest.", "DNSKEY",
         message("drtest.", DNSKEY, child_keys + [sign(child_keys, child)]))

    dname = [RR("drtest.", DNAME, wire_name("."))]
    signed = dname + [sign(dname, child)]
    emit("dr_answer", "a.drtest.", "A",
         message("a.drtest.", A, signed + [RR("a.drtest.", CNAME, wire_name("a."))]))
    emit("dr_answer_mismatched", "a.drtest.", "A",
         message("a.drtest.", A, signed + [RR("a.drtest.", CNAME, wire_name("b."))]))


@scenario
def unsupported_algorithm_only():
    """Cover the same delegation with only the unknown-algorithm DS left."""
    # Nothing in the chain can be followed past this point, and RFC 6840 section
    # 5.2 makes that an insecure delegation rather than a broken one: the answer
    # is served without the AD bit rather than refused.
    root = Key(".", "unsupported-root")
    child = Key("uatest.", "unsupported-child")
    unknown = struct.pack("!HBB", child.tag, 253, DIGEST_SHA256) + hashlib.sha256(b"nope").digest()

    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("ua_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))

    ds_set = [RR("uatest.", DS, unknown)]
    emit("ua_ds", "uatest.", "DS", message("uatest.", DS, ds_set + [sign(ds_set, root)]))

    child_keys = [RR("uatest.", DNSKEY, child.rdata)]
    emit("ua_dnskey", "uatest.", "DNSKEY",
         message("uatest.", DNSKEY, child_keys + [sign(child_keys, child)]))

    answer = [RR("www.uatest.", A, bytes([192, 0, 2, 1]))]
    emit("ua_answer", "www.uatest.", "A",
         message("www.uatest.", A, answer + [sign(answer, child)]))


@scenario
def unsupported_digest_only():
    """Cover a DS we can follow by algorithm but not by digest type."""
    # Same outcome as an unknown algorithm, by the same section, and worth its own
    # fixture because the two fields are checked separately and only one of them
    # being consulted is an easy mistake to make.
    root = Key(".", "digest-root")
    child = Key("udtest.", "digest-child")
    # Digest type 3 is GOST R 34.11-94, withdrawn by RFC 6986.
    gost = struct.pack("!HBB", child.tag, ALG_ED25519, 3) + hashlib.sha256(b"gost").digest()[:32]

    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("ud_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))

    ds_set = [RR("udtest.", DS, gost)]
    emit("ud_ds", "udtest.", "DS", message("udtest.", DS, ds_set + [sign(ds_set, root)]))

    child_keys = [RR("udtest.", DNSKEY, child.rdata)]
    emit("ud_dnskey", "udtest.", "DNSKEY",
         message("udtest.", DNSKEY, child_keys + [sign(child_keys, child)]))

    answer = [RR("www.udtest.", A, bytes([192, 0, 2, 1]))]
    emit("ud_answer", "www.udtest.", "A",
         message("www.udtest.", A, answer + [sign(answer, child)]))


@scenario
def revoked_key():
    """Cover a zone whose apex key is published revoked (RFC 5011)."""
    # The key still hashes to the DS the parent published - revoking changes the
    # flags, which changes the key tag, but an attacker replaying an old DS would
    # not care. A validator that ignores the bit would keep trusting a key its
    # owner has publicly withdrawn, which is the entire point of revoking one.
    root = Key(".", "revoked-root")
    child = Key("rvtest.", "revoked-child")

    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("rv_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))

    # The DS is computed over the revoked key exactly as published, so the
    # binding to the parent is sound and only the revoke bit is in the way.
    child.flags = 257 | 0x0080
    ds_set = [RR("rvtest.", DS, child.ds())]
    emit("rv_ds", "rvtest.", "DS", message("rvtest.", DS, ds_set + [sign(ds_set, root)]))

    child_keys = [RR("rvtest.", DNSKEY, child.rdata)]
    emit("rv_dnskey", "rvtest.", "DNSKEY",
         message("rvtest.", DNSKEY, child_keys + [sign(child_keys, child)]))

    answer = [RR("www.rvtest.", A, bytes([192, 0, 2, 1]))]
    emit("rv_answer", "www.rvtest.", "A",
         message("www.rvtest.", A, answer + [sign(answer, child)]))


@scenario
def unfollowable_ds_beside_unsupported():
    """Cover a followable DS matching no key, beside one we cannot read."""
    # This is the case that tells the two layers of the check apart. `zone_step`
    # refuses a DS set with nothing usable in it before spending a DNSKEY lookup;
    # `fetch_keys` reaches the same verdict again after the lookup, for the set
    # that got past. Both must hold on their own, or a change to either goes
    # unnoticed because the other still produces the right answer.
    #
    # Here the Ed25519 DS is usable enough to get past the first check and then
    # matches nothing, while the algorithm-253 DS remains unevaluatable. A DS we
    # cannot check may yet be the right one, so the delegation is insecure rather
    # than bogus - the same conclusion, reached in the second place.
    root = Key(".", "unfollowable-root")
    child = Key("uftest.", "unfollowable-child")

    # Right algorithm, right digest type, right key tag - and a digest that is
    # not this key's.
    mismatched = (
        struct.pack("!HBB", child.tag, ALG_ED25519, DIGEST_SHA256)
        + hashlib.sha256(b"not this key").digest()
    )
    unknown = struct.pack("!HBB", child.tag, 253, DIGEST_SHA256) + hashlib.sha256(b"nope").digest()

    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("uf_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))

    ds_set = [RR("uftest.", DS, mismatched), RR("uftest.", DS, unknown)]
    emit("uf_ds", "uftest.", "DS", message("uftest.", DS, ds_set + [sign(ds_set, root)]))

    child_keys = [RR("uftest.", DNSKEY, child.rdata)]
    emit("uf_dnskey", "uftest.", "DNSKEY",
         message("uftest.", DNSKEY, child_keys + [sign(child_keys, child)]))

    answer = [RR("www.uftest.", A, bytes([192, 0, 2, 1]))]
    emit("uf_answer", "www.uftest.", "A",
         message("www.uftest.", A, answer + [sign(answer, child)]))


def a_rr(name, addr):
    """One A record, from a dotted-quad."""
    return RR(name, A, bytes(int(part) for part in addr.split(".")))


def aaaa_rr(name, addr):
    """One AAAA record, from the 16 bytes written as hex."""
    return RR(name, AAAA, bytes.fromhex(addr))


def srv_rr(name, target):
    """An SRV record at priority 0, weight 0, port 443."""
    return RR(name, SRV, struct.pack("!HHH", 0, 0, 443) + wire_name(target))


def https_rr(name, target, priority=1):
    """An HTTPS record with no parameters; priority 0 is AliasMode."""
    return RR(name, HTTPS, struct.pack("!H", priority) + wire_name(target))


def mx_rr(name, target, preference=10):
    """One MX record."""
    return RR(name, MX, struct.pack("!H", preference) + wire_name(target))


def soa_rr(zone):
    """The apex SOA, which a denial carries so the negative TTL has a source."""
    rdata = (
        wire_name("ns." + zone)
        + wire_name("hostmaster." + zone)
        + struct.pack("!IIIII", 1, 3600, 900, 604800, 300)
    )
    return RR(zone, SOA, rdata)


def hint_chain(root, children):
    """Emit the trust anchor and each signed zone the hint fixtures answer from."""
    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("sh_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))
    for child in children:
        ds_set = [RR(child.zone, DS, child.ds())]
        emit("sh_%s_ds" % child.zone.rstrip("."), child.zone, "DS",
             message(child.zone, DS, ds_set + [sign(ds_set, root)]))
        keys = [RR(child.zone, DNSKEY, child.rdata)]
        emit("sh_%s_dnskey" % child.zone.rstrip("."), child.zone, "DNSKEY",
             message(child.zone, DNSKEY, keys + [sign(keys, child)]))


def hints_that_hold_up(zone, other):
    """Emit the responses whose address hints a validator may keep."""
    # A target inside the zone the answer already established: the common case,
    # and the one that costs no lookup at all because the keys are in hand.
    answer = [srv_rr("_svc._tcp.hinttest.", "svc.hinttest.")]
    hints = [a_rr("svc.hinttest.", "192.0.2.10"),
             aaaa_rr("svc.hinttest.", "20010db8000000000000000000000010")]
    emit("sh_srv_same_zone", "_svc._tcp.hinttest.", "SRV",
         message("_svc._tcp.hinttest.", SRV, answer + [sign(answer, zone)],
                 additional=hints + [sign(hints[:1], zone), sign(hints[1:], zone)]))

    # A target in a second signed zone. Keeping this one means walking a chain
    # the answer never needed.
    answer = [https_rr("alt.hinttest.", "edge.other.")]
    hints = [a_rr("edge.other.", "198.51.100.20"),
             aaaa_rr("edge.other.", "20010db8000000000000000000000020")]
    emit("sh_https_cross_zone", "alt.hinttest.", "HTTPS",
         message("alt.hinttest.", HTTPS, answer + [sign(answer, zone)],
                 additional=hints + [sign(hints[:1], other), sign(hints[1:], other)]))

    # A ServiceMode TargetName of "." stands for the owner name (RFC 9460
    # section 2.5), so the hints to keep are the ones at the answer's own name.
    answer = [https_rr("hinttest.", ".")]
    hints = [a_rr("hinttest.", "192.0.2.1")]
    emit("sh_https_service_form", "hinttest.", "HTTPS",
         message("hinttest.", HTTPS, answer + [sign(answer, zone)],
                 additional=hints + [sign(hints, zone)]))


def hints_that_must_not(zone, other, nowhere):
    """Emit the responses whose address hints must not survive the prune."""
    # One MX answer carrying every kind of record that must not survive it: the
    # exchange's AAAA with no signature at all, a validly signed address for a
    # name the answer never named, and an attacker's unsigned glue.
    answer = [mx_rr("hinttest.", "mail.hinttest.")]
    signed = [a_rr("mail.hinttest.", "192.0.2.30")]
    bystander = [a_rr("bystander.hinttest.", "192.0.2.31")]
    additional = (
        signed + [sign(signed, zone)]
        + [aaaa_rr("mail.hinttest.", "20010db8000000000000000000000030")]
        + bystander + [sign(bystander, zone)]
        + [a_rr("ns.attacker.example.", "203.0.113.66")]
    )
    emit("sh_mx_mixed", "hinttest.", "MX",
         message("hinttest.", MX, answer + [sign(answer, zone)], additional=additional))

    # The signature is the zone's and covers this owner and type - over an
    # address that is not the one in the record beside it.
    answer = [srv_rr("_svc._tcp.hinttest.", "svc.hinttest.")]
    genuine = [a_rr("svc.hinttest.", "192.0.2.10")]
    emit("sh_forged_hint", "_svc._tcp.hinttest.", "SRV",
         message("_svc._tcp.hinttest.", SRV, answer + [sign(answer, zone)],
                 additional=[a_rr("svc.hinttest.", "203.0.113.99"), sign(genuine, zone)]))

    # AliasMode - priority zero - is a redirection the client follows by name
    # (RFC 9460 section 2.4.2), so its target names no hint to keep even when a
    # perfectly good signed address for it is sitting in the section.
    answer = [https_rr("alias.hinttest.", "edge.other.", priority=0)]
    hints = [a_rr("edge.other.", "198.51.100.20")]
    emit("sh_alias_mode", "alias.hinttest.", "HTTPS",
         message("alias.hinttest.", HTTPS, answer + [sign(answer, zone)],
                 additional=hints + [sign(hints, other)]))

    # A hint that verifies against a wildcard. Nothing in the message proves the
    # name had no records of its own, and that proof lives in a section this
    # server never validated - so the signature holding up is not enough.
    answer = [https_rr("alt2.hinttest.", "wild.hinttest.")]
    hints = [a_rr("wild.hinttest.", "192.0.2.40")]
    emit("sh_wildcard_hint", "alt2.hinttest.", "HTTPS",
         message("alt2.hinttest.", HTTPS, answer + [sign(answer, zone)],
                 additional=hints + [sign(hints, zone, labels=1)]))

    # A target in a zone nothing delegates to. The signature is real and the
    # chain cannot be built, which is the same as no signature at all here.
    answer = [https_rr("alt3.hinttest.", "edge.nosuch.")]
    hints = [a_rr("edge.nosuch.", "192.0.2.50")]
    emit("sh_unreachable_zone", "alt3.hinttest.", "HTTPS",
         message("alt3.hinttest.", HTTPS, answer + [sign(answer, zone)],
                 additional=hints + [sign(hints, nowhere)]))

    # Forty exchanges in forty zones, none of them reachable. What is being
    # counted is how many of them provoke a chain walk: a response naming more
    # targets than `MAX_HINT_TARGETS` must not buy a walk apiece, and must not
    # cost the answer its own verdict.
    answer = [mx_rr("hinttest.", "mx%d.z%d." % (i, i), preference=i) for i in range(40)]
    additional = [a_rr("mx%d.z%d." % (i, i), "192.0.2.%d" % (100 + i)) for i in range(40)]
    emit("sh_many_targets", "hinttest.", "MX",
         message("hinttest.", MX, answer + [sign(answer, zone)], additional=additional))


@scenario
def signed_address_hints():
    """Cover the address records that ride beside an HTTPS, SVCB, SRV or MX answer."""
    # RFC 9460 section 5 has an authoritative server put A and AAAA for the
    # target in the additional section so a client can connect without asking
    # again. Those are not glue - they are ordinary signed zone data - so a
    # resolver setting AD can keep the ones it authenticates, and must drop the
    # rest. Every shape that decision has to tell apart is here: a target inside
    # the zone the answer established, one in a second zone that needs a chain
    # walk of its own, one in a zone that cannot be reached at all, an unsigned
    # record, a forged one, a validly signed record for a name the answer never
    # named, and a wildcard expansion whose proof is nowhere in the message.
    root = Key(".", "hints-root")
    zone = Key("hinttest.", "hints-zone")
    other = Key("other.", "hints-other")
    # A zone with no delegation anywhere in these fixtures, so a hint signed by
    # it is a hint whose chain of trust cannot be built.
    nowhere = Key("nosuch.", "hints-nowhere")

    hint_chain(root, (zone, other))
    hints_that_hold_up(zone, other)
    hints_that_must_not(zone, other, nowhere)

@scenario
def zone_cut_under_empty_non_terminal():
    """Cover a signed zone whose apex sits two labels below its signed parent."""
    # `deep.mid.entest.` is a zone of its own, and `mid.entest.` between it and
    # `entest.` is an empty non-terminal: no NS, no DS, nothing but the names
    # under it. A chain walk that reads "no delegation here" as "nothing below
    # here is delegated either" stops at `entest.` and never reaches the keys
    # that signed the answer, which reaches the client as a forgery. The shape
    # is not exotic - `seed.btc.petertodd.net.` and `seed.bitcoin.sprovoost.nl.`
    # are both this, under an empty non-terminal their operators never named.
    root = Key(".", "ent-root")
    parent = Key("entest.", "ent-parent")
    child = Key("deep.mid.entest.", "ent-child")

    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("en_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))

    ds_set = [RR("entest.", DS, parent.ds())]
    emit("en_ds", "entest.", "DS", message("entest.", DS, ds_set + [sign(ds_set, root)]))

    parent_keys = [RR("entest.", DNSKEY, parent.rdata)]
    emit("en_dnskey", "entest.", "DNSKEY",
         message("entest.", DNSKEY, parent_keys + [sign(parent_keys, parent)]))

    # The empty non-terminal: it exists because something below it does, and it
    # holds nothing itself. NS absent is what makes it not a zone cut.
    mid_nsec = [RR("mid.entest.", NSEC, nsec_rdata("deep.mid.entest.", [RRSIG, NSEC]))]
    emit("en_mid_ds", "mid.entest.", "DS",
         message("mid.entest.", DS, [], mid_nsec + [sign(mid_nsec, parent)]))

    child_ds = [RR("deep.mid.entest.", DS, child.ds())]
    emit("en_deep_ds", "deep.mid.entest.", "DS",
         message("deep.mid.entest.", DS, child_ds + [sign(child_ds, parent)]))

    child_keys = [RR("deep.mid.entest.", DNSKEY, child.rdata)]
    emit("en_deep_dnskey", "deep.mid.entest.", "DNSKEY",
         message("deep.mid.entest.", DNSKEY, child_keys + [sign(child_keys, child)]))

    answer = [RR("deep.mid.entest.", A, bytes([192, 0, 2, 1]))]
    emit("en_answer", "deep.mid.entest.", "A",
         message("deep.mid.entest.", A, answer + [sign(answer, child)]))

    # One NSEC does both halves of an NXDOMAIN proof here: the span from the
    # apex to `zz.` swallows `nx.deep.mid.entest.` and the wildcard that would
    # otherwise have answered for it.
    apex_nsec = [
        RR("deep.mid.entest.", NSEC,
           nsec_rdata("zz.deep.mid.entest.", [A, NS, SOA, RRSIG, NSEC, DNSKEY])),
    ]
    denial = apex_nsec + [sign(apex_nsec, child)]
    emit("en_nx", "nx.deep.mid.entest.", "A",
         message("nx.deep.mid.entest.", A, [], denial, rcode=3))
    # The walk asks about the queried name itself before it settles on a zone,
    # so the denial has to answer a DS lookup too.
    emit("en_nx_ds", "nx.deep.mid.entest.", "DS",
         message("nx.deep.mid.entest.", DS, [], denial, rcode=3))


@scenario
def ds_denial_from_child_apex():
    """Cover a DS denial carried by the child's own apex record."""
    # A DS lives in the parent zone and nowhere else, so the record a child
    # signs at its own apex never lists the type - and a validator that reads
    # the missing bit as a denial can be handed the zone's genuine, published
    # apex NSEC and told the delegation is unsigned. Nothing is forged: the
    # records are copied verbatim and verify against the child's own keys, which
    # this server fetched by following the very DS it is then told is absent.
    #
    # Both zones below are signed and both have a real DS. `www` under each is
    # an ordinary name that is not a zone cut, which is the shape a legitimate
    # DS NODATA really has, and it is here so that refusing the apex cannot be
    # mistaken for refusing every DS denial.
    root = Key(".", "dsapex-root")
    child = Key("dstest.", "dsapex-child")
    child3 = Key("dstest3.", "dsapex-child3")
    # A third zone whose signer answers NODATA the way RFC 4470 allows, with an
    # NSEC minted for the question rather than one taken from the chain. Its bit
    # map holds only what that name really has to offer a validator, so neither
    # SOA nor NS appears on it, and reading the record alone cannot tell which
    # side of the cut it came from.
    blind = Key("bltest.", "dsapex-blind")

    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("da_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))

    # The genuine delegations. These are what make each zone come back Secure,
    # so that the denial below is read against the child's own keys.
    for tag, zone in (("da", child), ("da3", child3), ("bl", blind)):
        ds_set = [RR(zone.zone, DS, zone.ds())]
        emit("%s_ds" % tag, zone.zone, "DS", message(zone.zone, DS, ds_set + [sign(ds_set, root)]))
        keys = [RR(zone.zone, DNSKEY, zone.rdata)]
        emit("%s_dnskey" % tag, zone.zone, "DNSKEY", message(zone.zone, DNSKEY, keys + [sign(keys, zone)]))

    # NSEC. The apex record of `dstest.` exactly as the zone publishes it, in a
    # NODATA reply to `dstest. DS`.
    apex_nsec = [RR("dstest.", NSEC, nsec_rdata("www.dstest.", [A, NS, SOA, RRSIG, NSEC, DNSKEY]))]
    emit("da_apex_nodata", "dstest.", "DS",
         message("dstest.", DS, [], apex_nsec + [sign(apex_nsec, child)]))

    # The honest shape: `www.dstest.` is a name in the zone, not a cut, so no
    # NS and no SOA, and its NSEC really does settle that there is no DS there.
    www_nsec = [RR("www.dstest.", NSEC, nsec_rdata("dstest.", [A, RRSIG, NSEC]))]
    emit("da_www_nodata", "www.dstest.", "DS",
         message("www.dstest.", DS, [], www_nsec + [sign(www_nsec, child)]))

    # NSEC3, salt and iterations kept small: what is under test is which bits
    # the bit map carries, not how expensive the hash was to compute.
    salt = bytes.fromhex("0a0b")
    chain = nsec3_chain(
        "dstest3.",
        [
            ("dstest3.", [A, NS, SOA, RRSIG, DNSKEY, NSEC3PARAM]),
            ("www.dstest3.", [A, RRSIG]),
            ("unsigned.dstest3.", [NS]),
        ],
        salt,
        0,
    )

    apex_nsec3 = [chain["dstest3."]]
    emit("da3_apex_nodata", "dstest3.", "DS",
         message("dstest3.", DS, [], apex_nsec3 + [sign(apex_nsec3, child3)]))

    www_nsec3 = [chain["www.dstest3."]]
    emit("da3_www_nodata", "www.dstest3.", "DS",
         message("www.dstest3.", DS, [], www_nsec3 + [sign(www_nsec3, child3)]))

    # The minimally covering NSEC, at the apex of a zone that plainly has a DS.
    # RFC 4470 puts the next name one step past the owner - `\000.bltest.` as a
    # real zone would write it - but nothing here reads a span, because the
    # record matches the owner exactly, so an ordinary name says the same thing
    # without teaching this generator to escape a NUL. What matters is the bit
    # map: no DS, and nothing else naming whose side of the cut this came from.
    blind_nsec = [RR("bltest.", NSEC, nsec_rdata("a.bltest.", [RRSIG, NSEC]))]
    emit("bl_apex_nodata", "bltest.", "DS",
         message("bltest.", DS, [], blind_nsec + [sign(blind_nsec, blind)]))

    # The parent's word, which is the only one a DS question can take (RFC 4035
    # section 5.3.1). `unsigned.` and `unsigned.dstest3.` are delegations with
    # no DS, and the zone above each says so with a record on the name itself:
    # NS set, DS clear. That is a proven denial, and so Secure.
    unsigned_nsec = [RR("unsigned.", NSEC, nsec_rdata("zz.", [NS, RRSIG, NSEC]))]
    emit("da_unsigned_nodata", "unsigned.", "DS",
         message("unsigned.", DS, [], unsigned_nsec + [sign(unsigned_nsec, root)]))
    unsigned_nsec3 = [chain["unsigned.dstest3."]]
    emit("da3_unsigned_nodata", "unsigned.dstest3.", "DS",
         message("unsigned.dstest3.", DS, [], unsigned_nsec3 + [sign(unsigned_nsec3, child3)]))

    # A DS set at `dstest.` for a key the root never delegated to, signed by
    # `dstest.` itself. The signature verifies, and the zone it names is
    # reached by the genuine DS above - but a DS at `dstest.` belongs to the
    # root zone, so the child's signature over it vouches for nothing.
    fabricated = Key("dstest.", "fabricated")
    self_ds = [RR("dstest.", DS, fabricated.ds())]
    emit("da_self_ds", "dstest.", "DS", message("dstest.", DS, self_ds + [sign(self_ds, child)]))
    # The same RDATA signed by `dstest.` as an A set at its own apex. Nothing
    # that filters by type lets it near `check_signature`, so the test calls it
    # directly: the arithmetic holds over that RDATA read as A, and offered under
    # any other type only the type check refuses it.
    emit("da_self_ds_covers_a", "dstest.", "DS",
         message("dstest.", DS, self_ds + [sign(self_ds, child, covered=A)]))


@scenario
def relocated_wildcard_denial():
    """Cover a wildcard's own NSEC and RRSIG re-owned to some other name."""
    # RFC 4034 section 3.1.3 lets an RRSIG carry a Labels field shorter than its
    # owner name, and that is how a wildcard answer is signed: the signature is
    # computed over `*.<encloser>`, not over the name the asterisk stood in for.
    # Nothing in the signature names the owner it was published under, so the
    # zone's genuine `*.wctest. NSEC` and its genuine RRSIG - both public, both
    # fetchable with one harmless query - verify just as well after the owner
    # field has been rewritten to any other name in the zone.
    #
    # Rewritten once, the wildcard's bit map becomes a NODATA proof for a name
    # that really has the type. Rewritten twice with chosen owners, the two
    # spans cover a qname and the wildcard, and the pair proves NXDOMAIN for a
    # name the zone answers for. RFC 4592 section 4.7 is the reason this is
    # never legitimate: a wildcard owns an NSEC, but "synthesis of these records
    # will only occur when the query exactly matches the record", so a denial
    # record whose signature expanded is a denial record that was moved.
    #
    # `wdtest.` carries the same mistake on the other side of the same routine:
    # a DS RRset whose signature expanded. The digest binds the child's name, so
    # a plain replay of some other DS does not survive `ds_matches` - the one
    # here is what a signer that expanded a wildcard DS would emit, and the
    # chain walk must still refuse to take a zone cut from it.
    root = Key(".", "wcard-root")
    wc = Key("wctest.", "wcard-zone")

    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("wc_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))

    wc_ds = [RR(wc.zone, DS, wc.ds())]
    emit("wc_ds", wc.zone, "DS", message(wc.zone, DS, wc_ds + [sign(wc_ds, root)]))
    wc_keys = [RR(wc.zone, DNSKEY, wc.rdata)]
    emit("wc_dnskey", wc.zone, "DNSKEY", message(wc.zone, DNSKEY, wc_keys + [sign(wc_keys, wc)]))

    # The zone as it really is: an apex, a wildcard holding an A, and one
    # ordinary name holding an A and a TXT. Canonical order puts `*` before `r`,
    # so the chain is wctest. -> *.wctest. -> real.wctest. -> wctest.
    wc_soa = [soa_rr("wctest.")]
    wc_soa_sig = sign(wc_soa, wc)
    wild_rdata = nsec_rdata("real.wctest.", [A, RRSIG, NSEC])
    wild_nsec = [RR("*.wctest.", NSEC, wild_rdata)]
    # Labels 1, because RFC 4034 section 3.1.3 does not count the asterisk. This
    # is the signature the attack below reuses unchanged.
    wild_sig = sign(wild_nsec, wc)
    real_nsec = [RR("real.wctest.", NSEC, nsec_rdata("wctest.", [A, TXT, RRSIG, NSEC]))]
    real_sig = sign(real_nsec, wc)

    # The chain walk asks for a DS at each name on the way down. `real.wctest.`
    # is an ordinary name, so its own NSEC answers; `www.wctest.` does not exist,
    # so the wildcard's NSEC matches and `real.wctest.`'s covers it.
    emit("wc_real_ds", "real.wctest.", "DS",
         message("real.wctest.", DS, [], real_nsec + [real_sig] + wc_soa + [wc_soa_sig]))
    emit("wc_www_ds", "www.wctest.", "DS",
         message("www.wctest.", DS, [],
                 real_nsec + [real_sig] + wild_nsec + [wild_sig] + wc_soa + [wc_soa_sig]))

    # The attack. The wildcard's NSEC RDATA and its RRSIG, both verbatim, under
    # a rewritten owner: NODATA for `real.wctest. TXT`, which the zone really
    # holds and the wildcard's bit map does not list.
    relocated = [RR("real.wctest.", NSEC, wild_rdata), RR("real.wctest.", RRSIG, wild_sig.rdata)]
    emit("wc_relocated_nodata", "real.wctest.", "TXT",
         message("real.wctest.", TXT, [], relocated + wc_soa + [wc_soa_sig]))

    # The same two records again, under two owners chosen so that the spans
    # cover both what an NXDOMAIN has to deny: `s.wctest. -> real.wctest.` wraps
    # and so covers `www.wctest.`, and `!.wctest. -> real.wctest.` covers the
    # wildcard itself, since `!` sorts before `*`.
    relocated_nx = [
        RR("s.wctest.", NSEC, wild_rdata), RR("s.wctest.", RRSIG, wild_sig.rdata),
        RR("!.wctest.", NSEC, wild_rdata), RR("!.wctest.", RRSIG, wild_sig.rdata),
    ]
    emit("wc_relocated_nxdomain", "www.wctest.", "A",
         message("www.wctest.", A, [], relocated_nx + wc_soa + [wc_soa_sig], rcode=3))

    # The control, and the reason the refusal cannot simply be "the signature
    # expanded": a wildcard has an NSEC of its own, published under `*.wctest.`,
    # and it is what proves NODATA for a type the wildcard does not hold. Its
    # Labels field is not short - the asterisk is a label the name really has -
    # so this one has to keep working.
    emit("wc_wildcard_nodata", "www.wctest.", "TXT",
         message("www.wctest.", TXT, [],
                 wild_nsec + [wild_sig] + real_nsec + [real_sig] + wc_soa + [wc_soa_sig]))

    # The same relocation one section over. An answer-section NSEC is not a
    # proof of anything here, so this one is not an NXDOMAIN forged - it is an
    # authenticated statement about `nx.wctest.` that the zone never made,
    # carrying a chosen next-name and a chosen type bit map, going out at AD=1
    # and into the cache for whatever reads it there.
    #
    # The authority section is the genuine `*.wctest. NSEC`, unmodified, which
    # really does cover `nx.wctest.` - so the RFC 4035 section 5.3.4 proof the
    # answer's short Labels field calls for is one an attacker can make. That
    # the proof succeeds is the point: the expansion is provable and the record
    # is still forged, because RFC 4592 section 4.7 has an NSEC synthesised
    # only for a query that matches it exactly.
    moved_nsec = [RR("nx.wctest.", NSEC, wild_rdata), RR("nx.wctest.", RRSIG, wild_sig.rdata)]
    emit("wc_relocated_answer_nsec", "nx.wctest.", "NSEC",
         message("nx.wctest.", NSEC, moved_nsec,
                 wild_nsec + [wild_sig] + wc_soa + [wc_soa_sig]))
    # The chain walk asks for a DS at `nx.wctest.` on the way to that answer.
    # The wildcard matches the name and its NSEC denies the type; `real.wctest.`
    # is what proves no closer name exists.
    emit("wc_nx_ds", "nx.wctest.", "DS",
         message("nx.wctest.", DS, [],
                 wild_nsec + [wild_sig] + real_nsec + [real_sig] + wc_soa + [wc_soa_sig]))

    # The same refusal is owed to the other types that are never synthesised
    # from a wildcard, and these two do not come from rewriting an owner: a
    # relocated DS or SOA changes the signing input and the signature dies.
    # They are what a signer that wildcard signed a DS or an apex SOA emits,
    # which is the shape `wdtest.` already models for the chain walk - the
    # answer section is the one place left that took them.
    #
    # RFC 4592 section 4.6 has a DS at a wildcard "meaningless and harmless",
    # and section 4.1 has a wildcard owning an SOA be the apex, which cannot be
    # a source of synthesis. Neither expansion is a thing a zone can mean.
    nx = Key("nx.wctest.", "wcard-nxchild")
    nx_ds = [RR("nx.wctest.", DS, nx.ds())]
    emit("wc_expanded_ds_answer", "nx.wctest.", "DS",
         message("nx.wctest.", DS, nx_ds + [sign(nx_ds, wc, labels=1)],
                 wild_nsec + [wild_sig] + wc_soa + [wc_soa_sig]))
    nx_soa = [soa_rr("nx.wctest.")]
    emit("wc_expanded_soa_answer", "nx.wctest.", "SOA",
         message("nx.wctest.", SOA, nx_soa + [sign(nx_soa, wc, labels=1)],
                 wild_nsec + [wild_sig] + wc_soa + [wc_soa_sig]))
    wildcard_expanded_ds(root)
    wildcard_dname(root)


def wildcard_expanded_ds(root):
    """Emit `wdtest.`, whose DS at one child was signed as a wildcard expansion."""
    wd = Key("wdtest.", "wcard-dszone")
    ev = Key("evil.wdtest.", "wcard-evil")
    fi = Key("fine.wdtest.", "wcard-fine")

    ds_set = [RR(wd.zone, DS, wd.ds())]
    emit("wd_ds", wd.zone, "DS", message(wd.zone, DS, ds_set + [sign(ds_set, root)]))
    keys = [RR(wd.zone, DNSKEY, wd.rdata)]
    emit("wd_dnskey", wd.zone, "DNSKEY", message(wd.zone, DNSKEY, keys + [sign(keys, wd)]))

    # A DS set at `evil.wdtest.` whose digest names that child, so it
    # matches the key served below, but whose signature was computed over
    # `*.wdtest.`. Taking the cut means the walk moves to keys the parent never
    # attested under this name.
    evil_ds = [RR("evil.wdtest.", DS, ev.ds())]
    emit("wd_evil_ds", "evil.wdtest.", "DS",
         message("evil.wdtest.", DS, evil_ds + [sign(evil_ds, wd, labels=1)]))
    evil_keys = [RR("evil.wdtest.", DNSKEY, ev.rdata)]
    emit("wd_evil_dnskey", "evil.wdtest.", "DNSKEY",
         message("evil.wdtest.", DNSKEY, evil_keys + [sign(evil_keys, ev)]))
    evil_a = [a_rr("evil.wdtest.", "192.0.2.66")]
    emit("wd_evil_answer", "evil.wdtest.", "A",
         message("evil.wdtest.", A, evil_a + [sign(evil_a, ev)]))
    # An answer below that cut, signed by the parent as an expansion of
    # `*.wdtest.`. The signature verifies, and the proof the expansion then
    # calls for walks to the owner's zone - through the cut, which breaks.
    under_a = [a_rr("x.evil.wdtest.", "192.0.2.68")]
    emit("wd_wild_under_evil", "x.evil.wdtest.", "A",
         message("x.evil.wdtest.", A, under_a + [sign(under_a, wd, labels=1)]))

    # The control for that one: the same delegation shape a label over, with the
    # DS signed at its own name. Everything else about the two is identical, so
    # a chain that came apart here fails this one too rather than passing the
    # refusal off as a verdict about the Labels field.
    fine_ds = [RR("fine.wdtest.", DS, fi.ds())]
    emit("wd_fine_ds", "fine.wdtest.", "DS",
         message("fine.wdtest.", DS, fine_ds + [sign(fine_ds, wd)]))
    fine_keys = [RR("fine.wdtest.", DNSKEY, fi.rdata)]
    emit("wd_fine_dnskey", "fine.wdtest.", "DNSKEY",
         message("fine.wdtest.", DNSKEY, fine_keys + [sign(fine_keys, fi)]))
    fine_a = [a_rr("fine.wdtest.", "192.0.2.67")]
    emit("wd_fine_answer", "fine.wdtest.", "A",
         message("fine.wdtest.", A, fine_a + [sign(fine_a, fi)]))

    # A DS set at `gs.wdtest.` signed in the root's name with the key
    # `wdtest.` signs with, as a root sharing that key would sign it. The
    # signature verifies under a key of the parent's and the root is an
    # ancestor of the owner, so only the signer being the parent itself refuses
    # it: a DS is the parent's word (RFC 4035 section 5.2), not any ancestor's.
    gs = Key("gs.wdtest.", "wcard-gs")
    gs_ds = [RR("gs.wdtest.", DS, gs.ds())]
    emit("wd_gs_ds", "gs.wdtest.", "DS",
         message("gs.wdtest.", DS, gs_ds + [sign(gs_ds, wd, signer=".")]))
    gs_keys = [RR("gs.wdtest.", DNSKEY, gs.rdata)]
    emit("wd_gs_dnskey", "gs.wdtest.", "DNSKEY",
         message("gs.wdtest.", DNSKEY, gs_keys + [sign(gs_keys, gs)]))
    gs_a = [a_rr("gs.wdtest.", "192.0.2.69")]
    emit("wd_gs_answer", "gs.wdtest.", "A",
         message("gs.wdtest.", A, gs_a + [sign(gs_a, gs)]))


def wildcard_dname(root):
    """Emit `dwtest.`, which holds a wildcard DNAME and one ordinary name."""
    # The third caller of the same routine. `dname_covered` asks
    # `validate_rrset` about the DNAME and reads only the status, so on its own
    # it would vouch for an unsigned CNAME under a DNAME re-owned to a name the
    # wildcard does not stand for. What stops that is not there: the DNAME sits
    # in the answer section, so `validate_answer`'s own loop validates the same
    # RRset, records the expansion, and makes the RFC 4035 section 5.3.4 proof
    # a condition of the whole message.
    #
    # Both fixtures are here so that stays true, and so that the guard this
    # scenario is about is not copied to a site where it would refuse the
    # legitimate one: a DNAME may sit at a wildcard like any other type, and
    # then every redirection it makes carries an RRSIG one label short.
    dw = Key("dwtest.", "wcard-dname")
    ds_set = [RR(dw.zone, DS, dw.ds())]
    emit("dw_ds", dw.zone, "DS", message(dw.zone, DS, ds_set + [sign(ds_set, root)]))
    keys = [RR(dw.zone, DNSKEY, dw.rdata)]
    emit("dw_dnskey", dw.zone, "DNSKEY", message(dw.zone, DNSKEY, keys + [sign(keys, dw)]))

    soa = [soa_rr("dwtest.")]
    soa_sig = sign(soa, dw)
    # dwtest. -> *.dwtest. -> real.dwtest. -> dwtest. `real.dwtest.` is what
    # makes the relocation below a forgery rather than an expansion: the
    # wildcard does not stand for a name the zone already holds.
    wild_nsec = [RR("*.dwtest.", NSEC, nsec_rdata("real.dwtest.", [DNAME, RRSIG, NSEC]))]
    wild_nsec_sig = sign(wild_nsec, dw)
    real_nsec = [RR("real.dwtest.", NSEC, nsec_rdata("dwtest.", [A, RRSIG, NSEC]))]
    real_nsec_sig = sign(real_nsec, dw)
    denial = wild_nsec + [wild_nsec_sig] + real_nsec + [real_nsec_sig] + soa + [soa_sig]

    # The chain walk asks for a DS at each name on the way down, and none of
    # these four is a zone cut. `real.dwtest.`'s NSEC covers everything after
    # it, its own name included, so one denial answers all of them.
    for tag, name in (("y", "y.dwtest."), ("xy", "x.y.dwtest."),
                      ("real", "real.dwtest."), ("xreal", "x.real.dwtest.")):
        emit("dw_%s_ds" % tag, name, "DS", message(name, DS, [], denial))

    # The redirection as a server sends it: the DNAME under the name the
    # wildcard was expanded to, its RRSIG still counting one label, and the
    # CNAME synthesised from it, unsigned per RFC 6672 section 3.4.1. The
    # authority section carries the proof that `y.dwtest.` is not in the zone,
    # and no SOA, because nothing here is being denied.
    dname_rr = [RR("y.dwtest.", DNAME, wire_name("t.example."))]
    dname_sig = sign(dname_rr, dw, labels=1)
    cname = [RR("x.y.dwtest.", CNAME, wire_name("x.t.example."))]
    emit("dw_wildcard_dname", "x.y.dwtest.", "A",
         message("x.y.dwtest.", A, dname_rr + [dname_sig] + cname,
                 real_nsec + [real_nsec_sig]))

    # The same two records with the DNAME's owner rewritten to `real.dwtest.`,
    # which the zone holds and the wildcard therefore never stands for. The
    # proof that would have to accompany it is a denial of a name that exists,
    # so there is none to send.
    moved = [RR("real.dwtest.", DNAME, wire_name("t.example.")),
             RR("real.dwtest.", RRSIG, dname_sig.rdata)]
    moved_cname = [RR("x.real.dwtest.", CNAME, wire_name("x.t.example."))]
    emit("dw_relocated_dname", "x.real.dwtest.", "A",
         message("x.real.dwtest.", A, moved + moved_cname))


@scenario
def nsec3_name_error():
    """Cover a name error proven with NSEC3 in a zone whose chain holds up."""
    # Every other NSEC3 fixture here is a DS denial, where the walk down to the
    # name settles the question before the answer's own proof is read - under
    # opt-out the name comes back as an unsigned delegation, and without it the
    # step answers from a record on the name itself. Neither reaches
    # `validate_denial`'s NSEC3 proof, which is the one that hashes a closest
    # encloser, a next closer name and a wildcard.
    #
    # `n3test.` is that shape: signed, no opt-out, and asked about a name two
    # labels below its apex so the proof has to walk. The same three records
    # answer the DS lookup the chain walk makes on the way down, because they
    # are the denial that zone really sends for anything under `deep.n3test.`.
    root = Key(".", "n3err-root")
    zone = Key("n3test.", "n3err-zone")

    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("n3_root_dnskey", ".", "DNSKEY",
         message(".", DNSKEY, root_keys + [sign(root_keys, root)]))

    ds_set = [RR(zone.zone, DS, zone.ds())]
    emit("n3_ds", zone.zone, "DS", message(zone.zone, DS, ds_set + [sign(ds_set, root)]))
    keys = [RR(zone.zone, DNSKEY, zone.rdata)]
    emit("n3_dnskey", zone.zone, "DNSKEY", message(zone.zone, DNSKEY, keys + [sign(keys, zone)]))

    # Two names, so the chain is two spans and everything the zone does not hold
    # falls inside one of them. A two-byte salt and twelve iterations: what is
    # under test is how much hashing the proof asks for rather than how dear one
    # hash is, but the count is not zero, so a validator whose ceiling is below
    # it has something to refuse and the ceiling is carried from the
    # configuration to the proof by the test rather than by assertion.
    salt = bytes.fromhex("0e0f")
    chain = nsec3_chain(
        "n3test.",
        [
            ("n3test.", [A, NS, SOA, RRSIG, DNSKEY, NSEC3PARAM]),
            ("a.n3test.", [A, RRSIG]),
        ],
        salt,
        12,
    )

    # Each NSEC3 is its own owner name and so its own RRset, with a signature of
    # its own - a validator that verified one and read all of them would be
    # taking the rest on trust.
    authority = []
    for record in (chain["n3test."], chain["a.n3test."]):
        authority += [record, sign([record], zone)]

    # The reply under test, and the DS denial the walk reads on its way to it.
    # The name error carries the apex SOA a real one does, which is where a
    # cache reads its negative lifetime from (RFC 2308 section 5).
    soa = [soa_rr(zone.zone)]
    emit("n3_nx", "nx.deep.n3test.", "A",
         message("nx.deep.n3test.", A, [], soa + [sign(soa, zone)] + authority, rcode=3))
    emit("n3_deep_ds", "deep.n3test.", "DS",
         message("deep.n3test.", DS, [], authority, rcode=3))

    # The same name error with the chain re-signed under flag bit 0x02, which
    # nothing defines. RFC 5155 section 8.2: a validator MUST ignore such a
    # record, which leaves this reply nothing to prove the denial with. The walk
    # still reads the DS denial above, so only the answer's own proof changes.
    odd = nsec3_chain(
        "n3test.",
        [
            ("n3test.", [A, NS, SOA, RRSIG, DNSKEY, NSEC3PARAM]),
            ("a.n3test.", [A, RRSIG]),
        ],
        salt,
        12,
        flags=0x02,
    )
    odd_authority = []
    for record in (odd["n3test."], odd["a.n3test."]):
        odd_authority += [record, sign([record], zone)]
    emit("n3_nx_unknown_flags", "nx.deep.n3test.", "A",
         message("nx.deep.n3test.", A, [], soa + [sign(soa, zone)] + odd_authority, rcode=3))


@scenario
def deep_run_of_empty_non_terminals():
    """Cover a zone that answers every DS below its apex with a minted NSEC."""
    # RFC 4470 lets a zone answer a name it does not hold with an NSEC minted
    # for the question, and such a record says the name is there and carries no
    # NS - which is exactly an empty non-terminal. A zone serving those answers
    # every label of every name that way, so a client asking for a name eight
    # labels deep has the chain walk descend all eight, one blocking DS lookup
    # apiece, for one question. Nothing here is forged: every record verifies
    # against the zone's own key, which is what makes the cost real.
    #
    # `drtest.` is that zone, and `l1.l2.l3.l4.l5.l6.l7.l8.drtest.` the name.
    root = Key(".", "deeprun-root")
    zone = Key("drtest.", "deeprun-zone")

    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("dr_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))

    ds_set = [RR("drtest.", DS, zone.ds())]
    emit("dr_ds", "drtest.", "DS", message("drtest.", DS, ds_set + [sign(ds_set, root)]))

    zone_keys = [RR("drtest.", DNSKEY, zone.rdata)]
    emit("dr_dnskey", "drtest.", "DNSKEY",
         message("drtest.", DNSKEY, zone_keys + [sign(zone_keys, zone)]))

    # One DS denial per label of the name, each minted for the name asked about.
    # No NS bit, so none of them is a delegation, and the walk has to keep going
    # past every one of them.
    # The next name is the epsilon successor RFC 4470 section 3.1 asks for - the
    # queried name with a leading zero-octet label - and not something like
    # `zz.<name>`. The span of an NSEC denies everything strictly inside it, so a
    # next name any further along would have these records denying real names
    # below them, `sub.` among them.
    labels = ["l1", "l2", "l3", "l4", "l5", "l6", "l7", "l8"]
    for i, label in enumerate(labels):
        name = ".".join(labels[i:]) + ".drtest."
        minted = [RR(name, NSEC, nsec_rdata("\x00." + name, [RRSIG, NSEC]))]
        emit("dr_ds_%s" % label, name, "DS",
             message(name, DS, [], minted + [sign(minted, zone)]))

    # And the question itself: NODATA at the deepest name, denied the same way.
    qname = ".".join(labels) + ".drtest."
    minted = [RR(qname, NSEC, nsec_rdata("\x00." + qname, [RRSIG, NSEC]))]
    emit("dr_nodata", qname, "A", message(qname, A, [], minted + [sign(minted, zone)]))

    # A real zone cut at the bottom of the run, so that "the walk may skip the
    # descent" can never quietly become "the walk may stop descending". Its DS
    # is signed by `drtest.`, which is the closest zone above it - everything in
    # between being no cut at all.
    sub = Key("sub." + qname, "deeprun-sub")
    sub_ds = [RR(sub.zone, DS, sub.ds())]
    emit("dr_sub_ds", sub.zone, "DS", message(sub.zone, DS, sub_ds + [sign(sub_ds, zone)]))

    sub_keys = [RR(sub.zone, DNSKEY, sub.rdata)]
    emit("dr_sub_dnskey", sub.zone, "DNSKEY",
         message(sub.zone, DNSKEY, sub_keys + [sign(sub_keys, sub)]))

    sub_answer = [RR(sub.zone, A, bytes([192, 0, 2, 1]))]
    emit("dr_sub_answer", sub.zone, "A",
         message(sub.zone, A, sub_answer + [sign(sub_answer, sub)]))

    # A DS answer whose denial verifies but speaks for some other name, which is
    # what a step reads as broken. It stands in for the one way a remembered
    # non-cut turns harmful: the name it names stops existing, the walk skips it
    # on the memo's word, and the denial that comes back is for a name one label
    # too far down - under NSEC3 that is neither matched nor covered. The walk
    # has to forget the name above rather than keep reading it for an hour.
    stray = [RR("zzz.drtest.", NSEC, nsec_rdata("\x00.zzz.drtest.", [RRSIG, NSEC]))]
    emit("dr_stray_denial", "b.c.drtest.", "DS",
         message("b.c.drtest.", DS, [], stray + [sign(stray, zone)]))

    # And the same step broken the other way: a DS answer with nothing in it to
    # read. That is what a delegation appearing at a remembered non-cut looks
    # like from here - the question lands inside the new child zone, and what it
    # signs is not the parent's to verify, so the denial is dropped and both
    # slices come back empty.
    emit("dr_bare_ds", "e.f.drtest.", "DS", message("e.f.drtest.", DS, []))

    # A NODATA from the zone below the run, for the denial path's own version of
    # the heal: the answer path reaches `validate_rrset`, a denial reaches
    # `validate_denial`, and each has to give back a name the walk could not
    # reach on its own account.
    sub_nodata = [RR(sub.zone, NSEC,
                     nsec_rdata("zz." + sub.zone, [A, NS, SOA, RRSIG, NSEC, DNSKEY]))]
    emit("dr_sub_nodata", sub.zone, "AAAA",
         message(sub.zone, AAAA, [], sub_nodata + [sign(sub_nodata, sub)]))

    # The parent's own record at the zone cut: NS set, SOA clear, which is what
    # a delegation NSEC looks like. Its span swallows everything under `sub.`,
    # the wildcard included - but RFC 6840 section 4.1 says a record from the
    # parent side of a cut speaks for nothing below it, so it must not be
    # allowed to deny a name inside the child. Signed by `drtest.`, because the
    # parent is who publishes it.
    deleg = [RR(sub.zone, NSEC, nsec_rdata("zz." + sub.zone, [NS, RRSIG, NSEC]))]
    emit("dr_delegation_nsec", "www." + sub.zone, "A",
         message("www." + sub.zone, A, [], deleg + [sign(deleg, zone)], rcode=3))
    # The same record answering the DS the walk asks on its way down, which is
    # what lets the walk settle on the parent and read the denial above against
    # the parent's keys. Whoever can put the one in front of the validator can
    # put the other.
    emit("dr_www_ds", "www." + sub.zone, "DS",
         message("www." + sub.zone, DS, [], deleg + [sign(deleg, zone)], rcode=3))


@scenario
def ipv6_reverse_name_error():
    """Cover an NXDOMAIN for a full-length IPv6 reverse name (issue #352)."""
    # A reverse name for an IPv6 address is one nibble per label: thirty-two of
    # them under `ip6.arpa.`, thirty-four in all. The chain that answers one is
    # ordinary in every other way - four zone cuts, and a run of empty
    # non-terminals between `ip6.arpa.` and the zone that holds the address
    # space - so nothing here is exotic. What it is, is long, which is the whole
    # of the issue: `zone_trust` bounded the walk by the question's label count,
    # so every name of this shape was refused before a single DS was asked for.
    #
    # `2001:4860:4860::8888`, which is what the issue measured against.
    qname = ("8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0."
             "6.8.4.0.6.8.4.1.0.0.2.ip6.arpa.")
    parts = labels_of(qname)
    assert len(parts) == 34, len(parts)

    def suffix(n):
        """The last `n` labels of the question, as a name."""
        return ".".join(parts[len(parts) - n:]) + "."

    root = Key(".", "ip6rev-root")
    arpa = Key("arpa.", "ip6rev-arpa")
    ip6 = Key("ip6.arpa.", "ip6rev-ip6")
    # The /32 the address sits in, which is where a real delegation ends up.
    apex = Key(suffix(14), "ip6rev-apex")
    assert apex.zone == "0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa.", apex.zone

    print("// anchor: %s" % root.ds_text())
    root_keys = [RR(".", DNSKEY, root.rdata)]
    emit("r6_root_dnskey", ".", "DNSKEY",
         message(".", DNSKEY, root_keys + [sign(root_keys, root)]))

    for child, parent, tag in ((arpa, root, "arpa"), (ip6, arpa, "ip6"), (apex, ip6, "apex")):
        ds_set = [RR(child.zone, DS, child.ds())]
        emit("r6_ds_%s" % tag, child.zone, "DS",
             message(child.zone, DS, ds_set + [sign(ds_set, parent)]))
        keys = [RR(child.zone, DNSKEY, child.rdata)]
        emit("r6_dnskey_%s" % tag, child.zone, "DNSKEY",
             message(child.zone, DNSKEY, keys + [sign(keys, child)]))

    # Every nibble between `ip6.arpa.` and the delegation is an empty
    # non-terminal: the name exists, holds nothing, and is no zone cut - so the
    # walk has to read a DS denial for each and keep going. The next name is the
    # epsilon successor of RFC 4470 section 3.1, which denies nothing at all.
    for n in range(3, 14):
        name = suffix(n)
        ent = [RR(name, NSEC, nsec_rdata("\x00." + name, [RRSIG, NSEC]))]
        emit("r6_ds_ent%d" % n, name, "DS",
             message(name, DS, [], ent + [sign(ent, ip6)]))

    # Below the delegation nothing exists, and the zone says so with one NSEC:
    # its span runs from the apex to the only other name in it, which covers
    # every nibble under the apex and `*.<apex>` with them. That one record is
    # what ends the walk - the first name below the apex is absent, so no zone
    # cut can be hiding further down - and what proves the name error itself.
    absent = [RR(apex.zone, NSEC,
                 nsec_rdata("z." + apex.zone, [NS, SOA, RRSIG, NSEC, DNSKEY]))]
    emit("r6_ds_below_apex", suffix(15), "DS",
         message(suffix(15), DS, [], absent + [sign(absent, apex)], rcode=3))
    emit("r6_nxdomain", qname, "PTR",
         message(qname, PTR, [], absent + [sign(absent, apex)], rcode=3))


@scenario
def nsec3_signed_cut_below_ceiling():
    """Cover a signed child under an empty non-terminal of a zone past the ceiling."""
    # Issue #331. The walk cannot read `e.c3test.`'s DS denial once the ceiling
    # is below twelve, so it keeps the parent's keys past it - and must stop
    # holding that against anything once `s.e.c3test.` turns out to be a DS the
    # parent signed. The child's own signed answer and an unsigned one forged
    # for the same name are the two things that say whether it did.
    root = Key(".", "c3cut-root")
    zone = Key("c3test.", "c3cut-zone")
    child = Key("s.e.c3test.", "c3cut-child")

    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("c3_root_dnskey", ".", "DNSKEY",
         message(".", DNSKEY, root_keys + [sign(root_keys, root)]))
    ds_set = [RR(zone.zone, DS, zone.ds())]
    emit("c3_ds", zone.zone, "DS", message(zone.zone, DS, ds_set + [sign(ds_set, root)]))
    keys = [RR(zone.zone, DNSKEY, zone.rdata)]
    emit("c3_dnskey", zone.zone, "DNSKEY", message(zone.zone, DNSKEY, keys + [sign(keys, zone)]))

    chain = nsec3_chain(
        "c3test.",
        [
            ("c3test.", [NS, SOA, RRSIG, DNSKEY, NSEC3PARAM]),
            ("e.c3test.", []),
            ("s.e.c3test.", [NS, DS, RRSIG]),
        ],
        bytes.fromhex("0e0f"),
        12,
    )
    ent = chain["e.c3test."]
    emit("c3_ent_ds", "e.c3test.", "DS",
         message("e.c3test.", DS, [], [ent, sign([ent], zone)]))

    child_ds = [RR(child.zone, DS, child.ds())]
    emit("c3_child_ds", child.zone, "DS",
         message(child.zone, DS, child_ds + [sign(child_ds, zone)]))
    child_keys = [RR(child.zone, DNSKEY, child.rdata)]
    emit("c3_child_dnskey", child.zone, "DNSKEY",
         message(child.zone, DNSKEY, child_keys + [sign(child_keys, child)]))
    answer = [a_rr(child.zone, "192.0.2.53")]
    emit("c3_answer", child.zone, "A", message(child.zone, A, answer + [sign(answer, child)]))


@scenario
def wildcard_nodata():
    """Cover a wildcard NODATA under an opt-out span, and one from a wildcard delegation."""
    # Issue #334. The wildcard's record stands in for the name, so it has to
    # pass what a record on the name would: NS without SOA is a wildcard
    # delegation, which answers with a referral rather than NODATA. And RFC 5155
    # section 9.2 forbids AD over a next closer cover with opt-out set, wildcard
    # or not. `wotest.` is the NSEC3 opt-out zone, `wntest.` the NSEC zone
    # whose wildcard is a delegation. The walk's DS question for `foo.` gets
    # the same denial the zone sends for any type there.
    root = Key(".", "wnodata-root")
    opt = Key("wotest.", "wnodata-opt-out")
    deleg = Key("wntest.", "wnodata-delegation")

    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("wn_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))
    for key in (opt, deleg):
        ds_set = [RR(key.zone, DS, key.ds())]
        emit("wn_ds_" + key.zone[:-1], key.zone, "DS", message(key.zone, DS, ds_set + [sign(ds_set, root)]))
        keys = [RR(key.zone, DNSKEY, key.rdata)]
        emit("wn_dnskey_" + key.zone[:-1], key.zone, "DNSKEY",
             message(key.zone, DNSKEY, keys + [sign(keys, key)]))

    chain = nsec3_chain(
        "wotest.",
        [
            ("wotest.", [NS, SOA, RRSIG, DNSKEY, NSEC3PARAM]),
            ("*.wotest.", [MX, RRSIG]),
        ],
        bytes.fromhex("0e0f"),
        12,
        flags=1,
    )
    soa = [soa_rr(opt.zone)]
    authority = soa + [sign(soa, opt)]
    for record in chain.values():
        authority += [record, sign([record], opt)]
    emit("wn_opt_out", "foo.wotest.", "A", message("foo.wotest.", A, [], authority))
    emit("wn_opt_out_ds", "foo.wotest.", "DS", message("foo.wotest.", DS, [], authority))

    soa = [soa_rr(deleg.zone)]
    authority = soa + [sign(soa, deleg)]
    for owner, next_name, types in (
        ("wntest.", "*.wntest.", [NS, SOA, RRSIG, NSEC, DNSKEY]),
        ("*.wntest.", "wntest.", [NS, RRSIG, NSEC]),
    ):
        nsec = [RR(owner, NSEC, nsec_rdata(next_name, types))]
        authority += nsec + [sign(nsec, deleg)]
    emit("wn_delegation", "foo.wntest.", "A", message("foo.wntest.", A, [], authority))
    emit("wn_delegation_ds", "foo.wntest.", "DS", message("foo.wntest.", DS, [], authority))


@scenario
def empty_non_terminal_denials():
    """Cover denials whose covering NSEC shows the name is an empty non-terminal."""
    # `b.enxtest.` exists only because `c.b.enxtest.` does, so the span
    # `a.enxtest. NSEC c.b.enxtest.` is its NODATA proof (RFC 7129 section 5.4).
    # The same records under rcode 3 deny nothing (RFC 4035 section 3.1.3), and
    # the same span is no next closer cover for `*.enxtest.` answering
    # `x.b.enxtest.`, since `b.enxtest.` is closer (RFC 4592 section 2.2.2).
    root = Key(".", "ent-denial-root")
    zone = Key("enxtest.", "ent-denial-zone")
    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("ex_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))
    ds_set = [RR("enxtest.", DS, zone.ds())]
    emit("ex_ds", "enxtest.", "DS", message("enxtest.", DS, ds_set + [sign(ds_set, root)]))
    keys = [RR("enxtest.", DNSKEY, zone.rdata)]
    emit("ex_dnskey", "enxtest.", "DNSKEY", message("enxtest.", DNSKEY, keys + [sign(keys, zone)]))

    def nsec(owner, next_name, types):
        rrset = [RR(owner, NSEC, nsec_rdata(next_name, types))]
        return rrset + [sign(rrset, zone)]

    wild = nsec("*.enxtest.", "a.enxtest.", [A, RRSIG, NSEC])
    span = nsec("a.enxtest.", "c.b.enxtest.", [A, RRSIG, NSEC])
    tail = nsec("c.b.enxtest.", "enxtest.", [A, RRSIG, NSEC])
    soa = [soa_rr("enxtest.")]
    soa += [sign(soa, zone)]

    emit("ex_b_ds", "b.enxtest.", "DS", message("b.enxtest.", DS, [], span + soa))
    emit("ex_b_nodata", "b.enxtest.", "A", message("b.enxtest.", A, [], span + soa))
    emit("ex_b_nx", "b.enxtest.", "A", message("b.enxtest.", A, [], span + soa, rcode=3))

    expanded = [a_rr("x.enxtest.", "192.0.2.1")]
    emit("ex_x_wildcard", "x.enxtest.", "A",
         message("x.enxtest.", A, expanded + [sign(expanded, zone, labels=1)], tail))
    emit("ex_x_ds", "x.enxtest.", "DS", message("x.enxtest.", DS, [], wild + tail + soa))
    forged = [a_rr("x.b.enxtest.", "192.0.2.1")]
    emit("ex_xb_wildcard", "x.b.enxtest.", "A",
         message("x.b.enxtest.", A, forged + [sign(forged, zone, labels=1)], span))
    emit("ex_xb_ds", "x.b.enxtest.", "DS", message("x.b.enxtest.", DS, [], tail + span + soa, rcode=3))

    # `x.*.exwild.` makes `*.exwild.` an empty non-terminal wildcard, so a name
    # it answers for gets NODATA, and the same proof under rcode 3 denies
    # nothing.
    wzone = Key("exwild.", "ent-denial-wildcard")
    ds_set = [RR("exwild.", DS, wzone.ds())]
    emit("ex_wild_ds", "exwild.", "DS", message("exwild.", DS, ds_set + [sign(ds_set, root)]))
    keys = [RR("exwild.", DNSKEY, wzone.rdata)]
    emit("ex_wild_dnskey", "exwild.", "DNSKEY", message("exwild.", DNSKEY, keys + [sign(keys, wzone)]))
    proof = []
    for owner, next_name, types in (
        ("exwild.", "x.*.exwild.", [NS, SOA, RRSIG, NSEC, DNSKEY]),
        ("a.exwild.", "exwild.", [A, RRSIG, NSEC]),
    ):
        rrset = [RR(owner, NSEC, nsec_rdata(next_name, types))]
        proof += rrset + [sign(rrset, wzone)]
    wsoa = [soa_rr("exwild.")]
    proof += wsoa + [sign(wsoa, wzone)]
    for name in ("nx.exwild.", "ny.exwild."):
        emit("ex_%s_ds" % name[:2], name, "DS", message(name, DS, [], proof))
    emit("ex_nx_nodata", "nx.exwild.", "A", message("nx.exwild.", A, [], proof))
    emit("ex_ny_nx", "ny.exwild.", "A", message("ny.exwild.", A, [], proof, rcode=3))


def digest_ds(key, digest_type, digest=None):
    """Build a DS for `key` under `digest_type`, hashed with it unless `digest` is given."""
    if digest is None:
        hasher = {1: hashlib.sha1, 2: hashlib.sha256, 4: hashlib.sha384}[digest_type]
        digest = hasher(canonical_name(key.zone) + key.rdata).digest()
    return struct.pack("!HBB", key.tag, key.algorithm, digest_type) + digest


def ds_text_of(zone, rdata):
    """A DS RDATA in presentation form, for a trust anchor in the tests."""
    tag, algorithm, digest_type = struct.unpack("!HBB", rdata[:4])
    return "%s IN DS %d %d %d %s" % (zone, tag, algorithm, digest_type, rdata[4:].hex().upper())


@scenario
def ds_digest_preference():
    """Cover DS sets naming a key by SHA-1 beside a SHA-256 or SHA-384 DS."""
    # RFC 4509 section 3: a validator SHOULD ignore a SHA-1 DS when the set
    # holds a SHA-256 one. Each zone's DS set holds a SHA-1 DS that matches its
    # key; beside it, nothing, a SHA-256 DS that matches too, a SHA-256 or
    # SHA-384 DS that matches nothing, or a SHA-256 DS one byte short. The root
    # is anchored by a SHA-1 DS beside a SHA-256 one that matches nothing, for
    # the trust anchor road.
    root = Key(".", "dsdigest-root")
    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    print("// anchor sha1: %s" % ds_text_of(".", digest_ds(root, 1)))
    print("// anchor wrong sha256: %s" % ds_text_of(".", digest_ds(root, 2, hashlib.sha256(b"not the key").digest())))
    emit("dd_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))
    nowhere256 = hashlib.sha256(b"not the key").digest()
    nowhere384 = hashlib.sha384(b"not the key").digest()
    zones = (
        ("ddsha1.", lambda k: [digest_ds(k, 1)]),
        ("ddboth.", lambda k: [digest_ds(k, 1), digest_ds(k, 2)]),
        ("ddwrong.", lambda k: [digest_ds(k, 1), digest_ds(k, 2, nowhere256)]),
        ("ddwrong384.", lambda k: [digest_ds(k, 1), digest_ds(k, 4, nowhere384)]),
        ("ddshort.", lambda k: [digest_ds(k, 1), digest_ds(k, 2, digest_ds(k, 2)[4:-1])]),
    )
    for zone, published in zones:
        tag = zone[2:-1]
        key = Key(zone, "dsdigest-" + tag)
        ds_set = [RR(zone, DS, rdata) for rdata in published(key)]
        emit("dd_%s_ds" % tag, zone, "DS", message(zone, DS, ds_set + [sign(ds_set, root)]))
        keys = [RR(zone, DNSKEY, key.rdata)]
        emit("dd_%s_dnskey" % tag, zone, "DNSKEY", message(zone, DNSKEY, keys + [sign(keys, key)]))
        www = "www." + zone
        answer = [a_rr(www, "192.0.2.1")]
        emit("dd_%s_answer" % tag, www, "A", message(www, A, answer + [sign(answer, key)]))
        nsec = [RR(www, NSEC, nsec_rdata(zone, [A, RRSIG, NSEC]))]
        emit("dd_%s_www_ds" % tag, www, "DS", message(www, DS, [], nsec + [sign(nsec, key)]))


def cd_cname(src, owner, target):
    """A CNAME signed by the source zone, as the `cname_denial` answers carry it."""
    rrset = [RR(owner, CNAME, wire_name(target))]
    return rrset + [sign(rrset, src)]


def cd_soa(key):
    """The zone's apex SOA and its signature."""
    soa = [soa_rr(key.zone)]
    return soa + [sign(soa, key)]


def cd_nsec(key, owner, next_name, types):
    """One NSEC and its signature."""
    rrset = [RR(owner, NSEC, nsec_rdata(next_name, types))]
    return rrset + [sign(rrset, key)]


def cd_answer(key, qname, qtype, records, authority, rcode=0):
    """Emit one `cname_denial` reply to an A or AAAA question."""
    emit(key, qname, {A: "A", AAAA: "AAAA"}[qtype],
         message(qname, qtype, records, authority, rcode=rcode))


def cd_chain(root, zones):
    """Emit the trust anchor, each signed zone, and the unsigned `cdun.`."""
    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("cd_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))
    for key in zones:
        ds_set = [RR(key.zone, DS, key.ds())]
        emit("cd_ds_" + key.zone[:-1], key.zone, "DS", message(key.zone, DS, ds_set + [sign(ds_set, root)]))
        keys = [RR(key.zone, DNSKEY, key.rdata)]
        emit("cd_dnskey_" + key.zone[:-1], key.zone, "DNSKEY",
             message(key.zone, DNSKEY, keys + [sign(keys, key)]))
    unsigned = [RR("cdun.", NSEC, nsec_rdata("cdzz.", [NS, RRSIG, NSEC]))]
    emit("cd_ds_cdun", "cdun.", "DS", message("cdun.", DS, [], unsigned + [sign(unsigned, root)]))


def cd_proven(src, tgt, n3):
    """Emit the denials that hold up, and return the NSEC NODATA proof."""
    # `cdtgt.` holds its apex and `host.cdtgt.`, which has an A record and no
    # AAAA. The apex NSEC covers `*.cdtgt.`, the host's wraps past every name
    # after it, so the two between them are a whole name error.
    apex = cd_nsec(tgt, "cdtgt.", "host.cdtgt.", [NS, SOA, RRSIG, NSEC, DNSKEY])
    host = cd_nsec(tgt, "host.cdtgt.", "cdtgt.", [A, RRSIG, NSEC])
    nodata = cd_soa(tgt) + host
    nxdomain = cd_soa(tgt) + apex + host
    cd_answer("cd_nodata", "www.cdsrc.", AAAA, cd_cname(src, "www.cdsrc.", "host.cdtgt."), nodata)
    cd_answer("cd_nxdomain", "gone.cdsrc.", A, cd_cname(src, "gone.cdsrc.", "missing.cdtgt."), nxdomain, rcode=3)
    cd_answer("cd_two_hops", "two.cdsrc.", AAAA,
              cd_cname(src, "two.cdsrc.", "mid.cdsrc.") + cd_cname(src, "mid.cdsrc.", "host.cdtgt."), nodata)
    emit("cd_host_ds", "host.cdtgt.", "DS", message("host.cdtgt.", DS, [], nodata))
    emit("cd_missing_ds", "missing.cdtgt.", "DS", message("missing.cdtgt.", DS, [], nxdomain, rcode=3))

    # The same chain over an NSEC3 zone.
    chain = nsec3_chain(
        "cdn3.",
        [("cdn3.", [NS, SOA, RRSIG, DNSKEY, NSEC3PARAM]), ("host.cdn3.", [A, RRSIG])],
        b"",
        0,
    )
    proof = cd_soa(n3) + [chain["host.cdn3."], sign([chain["host.cdn3."]], n3)]
    cd_answer("cd_nsec3_nodata", "n3.cdsrc.", AAAA, cd_cname(src, "n3.cdsrc.", "host.cdn3."), proof)
    emit("cd_n3_host_ds", "host.cdn3.", "DS", message("host.cdn3.", DS, [], proof))
    return nodata


def cd_unproven(src, tgt, nodata):
    """Emit the unsigned shapes and the denials that must not pass."""
    # An unsigned target zone: nothing there can be proven, and nothing is
    # forged either.
    soa = [soa_rr("cdun.")]
    cd_answer("cd_unsigned_target", "un.cdsrc.", AAAA, cd_cname(src, "un.cdsrc.", "host.cdun."), soa)
    # The other way round: an unsigned CNAME into the signed target. The denial
    # is still in a signed zone, and is still proven or refused there.
    hop = [RR("un.cdun.", CNAME, wire_name("host.cdtgt."))]
    cd_answer("cd_unsigned_hop", "un.cdun.", AAAA, hop, cd_soa(tgt))
    cd_answer("cd_unsigned_hop_proven", "un.cdun.", AAAA, hop, nodata)

    # A denial claimed and not proven: the SOA alone.
    cd_answer("cd_no_proof", "bare.cdsrc.", AAAA, cd_cname(src, "bare.cdsrc.", "host.cdtgt."), cd_soa(tgt))
    # A genuine NSEC that says the type asked for is there.
    cd_answer("cd_type_present", "has.cdsrc.", A, cd_cname(src, "has.cdsrc.", "host.cdtgt."), nodata)
    # A genuine proof, signed by the source zone rather than the target's.
    lifted = cd_soa(src) + cd_nsec(src, "swap.cdsrc.", "two.cdsrc.", [CNAME, RRSIG, NSEC])
    cd_answer("cd_wrong_zone", "swap.cdsrc.", AAAA, cd_cname(src, "swap.cdsrc.", "host.cdtgt."), lifted)


def cd_wildcards(src, tgt, oo, nodata):
    """Emit a replayed wildcard, and a wildcard CNAME in an opt-out zone."""
    # A genuine wildcard record, `*.cdsrc. A`, replayed for `www.cdsrc.`, which
    # has a CNAME of its own: no proof can show `www.cdsrc.` absent.
    wild = [a_rr("www.cdsrc.", "192.0.2.66")]
    cd_answer("cd_wildcard_replay", "www.cdsrc.", A, wild + [sign(wild, src, labels=1)], [])
    www = cd_soa(src) + cd_nsec(src, "www.cdsrc.", "x.cdsrc.", [CNAME, RRSIG, NSEC])
    emit("cd_www_ds", "www.cdsrc.", "DS", message("www.cdsrc.", DS, [], www))

    # A wildcard CNAME in `cdoo.`, an NSEC3 opt-out zone: the expanded name
    # sits in an opt-out span, so the expansion proof is merely insecure, and
    # the walk's DS question for it gets the same span. The chain ends at
    # `host.cdtgt.`, where the denial is claimed with a SOA and no proof, or
    # proven.
    spans = nsec3_chain(
        "cdoo.",
        [("cdoo.", [NS, SOA, RRSIG, DNSKEY, NSEC3PARAM]), ("*.cdoo.", [CNAME, RRSIG])],
        b"",
        0,
        flags=1,
    )
    covers = []
    for record in spans.values():
        covers += [record, sign([record], oo)]
    expanded = [RR("x.cdoo.", CNAME, wire_name("host.cdtgt."))]
    expanded += [sign(expanded, oo, labels=1)]
    cd_answer("cd_opt_out_wildcard", "x.cdoo.", AAAA, expanded, covers + cd_soa(tgt))
    cd_answer("cd_opt_out_wildcard_proven", "x.cdoo.", AAAA, expanded, covers + nodata)
    emit("cd_x_cdoo_ds", "x.cdoo.", "DS", message("x.cdoo.", DS, [], cd_soa(oo) + covers))


@scenario
def cname_denial():
    """Cover a CNAME chain that ends in a NODATA or NXDOMAIN at another zone."""
    # Issue #186. The CNAME is signed by `cdsrc.`; what says its target has
    # nothing is the denial in the authority section, signed by the target's
    # zone, which is the zone a validator has to establish to read it (RFC 6840
    # section 5.8 puts relevant negative responses under AD as well). `cdtgt.`
    # answers with NSEC, `cdn3.` with NSEC3, and `cdun.` is an unsigned
    # delegation. The rest are the shapes that must not pass: a SOA with no
    # proof, a proof that does not deny the type asked for, and a genuine proof
    # lifted from the source zone. The walk's DS question for each target gets
    # the same denial the zone sends for any type there.
    root = Key(".", "cdenial-root")
    src = Key("cdsrc.", "cdenial-source")
    tgt = Key("cdtgt.", "cdenial-target")
    n3 = Key("cdn3.", "cdenial-nsec3")
    oo = Key("cdoo.", "cdenial-opt-out")
    cd_chain(root, (src, tgt, n3, oo))
    nodata = cd_proven(src, tgt, n3)
    cd_unproven(src, tgt, nodata)
    cd_wildcards(src, tgt, oo, nodata)


@scenario
def ds_question_answered_by_cname():
    """Cover a walk whose DS question lands on a CNAME the parent signed."""
    # Issue #552. `alias.cntest.` owns a CNAME, so the walk's DS question for it
    # comes back as that CNAME and, behind it, the proof for its target - which
    # is the shape `bitcoin.sipa.be.` and `outlook.office.com.` really send. A
    # CNAME owner holds no NS (RFC 1034 section 3.6.2, RFC 2181 section 10.1) and
    # a parent signs nothing at a cut but DS and NSEC (RFC 4035 section 2.2), so
    # the parent's signature over it says the name is no cut. `seed.alias.cntest.`
    # under it is an unsigned delegation, as `seed.bitcoin.sipa.be.` is. The
    # others are the CNAMEs that must not say so: unsigned, signed as a wildcard
    # expansion, and signed by a key the parent never published.
    root = Key(".", "cn-root")
    zone = Key("cntest.", "cn-zone")
    stranger = Key("cntest.", "cn-stranger")

    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("cn_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))
    ds_set = [RR("cntest.", DS, zone.ds())]
    emit("cn_ds", "cntest.", "DS", message("cntest.", DS, ds_set + [sign(ds_set, root)]))
    keys = [RR("cntest.", DNSKEY, zone.rdata)]
    emit("cn_dnskey", "cntest.", "DNSKEY", message("cntest.", DNSKEY, keys + [sign(keys, zone)]))

    # The resolver follows the CNAME, so the proof in the authority section is
    # the target's NODATA and says nothing about `alias.cntest.` itself.
    target_nodata = cd_soa(zone) + cd_nsec(zone, "zps.cntest.", "cntest.", [A, RRSIG, NSEC])
    emit("cn_alias_ds", "alias.cntest.", "DS",
         message("alias.cntest.", DS, cd_cname(zone, "alias.cntest.", "zps.cntest."), target_nodata))

    # `ing.ingdirect.es.`'s shape: the chain ends in an unsigned zone, so all the
    # authority section holds is that zone's SOA and nothing the parent signed.
    emit("cn_lone_ds", "lone.cntest.", "DS",
         message("lone.cntest.", DS, cd_cname(zone, "lone.cntest.", "edge.example."),
                 [soa_rr("example.")]))

    seed_nsec = cd_nsec(zone, "seed.alias.cntest.", "zps.cntest.", [NS, RRSIG, NSEC])
    emit("cn_seed_ds", "seed.alias.cntest.", "DS",
         message("seed.alias.cntest.", DS, [], cd_soa(zone) + seed_nsec))
    emit("cn_seed_answer", "seed.alias.cntest.", "A",
         message("seed.alias.cntest.", A, [a_rr("seed.alias.cntest.", "192.0.2.1")]))

    bare = [RR("bare.cntest.", CNAME, wire_name("zps.cntest."))]
    emit("cn_bare_ds", "bare.cntest.", "DS", message("bare.cntest.", DS, bare, target_nodata))
    wild = [RR("wild.cntest.", CNAME, wire_name("zps.cntest."))]
    emit("cn_wild_ds", "wild.cntest.", "DS",
         message("wild.cntest.", DS, wild + [sign(wild, zone, labels=1)], target_nodata))
    stray = [RR("stray.cntest.", CNAME, wire_name("zps.cntest."))]
    emit("cn_stray_ds", "stray.cntest.", "DS",
         message("stray.cntest.", DS, stray + [sign(stray, stranger)], target_nodata))


@scenario
def anchor_below_the_root():
    """Cover an internally signed zone trusted through an anchor of its own."""
    # Issue #226. `corp.` is signed with a key the parent never vouched for: the
    # root's NSEC proves `corp.` a delegation with no DS, so the public chain
    # reads it as insecure. The operator configures a trust anchor for `corp.`
    # beside the root's, and the validator starts the chain at the closest
    # anchor (RFC 6840 Appendix C.1) - so the answer is Secure.
    root = Key(".", "ba-root")
    corp = Key("corp.", "ba-corp")

    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    print("// anchor: %s" % corp.ds_text())
    emit("ba_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))

    no_ds = [RR("corp.", NSEC, nsec_rdata("zz.", [NS, RRSIG, NSEC]))]
    emit("ba_corp_ds", "corp.", "DS", message("corp.", DS, [], no_ds + [sign(no_ds, root)]))

    corp_keys = [RR("corp.", DNSKEY, corp.rdata)]
    emit("ba_corp_dnskey", "corp.", "DNSKEY",
         message("corp.", DNSKEY, corp_keys + [sign(corp_keys, corp)]))

    answer = [RR("www.corp.", A, bytes([192, 0, 2, 1]))]
    emit("ba_answer", "www.corp.", "A", message("www.corp.", A, answer + [sign(answer, corp)]))

    # The same name signed by the root, as a public ancestor's view of a
    # split-horizon name would be. The `corp.` anchor pins the zone, so a key
    # above the anchor does not vouch for a name inside it.
    emit("ba_root_signed_answer", "www.corp.", "A", message("www.corp.", A, answer + [sign(answer, root)]))
    # And `corp.`'s proof that `www.corp.` is no cut, so the walk to the owner
    # settles on `corp.` and that verdict is Bogus rather than unavailable.
    no_cut = [RR("www.corp.", NSEC, nsec_rdata("corp.", [A, RRSIG, NSEC]))]
    emit("ba_www_ds", "www.corp.", "DS", message("www.corp.", DS, [], no_cut + [sign(no_cut, corp)]))


# Windows that `FIXTURE_TIME` falls outside: one that ended thirty days before
# it, and one that starts twenty years after it. `src/itest` serves these to a
# server on the real clock, so the second has to stay in the future for as long
# as the rest of the fixtures stay valid; both ends sit well inside the 2^31
# seconds RFC 1982 serial arithmetic can compare.
EXPIRED = (FIXTURE_TIME - 86400 * 60, FIXTURE_TIME - 86400 * 30)
NOT_YET = (FIXTURE_TIME + 86400 * 365 * 20, FIXTURE_TIME + 86400 * 365 * 30)


@scenario
def lapsed_signatures():
    """Cover one step of a chain signed outside its validity window, at each step."""
    # Issue #360: a signature outside its window is reported by its window
    # (RFC 8914 codes 7 and 8), not as a broken chain. Each road the validator
    # checks a signature on gets one step lapsed here and every other step
    # current, so the test can tell which road named the window:
    #
    #   www.dsx.            the root's signature over the DS of `dsx.` expired
    #   www.dkx.            `dkx.`'s signature over its own DNSKEY set not yet valid
    #   late.lt. / early.lt.  the answer's own signature, expired / not yet valid
    #   www.unsigned.lt.    the parent's NSEC denying a DS at an unsigned
    #                       delegation, not yet valid - the shape that hid a
    #                       slow clock behind every unsigned name under .org
    #   nope.lt.            the NSEC an NXDOMAIN needs, not yet valid
    #   x.wl.               the NSEC a wildcard expansion needs, expired
    #   both.lt.            an expired signature beside a current one: Secure
    #   mixed.lt.           an expired one beside a current one that does not
    #                       verify: a forgery still, code 6
    #   late.lt. CNAME      a lapsed set and a forged one in one answer, in
    #                       either order: code 6, the forgery's
    #   x.wl. CNAME y.wm.   two wildcard expansions, one proof lapsed and one
    #                       refuted: code 6
    #   www.cn.lt.          a DS question answered by a CNAME the parent signed
    #                       in the future, beside a denial whose current
    #                       signature fails: code 6
    #   www.dw.lt.          a DS set whose only current signature expanded a
    #                       wildcard, beside an expired one: code 7
    #   x.late.lt.          a lapsed DNAME, and a DS set on the walk to its
    #                       CNAME whose current signature fails: code 6
    lt, wl, wm = lapse_zones()
    nsec, lt_soa = lapse_lt(lt)
    wild_nsec, wl_soa = lapse_wl(wl)
    lapse_pair(lt)
    lapse_wm(wl, wm, wild_nsec, wl_soa)
    lapse_ds_questions(lt, nsec, lt_soa)


def lapse_zones():
    """The root, its anchor, and the five zones below it, one step lapsed in two."""
    root = Key(".", "lapse-root")
    dsx = Key("dsx.", "lapse-dsx")
    dkx = Key("dkx.", "lapse-dkx")
    lt = Key("lt.", "lapse-lt")
    wl = Key("wl.", "lapse-wl")
    wm = Key("wm.", "lapse-wm")

    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("lp_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))

    for tag, zone in (("dsx", dsx), ("dkx", dkx), ("lt", lt), ("wl", wl), ("wm", wm)):
        ds_set = [RR(zone.zone, DS, zone.ds())]
        ds_window = EXPIRED if zone is dsx else None
        emit("lp_%s_ds" % tag, zone.zone, "DS",
             message(zone.zone, DS, ds_set + [sign(ds_set, root, window=ds_window)]))
        keys = [RR(zone.zone, DNSKEY, zone.rdata)]
        key_window = NOT_YET if zone is dkx else None
        emit("lp_%s_dnskey" % tag, zone.zone, "DNSKEY",
             message(zone.zone, DNSKEY, keys + [sign(keys, zone, window=key_window)]))

    for tag, zone in (("dsx", dsx), ("dkx", dkx)):
        www = [a_rr("www." + zone.zone, "192.0.2.1")]
        emit("lp_%s_www" % tag, "www." + zone.zone, "A", message("www." + zone.zone, A, www + [sign(www, zone)]))
    return lt, wl, wm


def lapse_lt(lt):
    """Inside `lt.`: an answer per window, the controls, an unsigned delegation, an NXDOMAIN."""
    # `lt.` in canonical order: lt. both. early. late. mixed. unsigned.
    lt_soa = [soa_rr("lt.")]
    lt_soa_sig = sign(lt_soa, lt)
    chain = [
        ("lt.", "both.lt.", [NS, SOA, RRSIG, NSEC, DNSKEY]),
        ("both.lt.", "early.lt.", [A, RRSIG, NSEC]),
        ("early.lt.", "late.lt.", [A, RRSIG, NSEC]),
        ("late.lt.", "mixed.lt.", [A, RRSIG, NSEC]),
        ("mixed.lt.", "unsigned.lt.", [A, RRSIG, NSEC]),
        ("unsigned.lt.", "lt.", [NS, NSEC]),
    ]
    nsec = {owner: [RR(owner, NSEC, nsec_rdata(nxt, types))] for owner, nxt, types in chain}

    # The walk asks for a DS at each name on the way to an answer; these are
    # ordinary names, so their own NSEC says no DS and no cut.
    for owner in ("both.lt.", "early.lt.", "late.lt.", "mixed.lt."):
        emit("lp_%s_ds" % owner.split(".")[0], owner, "DS",
             message(owner, DS, [], nsec[owner] + [sign(nsec[owner], lt)] + lt_soa + [lt_soa_sig]))

    for owner, window in (("late.lt.", EXPIRED), ("early.lt.", NOT_YET)):
        answer = [a_rr(owner, "192.0.2.2")]
        emit("lp_%s_a" % owner.split(".")[0], owner, "A",
             message(owner, A, answer + [sign(answer, lt, window=window)]))

    both = [a_rr("both.lt.", "192.0.2.3")]
    emit("lp_both_a", "both.lt.", "A",
         message("both.lt.", A, both + [sign(both, lt, window=EXPIRED), sign(both, lt)]))

    # The current signature is made over other data, so it names the key, sits
    # inside its window and fails.
    mixed = [a_rr("mixed.lt.", "192.0.2.4")]
    other = [a_rr("mixed.lt.", "198.51.100.4")]
    emit("lp_mixed_a", "mixed.lt.", "A",
         message("mixed.lt.", A, mixed + [sign(mixed, lt, window=EXPIRED), sign(other, lt)]))

    # The DS denial for an unsigned delegation, signed in the future.
    emit("lp_unsigned_ds", "unsigned.lt.", "DS",
         message("unsigned.lt.", DS, [],
                 nsec["unsigned.lt."] + [sign(nsec["unsigned.lt."], lt, window=NOT_YET)] + lt_soa + [lt_soa_sig]))
    insecure = [a_rr("www.unsigned.lt.", "192.0.2.5")]
    emit("lp_insecure_a", "www.unsigned.lt.", "A", message("www.unsigned.lt.", A, insecure))

    # NXDOMAIN for `nope.lt.`: `mixed.lt.` covers the name and the apex record
    # covers `*.lt.`. Current in the DS denial the walk reads on its way to the
    # name; the cover is signed in the future in the answer.
    emit("lp_nope_ds", "nope.lt.", "DS",
         message("nope.lt.", DS, [],
                 nsec["mixed.lt."] + [sign(nsec["mixed.lt."], lt)]
                 + nsec["lt."] + [sign(nsec["lt."], lt)] + lt_soa + [lt_soa_sig],
                 rcode=3))
    emit("lp_nope_nxdomain", "nope.lt.", "A",
         message("nope.lt.", A, [],
                 nsec["mixed.lt."] + [sign(nsec["mixed.lt."], lt, window=NOT_YET)]
                 + nsec["lt."] + [sign(nsec["lt."], lt)] + lt_soa + [lt_soa_sig],
                 rcode=3))
    return nsec, lt_soa + [lt_soa_sig]


def lapse_wl(wl):
    """A wildcard answer in `wl.` whose proof expired."""
    # `wl.` holds a wildcard and nothing else: wl. -> *.wl. -> wl. The wildcard's
    # NSEC wraps and so covers `x.wl.`, which the expansion has to be proven
    # against. Current in the DS denial the walk reads, expired in the answer.
    wl_soa = [soa_rr("wl.")]
    wl_soa_sig = sign(wl_soa, wl)
    wild_nsec = [RR("*.wl.", NSEC, nsec_rdata("wl.", [A, RRSIG, NSEC]))]
    emit("lp_x_ds", "x.wl.", "DS",
         message("x.wl.", DS, [], wild_nsec + [sign(wild_nsec, wl)] + wl_soa + [wl_soa_sig]))
    expanded = [a_rr("x.wl.", "192.0.2.6")]
    emit("lp_x_a", "x.wl.", "A",
         message("x.wl.", A, expanded + [sign(expanded, wl, labels=1)],
                 wild_nsec + [sign(wild_nsec, wl, window=EXPIRED)]))
    return wild_nsec, wl_soa + [wl_soa_sig]


def lapse_pair(lt):
    """A lapsed CNAME and a forged A in one answer, both ways round."""
    # A lapsed set and a forged one in the same answer: the CNAME's only
    # signature expired, the A's current signature is made over other data.
    # Served both ways round, since which comes first is the sender's choice.
    cname = [RR("late.lt.", CNAME, wire_name("mixed.lt."))]
    cname_sig = sign(cname, lt, window=EXPIRED)
    forged = [a_rr("mixed.lt.", "192.0.2.4")]
    forged_sig = sign([a_rr("mixed.lt.", "198.51.100.4")], lt)
    emit("lp_pair_lapse_first", "late.lt.", "A",
         message("late.lt.", A, cname + [cname_sig] + forged + [forged_sig]))
    emit("lp_pair_forgery_first", "late.lt.", "A",
         message("late.lt.", A, forged + [forged_sig] + cname + [cname_sig]))


def lapse_wm(wl, wm, wild_nsec, wl_soa):
    """Two wildcard proofs failing differently, and a wildcard CNAME at a DS question."""
    # Two wildcard expansions, `x.wl. CNAME y.wm.` from `*.wl.` and `y.wm. A`
    # from `*.wm.`, whose proofs fail differently: `*.wl.`'s NSEC expired,
    # `*.wm.`'s carries a current signature made over other data.
    wm_soa = [soa_rr("wm.")]
    wm_soa_sig = sign(wm_soa, wm)
    wm_nsec = [RR("*.wm.", NSEC, nsec_rdata("wm.", [A, RRSIG, NSEC]))]
    emit("lp_y_ds", "y.wm.", "DS",
         message("y.wm.", DS, [], wm_nsec + [sign(wm_nsec, wm)] + wm_soa + [wm_soa_sig]))
    wm_nsec_forged = sign([RR("*.wm.", NSEC, nsec_rdata("wm.", [A, TXT, RRSIG, NSEC]))], wm)
    hop = [RR("x.wl.", CNAME, wire_name("y.wm."))]
    target = [a_rr("y.wm.", "192.0.2.7")]
    emit("lp_two_wildcards", "x.wl.", "A",
         message("x.wl.", A,
                 hop + [sign(hop, wl, labels=1)] + target + [sign(target, wm, labels=1)],
                 wild_nsec + [sign(wild_nsec, wl, window=EXPIRED)] + wm_nsec + [wm_nsec_forged]))

    # The DS question at `z.wl.` answered by a CNAME synthesized from `*.wl.`,
    # its signature current and verifying, beside the wildcard's NSEC signed in
    # the future. An expansion is no answer to a DS question, but it is no
    # failed signature either: the window is what is left, code 8.
    wc_cn = [RR("z.wl.", CNAME, wire_name("y.wm."))]
    emit("lp_wc_cn_ds", "z.wl.", "DS",
         message("z.wl.", DS, wc_cn + [sign(wc_cn, wl, labels=1)],
                 wild_nsec + [sign(wild_nsec, wl, window=NOT_YET)] + wl_soa))
    wc_www = [a_rr("www.z.wl.", "192.0.2.9")]
    emit("lp_wc_cn_www", "www.z.wl.", "A", message("www.z.wl.", A, wc_www))


def lapse_ds_questions(lt, nsec, lt_soa):
    """DS questions answered by a CNAME, and a DNAME whose signature lapsed."""
    # The DS question at `cn.lt.` answered by a CNAME `lt.` signed in the
    # future, beside the NSEC that would deny a DS there, whose current
    # signature is made over other data.
    cn = [RR("cn.lt.", CNAME, wire_name("both.lt."))]
    cn_nsec = [RR("both.lt.", NSEC, nsec_rdata("early.lt.", [A, RRSIG, NSEC]))]
    cn_nsec_forged = sign([RR("both.lt.", NSEC, nsec_rdata("early.lt.", [A, TXT, RRSIG, NSEC]))], lt)
    emit("lp_cn_ds", "cn.lt.", "DS",
         message("cn.lt.", DS, cn + [sign(cn, lt, window=NOT_YET)],
                 cn_nsec + [cn_nsec_forged] + lt_soa))
    unsigned = [a_rr("www.cn.lt.", "192.0.2.8")]
    emit("lp_cn_www", "www.cn.lt.", "A", message("www.cn.lt.", A, unsigned))

    # A DNAME whose only signature expired, and the CNAME it synthesized, which
    # is unsigned as RFC 6672 section 3.4.1 has it: the CNAME lacks a signature
    # only because the DNAME lapsed, so the window is the verdict. `late.lt.`'s
    # NSEC covers `www.late.lt.`, so the walk to the CNAME's owner ends there.
    emit("lp_dname_ds", "www.late.lt.", "DS",
         message("www.late.lt.", DS, [],
                 nsec["late.lt."] + [sign(nsec["late.lt."], lt)]
                 + nsec["lt."] + [sign(nsec["lt."], lt)] + lt_soa,
                 rcode=3))
    dname = [RR("late.lt.", DNAME, wire_name("both.lt."))]
    synthesized = [RR("www.late.lt.", CNAME, wire_name("www.both.lt."))]
    emit("lp_dname_a", "www.late.lt.", "A",
         message("www.late.lt.", A, dname + [sign(dname, lt, window=EXPIRED)] + synthesized))

    # The DS question at `cn2.lt.` answered by a CNAME whose current signature
    # is made over other data, beside a denial that proves nothing: the NSEC
    # that would cover the name is signed in the future, and the one that
    # verifies covers another span. A forgery beside a lapse: code 6.
    cn2 = [RR("cn2.lt.", CNAME, wire_name("both.lt."))]
    cn2_forged = sign([RR("cn2.lt.", CNAME, wire_name("early.lt."))], lt)
    emit("lp_cn2_ds", "cn2.lt.", "DS",
         message("cn2.lt.", DS, cn2 + [cn2_forged],
                 nsec["early.lt."] + [sign(nsec["early.lt."], lt)]
                 + nsec["both.lt."] + [sign(nsec["both.lt."], lt, window=NOT_YET)]
                 + lt_soa))
    unsigned2 = [a_rr("www.cn2.lt.", "192.0.2.9")]
    emit("lp_cn2_www", "www.cn2.lt.", "A", message("www.cn2.lt.", A, unsigned2))

    # The DS set at `dw.lt.` with two signatures by `lt.`: one expired, and one
    # current and verifying but made over `*.lt.`. An expansion is no DS for
    # this name, and no failed signature either: the window is what is left,
    # code 7, as for the wildcard CNAME at `z.wl.`.
    dw = Key("dw.lt.", "lapse-dw")
    dw_ds = [RR("dw.lt.", DS, dw.ds())]
    emit("lp_dw_ds", "dw.lt.", "DS",
         message("dw.lt.", DS, dw_ds + [sign(dw_ds, lt, window=EXPIRED), sign(dw_ds, lt, labels=1)]))
    emit("lp_dw_www", "www.dw.lt.", "A", message("www.dw.lt.", A, [a_rr("www.dw.lt.", "192.0.2.10")]))

    # A DNAME whose only signature expired, and the unsigned CNAME it
    # synthesized at `x.late.lt.`, where the DS set the walk reads carries a
    # current signature made over other data. The chain to the CNAME broke on
    # a forgery, so the DNAME's window is not the verdict: code 6.
    xl = Key("x.late.lt.", "lapse-xl")
    xl_ds = [RR("x.late.lt.", DS, xl.ds())]
    xl_forged = sign([RR("x.late.lt.", DS, dw.ds())], lt)
    emit("lp_xl_ds", "x.late.lt.", "DS", message("x.late.lt.", DS, xl_ds + [xl_forged]))
    xl_cname = [RR("x.late.lt.", CNAME, wire_name("x.both.lt."))]
    emit("lp_xl_a", "x.late.lt.", "A",
         message("x.late.lt.", A, dname + [sign(dname, lt, window=EXPIRED)] + xl_cname))


@scenario
def anchored_internal_zones():
    """Cover the two internally signed zones the #226 integration tests anchor."""
    # A private reverse zone and a routed forward zone, each signed with a key
    # of its own that nothing public vouches for. `src/itest` serves these from
    # its mocks and anchors each zone, so a validated answer carries AD.
    for zone, tag, owner, rtype, rdata in (
        ("168.192.in-addr.arpa.", "reverse", "1.1.168.192.in-addr.arpa.", PTR,
         wire_name("printer.lan.")),
        ("corp.example.", "corp", "vault.corp.example.", A, bytes([10, 0, 0, 5])),
    ):
        key = Key(zone, "ai-" + tag)
        print("// anchor: %s" % key.ds_text())
        keys = [RR(zone, DNSKEY, key.rdata)]
        emit("ai_%s_dnskey" % tag, zone, "DNSKEY", message(zone, DNSKEY, keys + [sign(keys, key)]))
        answer = [RR(owner, rtype, rdata)]
        emit("ai_%s_answer" % tag, owner, "PTR" if rtype == PTR else "A",
             message(owner, rtype, answer + [sign(answer, key)]))


@scenario
def rsa_key_bounds():
    """Cover zones whose only answer signature is by an RSA key at each size bound."""
    # RFC 3110 section 3 and RFC 5702 section 2 bound the modulus to 512..4096
    # bits, 1024..4096 for RSA/SHA-512, and elodin takes a public exponent up to
    # 2^32 + 1 (issue #793). Each zone's Ed25519 key matches its DS and signs
    # everything but the answer, which only the zone's RSA key signs, so the
    # RSA signature alone decides the verdict.
    root = Key(".", "rsabounds-root")
    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("rk_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))
    zones = (
        ("rkfine.", dict(modulus_bits=2048)),
        ("rkceiling.", dict(modulus_bits=4096, e=(1 << 32) + 1)),
        ("rkfloor.", dict(modulus_bits=512)),
        ("rkfloor512.", dict(modulus_bits=1024, algorithm=10)),
        ("rkexponent.", dict(modulus_bits=3072, wide_exponent=True)),
        ("rkwide.", dict(modulus_bits=4104)),
        ("rknarrow.", dict(modulus_bits=504)),
        ("rknarrow512.", dict(modulus_bits=1016, algorithm=10)),
    )
    for zone, shape in zones:
        tag = zone[2:-1]
        ksk = Key(zone, "rsabounds-" + tag)
        zsk = RsaKey(zone, "rsabounds-zsk-" + tag, **shape)
        ds_set = [RR(zone, DS, ksk.ds())]
        emit("rk_%s_ds" % tag, zone, "DS", message(zone, DS, ds_set + [sign(ds_set, root)]))
        keys = [RR(zone, DNSKEY, ksk.rdata), RR(zone, DNSKEY, zsk.rdata)]
        emit("rk_%s_dnskey" % tag, zone, "DNSKEY", message(zone, DNSKEY, keys + [sign(keys, ksk)]))
        www = "www." + zone
        answer = [a_rr(www, "192.0.2.1")]
        emit("rk_%s_answer" % tag, www, "A", message(www, A, answer + [sign(answer, zsk)]))
        nsec = [RR(www, NSEC, nsec_rdata(zone, [A, RRSIG, NSEC]))]
        emit("rk_%s_www_ds" % tag, www, "DS", message(www, DS, [], nsec + [sign(nsec, ksk)]))


@scenario
def ds_digest_budget():
    """Cover DS sets padded with records naming the zone's key tag and matching nothing."""
    # Each pad costs a digest over the key, charged to the query's verification
    # budget (issue #794). The genuine DS sits last: behind two pads the zone
    # validates, behind MAX_VERIFICATIONS_PER_QUERY of them the budget runs out.
    root = Key(".", "dsbudget-root")
    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("db_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))
    # dbmany.'s 64 is DB_MANY_PADS in src/itest/cases_dnssec_ds_budget.odin.
    for zone, pads in (("dbfew.", 2), ("dbmany.", 64)):
        tag = zone[2:-1]
        key = Key(zone, "dsbudget-" + tag)
        padding = [digest_ds(key, DIGEST_SHA256, hashlib.sha256(b"pad %d" % i).digest()) for i in range(pads)]
        ds_set = [RR(zone, DS, rdata) for rdata in padding + [key.ds()]]
        emit("db_%s_ds" % tag, zone, "DS", message(zone, DS, ds_set + [sign(ds_set, root)]))
        keys = [RR(zone, DNSKEY, key.rdata)]
        emit("db_%s_dnskey" % tag, zone, "DNSKEY", message(zone, DNSKEY, keys + [sign(keys, key)]))
        www = "www." + zone
        answer = [a_rr(www, "192.0.2.1")]
        emit("db_%s_answer" % tag, www, "A", message(www, A, answer + [sign(answer, key)]))
        nsec = [RR(www, NSEC, nsec_rdata(zone, [A, RRSIG, NSEC]))]
        emit("db_%s_www_ds" % tag, www, "DS", message(www, DS, [], nsec + [sign(nsec, key)]))


@scenario
def child_signs_parent_wildcard():
    """Cover a child zone's key signing an answer as the parent's wildcard."""
    # The aggressive-NSEC poisoning of CVE-2026-11721, CVE-2026-44690 and
    # CVE-2026-52688: whoever holds a signed child zone makes a signature that a
    # resolver takes as an expansion of the parent's wildcard, and the parent's
    # own NSEC proof that no closer name exists finishes the job. Every record
    # here is one the attacker can really get: the parent's NSEC and SOA come
    # from one harmless query, and the child's key is theirs.
    #
    # `cwtest.` is NSEC-signed (the technique was only shown against NSEC) and
    # holds an apex, a wildcard, the delegation to `evil.cwtest.` and one
    # ordinary name. Canonical order runs cwtest. -> *.cwtest. -> evil.cwtest.
    # -> real.cwtest. -> cwtest., so `real.cwtest.`'s span covers `victim.cwtest.`.
    root = Key(".", "cwild-root")
    parent = Key("cwtest.", "cwild-parent")
    child = Key("evil.cwtest.", "cwild-attacker")

    root_keys = [RR(".", DNSKEY, root.rdata)]
    print("// anchor: %s" % root.ds_text())
    emit("cw_root_dnskey", ".", "DNSKEY", message(".", DNSKEY, root_keys + [sign(root_keys, root)]))

    parent_ds = [RR(parent.zone, DS, parent.ds())]
    emit("cw_parent_ds", parent.zone, "DS", message(parent.zone, DS, parent_ds + [sign(parent_ds, root)]))
    parent_keys = [RR(parent.zone, DNSKEY, parent.rdata)]
    emit("cw_parent_dnskey", parent.zone, "DNSKEY",
         message(parent.zone, DNSKEY, parent_keys + [sign(parent_keys, parent)]))

    # The child is a genuine, securely delegated zone: the attack needs nothing
    # forged on the way to its key.
    child_ds = [RR(child.zone, DS, child.ds())]
    emit("cw_child_ds", child.zone, "DS", message(child.zone, DS, child_ds + [sign(child_ds, parent)]))
    child_keys = [RR(child.zone, DNSKEY, child.rdata)]
    emit("cw_child_dnskey", child.zone, "DNSKEY",
         message(child.zone, DNSKEY, child_keys + [sign(child_keys, child)]))

    soa = [soa_rr(parent.zone)]
    soa_sig = sign(soa, parent)
    wild_nsec = [RR("*.cwtest.", NSEC, nsec_rdata("evil.cwtest.", [A, RRSIG, NSEC]))]
    wild_sig = sign(wild_nsec, parent)
    real_nsec = [RR("real.cwtest.", NSEC, nsec_rdata("cwtest.", [A, RRSIG, NSEC]))]
    real_sig = sign(real_nsec, parent)

    # The chain walk asks for a DS at `victim.cwtest.` on the way down: the name
    # does not exist, and the wildcard that answers for it holds no DS.
    victim = "victim.cwtest."
    emit("cw_victim_ds", victim, "DS",
         message(victim, DS, [], wild_nsec + [wild_sig] + real_nsec + [real_sig] + soa + [soa_sig]))

    # The control: the parent's own wildcard answering for `victim.cwtest.`,
    # proved by the parent's own cover of the next closer name. Every refusal
    # below rests on this proof; if this stopped validating they would pass
    # for the wrong reason.
    honest = [a_rr(victim, "192.0.2.1")]
    emit("cw_honest_wildcard", victim, "A",
         message(victim, A, honest + [sign(honest, parent, labels=1)],
                 real_nsec + [real_sig] + soa + [soa_sig]))

    # The attack: an address of the attacker's choosing, signed with the
    # child's key over `*.cwtest.` and naming the child as signer, beside the
    # same genuine proof from the parent.
    forged = [a_rr(victim, "203.0.113.66")]
    emit("cw_child_signed_wildcard", victim, "A",
         message(victim, A, forged + [sign(forged, child, labels=1)],
                 real_nsec + [real_sig] + soa + [soa_sig]))

    # The same, with the signer field and the key tag naming the parent's: the
    # signature is computed over both, so this one is consistent, and only the
    # key it was made with gives it away. Under the child's own tag it would be
    # dropped as naming no key of the parent's, before any cryptography.
    emit("cw_child_key_parent_signer", victim, "A",
         message(victim, A, forged + [sign(forged, child, signer=parent.zone, labels=1, tag=parent.tag)],
                 real_nsec + [real_sig] + soa + [soa_sig]))

    # The same signature placed on a name inside the child, whose Labels field
    # claims the expansion came from the parent's `*.cwtest.`: one label above
    # the zone that signed it.
    inside = "www.evil.cwtest."
    inside_set = [a_rr(inside, "203.0.113.66")]
    emit("cw_child_claims_parent_encloser", inside, "A",
         message(inside, A, inside_set + [sign(inside_set, child, labels=1)],
                 real_nsec + [real_sig] + soa + [soa_sig]))
    # The child's genuine answer for that name, so the child's chain is shown
    # sound, and the DS denial the walk asks for on the way to it.
    emit("cw_child_honest", inside, "A", message(inside, A, inside_set + [sign(inside_set, child)]))
    inside_nsec = [RR(inside, NSEC, nsec_rdata(child.zone, [A, RRSIG, NSEC]))]
    emit("cw_child_www_ds", inside, "DS", message(inside, DS, [], inside_nsec + [sign(inside_nsec, child)]))


if __name__ == "__main__":
    wanted = sys.argv[1:] or list(SCENARIOS)
    for name in wanted:
        print("\n// ==== %s ====" % name)
        print("// " + (SCENARIOS[name].__doc__ or "").strip().replace("\n", "\n// "))
        SCENARIOS[name]()
