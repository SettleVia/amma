# © 2026 SettleVIA Inc.
# SPDX-License-Identifier: Apache-2.0
"""Build signed, verifiable AMMA v0.7 example artifacts (test vectors).

Usage: python ammaBuildExamples-v0.7.py ammaExamples-v0.7.json [ammaJsonSchema-v0.7.json]
Reads ammaCodeLists-v0.7.json (the default ISO 4217 and ISO 3166-1 code lists) from the script's folder.
Requires the 'cryptography' package; 'jsonschema' is optional (used to validate the output).

Deterministic: keys come from fixed seeds and nonces are fixed, so the output is reproducible.
TEST KEYS ONLY: the seeds are published, so the private keys are public. Never use or reuse them outside
these examples.
Algorithms implemented exactly as the AMMA v0.7 specification describes them:
  - JCS (RFC 8785) for all canonicalization (no floating-point numbers appear anywhere)
  - Digest = multibase base64url-no-pad ('u') of a sha2-256 multihash (0x12 0x20 + 32 bytes)
  - methodDigest = Digest of the UTF-8 bytes of the CEL method source, exactly as published
  - Evidence tree: leaf = H(0x00 || JCS({leafType, content})), node = H(0x01 || JCS({nodeType, label, childHashes}))
  - Operator log: RFC 9162 Merkle tree over JCS(artifact) leaves, inclusion proofs
  - eddsa-jcs-2022 Data Integrity proofs; messageSignature uses the same construction
  - Funds: an independent Python implementation of the AMMA Funds library, including amma.funds,
    amma.rate and amma.decimal, and the interchange mappings (decimal strings, ISO 20022 amounts, minor
    units, binary64 doubles, google.type.Money). The CEL methods and the library, profile and interchange
    vectors written here are re-evaluated by the reference checker (ammaCelCheck-v0.7.go) in cel-go and
    Go, so every expected result below is confirmed by a second implementation. ammaverify (a Go module
    with no dependencies) re-checks every signature, digest, evidence tree and commitment without evaluating.
  - JCS: written directly to RFC 8785 (U+2028 and U+2029 stay literal; members sort by UTF-16 code units),
    with strict I-JSON parsing for the jcsVectors.
  - Provenance: source provisions, interpretations and reviews, carried from each definition into its
    provenance leaves, with salted commitments to review records (H(salt || record)).
  - Errors: every evaluation error has an errorKind; the structural limits give limit-exceeded.
"""
import base64, datetime, hashlib, json, os, re, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

OUT = sys.argv[1]
SCHEMA_PATH = sys.argv[2] if len(sys.argv) > 2 else None

# ---------- primitives ----------
MAX_SAFE_INTEGER = (1 << 53) - 1

class JCSError(Exception):
    """A value with no RFC 8785 form in AMMA: invalid Unicode, or a number that is not a safe integer."""

_JCS_SHORT = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\t": "\\t", "\n": "\\n", "\f": "\\f", "\r": "\\r"}

def _jcs_str(s):
    # RFC 8785 section 3.2.2.2: escape only " and \, the short forms \b \t \n \f \r, and every other
    # C0 control as \u00xx in lowercase hex. Everything else, including U+2028, U+2029, U+007F and the C1
    # controls, is written literally. A lone surrogate has no UTF-8 form and is an error.
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        raise JCSError("string is not valid Unicode (lone surrogate)")
    return '"' + "".join(_JCS_SHORT.get(c) or ("\\u%04x" % ord(c) if ord(c) < 0x20 else c) for c in s) + '"'

def _jcs(o):
    if o is None: return "null"
    if o is True: return "true"
    if o is False: return "false"
    if isinstance(o, str): return _jcs_str(o)
    if isinstance(o, int):
        if abs(o) > MAX_SAFE_INTEGER: raise JCSError("integer outside +/-(2^53-1)")
        return str(o)
    if isinstance(o, float): raise JCSError("number is not written as an integer")
    if isinstance(o, (list, tuple)): return "[" + ",".join(_jcs(x) for x in o) + "]"
    if isinstance(o, dict):
        for k in o:
            if not isinstance(k, str): raise JCSError("object key is not a string")
        # RFC 8785 section 3.2.3: members sorted by the UTF-16 code units of their keys.
        keys = sorted(o, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(_jcs_str(k) + ":" + _jcs(o[k]) for k in keys) + "}"
    raise JCSError("unsupported type " + type(o).__name__)

def jcs(o):
    """The RFC 8785 form of an AMMA JSON value, written directly rather than with json.dumps."""
    return _jcs(o).encode("utf-8")

def parse_json(b):
    """Parse the bytes of an AMMA JSON document strictly, as I-JSON (RFC 7493) requires: valid UTF-8, no
    duplicate member names, no escaped lone surrogates, and (AMMA's rule) every number an integer written
    without a fraction or exponent. Raises JCSError."""
    try:
        text = b.decode("utf-8")
    except UnicodeDecodeError:
        raise JCSError("not valid UTF-8")
    def pairs(ps):
        d = {}
        for k, v in ps:
            if k in d: raise JCSError("duplicate member name " + repr(k))
            d[k] = v
        return d
    def bad_number(s): raise JCSError("number %s is not an integer without fraction or exponent" % s)
    try:
        v = json.loads(text, object_pairs_hook=pairs, parse_float=bad_number, parse_constant=bad_number)
    except ValueError as e:
        raise JCSError("not JSON: " + str(e))
    _jcs(v)  # rejects lone surrogates and unsafe integers
    return v

def sha(b):
    return hashlib.sha256(b).digest()

def mh(raw32):
    return b"\x12\x20" + raw32

def digest_enc(raw32):
    return "u" + base64.urlsafe_b64encode(mh(raw32)).decode().rstrip("=")

def digest_dec(s):
    assert s[0] == "u"
    b = base64.urlsafe_b64decode(s[1:] + "=" * (-len(s[1:]) % 4))
    assert b[:2] == b"\x12\x20"
    return b

def D(obj_bytes):
    return digest_enc(sha(obj_bytes))

def commitment(salt, data):
    """AMMA's salted commitment, Digest(salt || data), with at least 16 bytes of salt. It commits to
    evidence that has few possible values (a review record, a verification response) without revealing it."""
    assert len(salt) >= 16, "a salted commitment needs at least 16 bytes of salt"
    return D(salt + data)

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
def b58(b):
    n = int.from_bytes(b, "big"); s = ""
    while n: n, r = divmod(n, 58); s = B58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s

def b58dec(s):
    n = 0
    for c in s: n = n * 58 + B58.index(c)
    full = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\0" * (len(s) - len(s.lstrip("1"))) + full

def b64u(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")

# ---------- Funds: reference implementation of the AMMA Funds library ----------
INT64_MIN, INT64_MAX = -(1 << 63), (1 << 63) - 1
UINT64_MAX = (1 << 64) - 1
MAX_SCALE = 19
ROUNDING_MODES = ("DOWN", "UP", "FLOOR", "CEILING", "HALF_UP", "HALF_DOWN", "HALF_EVEN")

# ---------- default code lists (embedded ISO snapshots) ----------
CODE_LISTS = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "ammaCodeLists-v0.7.json"), encoding="utf-8"))["codeLists"]
CURRENCY_LIST = next(l for l in CODE_LISTS if l["listType"] == "currency")
COUNTRY_LIST = next(l for l in CODE_LISTS if l["listType"] == "country")
ISO4217_MINOR_UNITS = {c["code"]: c["minorUnit"] for c in CURRENCY_LIST["codes"]}
ISO3166_ALPHA2 = {c["code"] for c in COUNTRY_LIST["codes"]}

# Error kinds (the errorKind enumeration). The first four are AMMA's structural limits: they give
# UNDETERMINED with limit-exceeded. Every other kind gives UNDETERMINED with method-error.
LIMIT_KINDS = ("funds-range", "scale-range", "int-range", "size-range")
# Size limits on every bound value, at any depth: list items, and the UTF-8 bytes of a string or the
# decoded bytes of a bytes value. Static rule comprehension-depth: comprehensions nest at most this deep.
MAX_LIST_ITEMS = 10000
MAX_STRING_BYTES = 65536
MAX_COMPREHENSION_DEPTH = 2
ERROR_KINDS = LIMIT_KINDS + ("funds-invalid", "currency-mismatch", "currency-not-listed", "rate-invalid",
                             "ratio-invalid", "jurisdiction-invalid", "result-invalid", "cel-error")

def reason_for(kind):
    return "limit-exceeded" if kind in LIMIT_KINDS else "method-error"

class FundsError(Exception):
    """Any condition the specification defines as an evaluation error, with its errorKind."""
    def __init__(self, kind, msg=""):
        assert kind in ERROR_KINDS, kind
        super().__init__(f"{kind}: {msg}")
        self.kind = kind

class InputInvalid(Exception):
    """A value that is not in the canonical form of its valueType (reason code input-invalid)."""

def minor_unit(code):
    """The minor unit of a code in the effective (here: default) currency list."""
    if code not in ISO4217_MINOR_UNITS: raise FundsError("currency-not-listed", code)
    return ISO4217_MINOR_UNITS[code]

def F(amount=0, fraction=0, scale=0, code=""):
    return {"amount": amount, "fraction": fraction, "scale": scale, "code": code}

def f_check(f):
    if not INT64_MIN <= f["amount"] <= INT64_MAX: raise FundsError("funds-range", "amount outside int64")
    if not 0 <= f["scale"] <= MAX_SCALE: raise FundsError("funds-invalid", "scale outside 0..19")
    if not 0 <= f["fraction"] < 10 ** f["scale"]: raise FundsError("funds-invalid", "fraction not below 10^scale")
    if not re.fullmatch(r"[A-Z]{3}", f["code"]): raise FundsError("funds-invalid", "code is not an ISO 4217 alphabetic code")
    return f

def f_norm(f):
    """N(f): the exact value of f in units of 10^-19."""
    f_check(f)
    return f["amount"] * 10 ** MAX_SCALE + f["fraction"] * 10 ** (MAX_SCALE - f["scale"])

def f_at(f, s):
    """The exact value of f in units of 10^-s, for s >= f.scale."""
    assert s >= f["scale"]
    return f_norm(f) // 10 ** (MAX_SCALE - s)

def f_make(v, s, code):
    """Funds for the integer v in units of 10^-s, using the floor convention."""
    if not 0 <= s <= MAX_SCALE: raise FundsError("scale-range", "scale above 19")
    amount, fraction = divmod(v, 10 ** s)
    if not INT64_MIN <= amount <= INT64_MAX: raise FundsError("funds-range", "result amount outside int64")
    return f_check(F(amount, fraction, s, code))

def round_div(n, d, mode):
    """n / d rounded to an integer by mode. d > 0."""
    assert d > 0
    q, r = divmod(n, d)  # floor division: q = floor(n/d), 0 <= r < d
    if r == 0: return q
    if mode == "FLOOR": return q
    if mode == "CEILING": return q + 1
    if mode == "DOWN": return q if n > 0 else q + 1     # toward zero
    if mode == "UP": return q + 1 if n > 0 else q       # away from zero
    if 2 * r < d: return q
    if 2 * r > d: return q + 1
    if mode == "HALF_UP": return q + 1 if n > 0 else q
    if mode == "HALF_DOWN": return q if n > 0 else q + 1
    if mode == "HALF_EVEN": return q if q % 2 == 0 else q + 1
    raise FundsError("cel-error", "unknown rounding mode")

def same_code(left, right):
    f_check(left); f_check(right)
    if left["code"] != right["code"]: raise FundsError("currency-mismatch", "currency codes differ")

def cmp(left, right):
    """The specification's private three-way comparison. Not callable from CEL."""
    same_code(left, right)
    d = f_norm(left) - f_norm(right)
    return (d > 0) - (d < 0)

def amma_eq(left, right): return cmp(left, right) == 0
def amma_ne(left, right): return cmp(left, right) != 0
def amma_lt(left, right): return cmp(left, right) < 0
def amma_le(left, right): return cmp(left, right) <= 0
def amma_gt(left, right): return cmp(left, right) > 0
def amma_ge(left, right): return cmp(left, right) >= 0

def amma_same_code(left, right):
    f_check(left); f_check(right)
    return left["code"] == right["code"]

def amma_add(left, right):
    same_code(left, right)
    scale = max(left["scale"], right["scale"])
    return f_make(f_at(left, scale) + f_at(right, scale), scale, left["code"])

def amma_sub(left, right):
    same_code(left, right)
    scale = max(left["scale"], right["scale"])
    return f_make(f_at(left, scale) - f_at(right, scale), scale, left["code"])

def check_mode(mode):
    if mode not in ROUNDING_MODES: raise FundsError("cel-error", "unknown rounding mode")

def amma_mul_ratio(value, num, den, mode):
    """amma.mulRatio(value, num, den, mode): value x num/den, rounded once at value's scale."""
    return amma_mul_ratio_at(value, num, den, f_check(value)["scale"], mode)

def amma_mul_ratio_at(value, num, den, scale, mode):
    """amma.mulRatio(value, num, den, scale, mode): value x num/den, rounded once, at the given scale."""
    f_check(value)
    if den <= 0: raise FundsError("ratio-invalid", "den must be positive")
    if scale > MAX_SCALE: raise FundsError("scale-range", "target scale above 19")
    check_mode(mode)
    s = value["scale"]
    return f_make(round_div(f_at(value, s) * num * 10 ** scale, den * 10 ** s, mode), scale, value["code"])

def amma_rescale(value, scale, mode):
    """amma.rescale(value, scale, mode): exact when widening, rounded once by mode when narrowing."""
    f_check(value)
    if scale > MAX_SCALE: raise FundsError("scale-range", "target scale above 19")
    check_mode(mode)
    s = value["scale"]
    units = f_at(value, s)
    units = units * 10 ** (scale - s) if scale >= s else round_div(units, 10 ** (s - scale), mode)
    return f_make(units, scale, value["code"])

# ---------- decimal strings: the one grammar for amma.funds, amma.rate and amma.decimal ----------
# ASCII only. No exponent, sign other than a leading '-', grouping, locale separator, leading zero,
# '5.' or '.5'. The digits written after the point set the scale. Negative zero is not a decimal.
DECIMAL_RE = r"-?(0|[1-9][0-9]*)(\.[0-9]+)?"
RATE_DECIMAL_RE = r"(0|[1-9][0-9]*)(\.[0-9]+)?"

class DecimalInvalid(Exception):
    """A string that is not an AMMA decimal (static rule funds-literal; interchange error form-invalid)."""

def parse_decimal(decimal, pattern=DECIMAL_RE):
    """An AMMA decimal string as (units, digits): the value is units x 10^-digits, with digits written after the point."""
    if not isinstance(decimal, str) or not re.fullmatch(pattern, decimal, flags=re.ASCII): raise DecimalInvalid(decimal)
    neg = decimal.startswith("-")
    whole, _, frac = decimal.lstrip("-").partition(".")
    units = int(whole + frac)
    if neg and units == 0: raise DecimalInvalid("negative zero")
    return (-units if neg else units), len(frac)

def funds_from_decimal(decimal, code, scale=None):
    """amma.funds(decimal, code) and amma.funds(decimal, code, scale). Padding is exact; nothing is ever rounded."""
    units, digits = parse_decimal(decimal)
    if digits > MAX_SCALE: raise FundsError("scale-range", "more than 19 fraction digits")
    if scale is not None:
        if scale > MAX_SCALE: raise FundsError("scale-range", "scale above 19")
        if digits > scale: raise DecimalInvalid("more fraction digits than the requested scale")
        target = scale
        minor_unit(code)  # the code must still be in the effective list
    else:
        target = max(digits, minor_unit(code))
    return f_make(units * 10 ** (target - digits), target, code)

def amma_funds(decimal, code, scale=None):
    return funds_from_decimal(decimal, code, scale)

def amma_decimal(value):
    """amma.decimal(value): the canonical decimal string of value, with exactly value.scale fraction digits."""
    f_check(value)
    scale = value["scale"]
    units = f_at(value, scale)
    neg, magnitude = units < 0, abs(units)
    digits = str(magnitude).rjust(scale + 1, "0")
    out = digits if scale == 0 else digits[:-scale] + "." + digits[-scale:]
    return ("-" if neg else "") + out

def rate_check(rate):
    if not (re.fullmatch(r"[A-Z]{3}", rate["base"]) and re.fullmatch(r"[A-Z]{3}", rate["quote"])): raise FundsError("rate-invalid", "rate currency code")
    if rate["base"] == rate["quote"]: raise FundsError("rate-invalid", "rate base and quote are the same")
    if not (0 < rate["num"] <= INT64_MAX and 0 < rate["den"] <= INT64_MAX): raise FundsError("rate-invalid", "rate num and den must be positive int64")
    minor_unit(rate["base"]); minor_unit(rate["quote"])
    return rate

def amma_rate(base, quote, num, den):
    """amma.rate(base, quote, num, den)."""
    return rate_check({"base": base, "quote": quote, "num": num, "den": den})

def amma_rate_decimal(base, quote, decimal):
    """amma.rate(base, quote, decimal): 1 base = decimal quote, with num = its digits and den = 10^(digits after the point)."""
    units, digits = parse_decimal(decimal, RATE_DECIMAL_RE)
    if units <= 0 or digits > 18 or units > INT64_MAX: raise DecimalInvalid("rate must be positive, with num within int64 and at most 18 fraction digits")
    return amma_rate(base, quote, units, 10 ** digits)

def amma_convert(value, rate, mode):
    """amma.convert(value, rate, mode): value in rate.base, rounded once to the quote currency's minor unit."""
    rate_check(rate)
    return amma_convert_at(value, rate, minor_unit(rate["quote"]), mode)

def amma_convert_at(value, rate, scale, mode):
    """amma.convert(value, rate, scale, mode): value in rate.base, rounded once to the given scale in rate.quote."""
    f_check(value); rate_check(rate)
    if value["code"] != rate["base"]: raise FundsError("currency-mismatch", "value is not in the rate's base currency")
    if scale > MAX_SCALE: raise FundsError("scale-range", "target scale above 19")
    check_mode(mode)
    s = value["scale"]
    return f_make(round_div(f_at(value, s) * rate["num"] * 10 ** scale, rate["den"] * 10 ** s, mode), scale, rate["quote"])

JURISDICTION_RE = r"[A-Z]{2}(-[A-Z0-9]{1,3})?"
def amma_country(jurisdiction):
    if not isinstance(jurisdiction, str) or not re.fullmatch(JURISDICTION_RE, jurisdiction): raise FundsError("jurisdiction-invalid", "not a jurisdiction code")
    return jurisdiction[:2]

def rate_wire(r):
    return {"base": r["base"], "quote": r["quote"], "num": str(r["num"]), "den": str(r["den"])}

def rate_from_wire(w):
    """Bind a Rate: a value in another form is input-invalid; a well-formed num or den beyond int64 is a limit."""
    if not (isinstance(w, dict) and set(w) == {"base", "quote", "num", "den"}): raise InputInvalid("Rate members")
    for k in ("num", "den"):
        if not (isinstance(w[k], str) and re.fullmatch(r"0|-?[1-9][0-9]*", w[k])): raise InputInvalid("Rate num and den are decimal strings")
        if not INT64_MIN <= int(w[k]) <= INT64_MAX: raise FundsError("int-range", "Rate num or den outside int64")
    try:
        return rate_check({"base": w["base"], "quote": w["quote"], "num": int(w["num"]), "den": int(w["den"])})
    except FundsError as e:
        raise InputInvalid(str(e))

def rate_cel(r):
    return f'amma.rate("{r["base"]}", "{r["quote"]}", {r["num"]}, {r["den"]})'

def funds_wire(f):
    """The proto3 JSON mapping of a Funds value, defaults omitted (the canonical AMMA form)."""
    f_check(f)
    out = {}
    if f["amount"] != 0: out["amount"] = str(f["amount"])
    if f["fraction"] != 0: out["fraction"] = str(f["fraction"])
    if f["scale"] != 0: out["scale"] = f["scale"]
    if f["code"] != "": out["code"] = f["code"]
    return out

def funds_from_wire(w):
    """Bind a Funds value. Not the canonical form: input-invalid. Canonical form beyond a limit (an amount
    outside int64, a scale above 19): the limit's errorKind, so the reason code is limit-exceeded."""
    if not (isinstance(w, dict) and set(w) <= {"amount", "fraction", "scale", "code"} and isinstance(w.get("code"), str)):
        raise InputInvalid("Funds members")
    for k in ("amount", "fraction"):
        if k in w and not (isinstance(w[k], str) and re.fullmatch(r"-?[1-9][0-9]*" if k == "amount" else r"[1-9][0-9]*", w[k])):
            raise InputInvalid("Funds " + k + " must be a non-zero decimal string")
    if "scale" in w and not (isinstance(w["scale"], int) and not isinstance(w["scale"], bool) and w["scale"] >= 1):
        raise InputInvalid("Funds scale must be a positive JSON integer")
    f = F(int(w.get("amount", "0")), int(w.get("fraction", "0")), w.get("scale", 0), w["code"])
    if not INT64_MIN <= f["amount"] <= INT64_MAX: raise FundsError("funds-range", "amount outside int64")
    if f["scale"] > MAX_SCALE: raise FundsError("scale-range", "scale above 19")
    try:
        f_check(f)
    except FundsError as e:
        raise InputInvalid(str(e))
    if funds_wire(f) != w: raise InputInvalid("not the canonical proto3 JSON form")
    return f

def funds_cel(f):
    """A Funds argument written as a method writes it: amma.funds with the value's decimal, and the scale when it is
    not the currency's minor unit. Only a value no method can construct (an invalid Funds) is written as a message
    literal, which library vectors may use and methods may not (static rule funds-literal)."""
    try:
        f_check(f)
    except FundsError:
        parts = []
        if f["amount"] != 0: parts.append(f"amount: {f['amount']}")
        if f["fraction"] != 0: parts.append(f"fraction: {f['fraction']}u")
        if f["scale"] != 0: parts.append(f"scale: {f['scale']}u")
        parts.append(f'code: "{f["code"]}"')
        return "Funds{" + ", ".join(parts) + "}"
    if ISO4217_MINOR_UNITS.get(f["code"]) == f["scale"]:
        return f'amma.funds("{amma_decimal(f)}", "{f["code"]}")'
    return f'amma.funds("{amma_decimal(f)}", "{f["code"]}", {f["scale"]}u)'

def transaction_amount_valid(f):
    """Extra constraints on a transaction descriptor's amount, under the default currency list."""
    f_check(f)
    return f["amount"] >= 0 and ISO4217_MINOR_UNITS.get(f["code"]) == f["scale"]

def check_codes(doc):
    """Every currency and country code in a document is in the effective (here: default) code lists."""
    def walk(o, key=None):
        if isinstance(o, dict):
            if key in ("amount", "maxAmount") and "code" in o:
                assert o["code"] in ISO4217_MINOR_UNITS, o
            for k, v in o.items(): walk(v, k)
        elif isinstance(o, list):
            for v in o: walk(v, key)
        elif isinstance(o, str):
            if key in ("jurisdictions", "jurisdiction", "allowedJurisdictions"):
                assert o.split("-")[0] in ISO3166_ALPHA2, o
            if key == "allowedCurrencies":
                assert o in ISO4217_MINOR_UNITS, o
    walk(doc)

# ---------- interchange: exact mappings between Funds and the representations on the other side ----------
# Each returns a Funds value or raises InterchangeError with one of the interchange error kinds.
INTERCHANGE_ERRORS = ("form-invalid", "precision-exceeded", "currency-not-listed", "funds-range", "scale-range", "target-range")

class InterchangeError(Exception):
    def __init__(self, kind, msg=""):
        assert kind in INTERCHANGE_ERRORS, kind
        super().__init__(f"{kind}: {msg}")
        self.kind = kind

def _ix(fn):
    """Map the library's errors to interchange errors."""
    def wrapped(*a):
        try:
            return fn(*a)
        except DecimalInvalid as e:
            raise InterchangeError("form-invalid", str(e))
        except FundsError as e:
            if e.kind in ("funds-range", "scale-range", "currency-not-listed"): raise InterchangeError(e.kind, str(e))
            raise InterchangeError("form-invalid", str(e))
    return wrapped

def _exact_at(v, d, code):
    """The value v x 10^-d as a transaction amount: at the currency's minor unit, exactly, or an error."""
    m = minor_unit(code)
    if d > m:
        q, r = divmod(v, 10 ** (d - m))
        if r != 0: raise InterchangeError("precision-exceeded", "more precision than the currency's minor unit")
        v, d = q, m
    return f_make(v * 10 ** (m - d), m, code)

@_ix
def from_decimal(s, code):
    """An AMMA decimal string (the grammar of amma.funds), padded to the minor unit: amma.funds(s, code)."""
    return funds_from_decimal(s, code)

@_ix
def to_decimal(f):
    return amma_decimal(f)

XS_DECIMAL_RE = r"[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)"  # the lexical space of xs:decimal (XML Schema 1.0)

def xsd_digits(v, d):
    """The value v x 10^-d as i x 10^-n with the fewest digits and n >= 0, as XML Schema's totalDigits and
    fractionDigits facets measure it (they constrain the value, not how it is written)."""
    while d > 0 and v % 10 == 0: v, d = v // 10, d - 1
    return v, d

@_ix
def from_iso20022(text, ccy):
    """An ISO 20022 ActiveCurrencyAndAmount or ActiveOrHistoricCurrencyAndAmount: xs:decimal text with
    fractionDigits 5, totalDigits 18 and minInclusive 0, and a Ccy of [A-Z]{3}. Every valid amount maps
    exactly to a transaction amount at the currency's ISO 4217 minor unit."""
    if not re.fullmatch(r"[A-Z]{3}", ccy): raise InterchangeError("form-invalid", "Ccy")
    if not re.fullmatch(XS_DECIMAL_RE, text, flags=re.ASCII): raise InterchangeError("form-invalid", "not xs:decimal")
    neg = text.startswith("-")
    whole, _, frac = text.lstrip("+-").partition(".")
    v, d = xsd_digits(int((whole + frac) or "0"), len(frac))
    if neg and v != 0: raise InterchangeError("form-invalid", "below minInclusive 0")
    if d > 5 or len(str(v)) > 18: raise InterchangeError("form-invalid", "outside fractionDigits 5 or totalDigits 18")
    return _exact_at(v, d, ccy)

@_ix
def to_iso20022(f):
    """A transaction amount as ISO 20022 text and Ccy: exactly the minor unit's digits."""
    f_check(f)
    m = minor_unit(f["code"])
    v = f_at(f, max(f["scale"], m))
    if f["scale"] > m:
        q, r = divmod(v, 10 ** (f["scale"] - m))
        if r != 0: raise InterchangeError("precision-exceeded", "more precision than the currency's minor unit")
        v = q
    if v < 0: raise InterchangeError("target-range", "ISO 20022 amounts are not negative")
    if len(str(xsd_digits(v, m)[0])) > 18: raise InterchangeError("target-range", "more than totalDigits 18")
    return {"text": amma_decimal(f_make(v, m, f["code"])), "ccy": f["code"]}

@_ix
def from_minor_units(s, code):
    """An integer count of minor units, as a decimal string, as payment APIs send it."""
    if not re.fullmatch(r"0|-?[1-9][0-9]*", s): raise InterchangeError("form-invalid", "not an integer")
    return f_make(int(s), minor_unit(code), code)

@_ix
def to_minor_units(f):
    f_check(f)
    m = minor_unit(f["code"])
    if f["scale"] > m:
        q, r = divmod(f_at(f, f["scale"]), 10 ** (f["scale"] - m))
        if r != 0: raise InterchangeError("precision-exceeded", "more precision than the currency's minor unit")
        return str(q)
    return str(f_at(f, m))

BINARY64_SHORTEST_RE = r"-?(0|[1-9][0-9]*)(\.[0-9]+)?(e[+-]?[0-9]+)?"

@_ix
def from_binary64(s, code):
    """A binary64 (double) amount, given as its shortest round-trip decimal string (as ECMAScript's
    Number.prototype.toString or Python's repr produce). Accepted only when that decimal is exact at the
    currency's minor unit; otherwise rejected, never rounded."""
    if not re.fullmatch(BINARY64_SHORTEST_RE, s, flags=re.ASCII | re.IGNORECASE): raise InterchangeError("form-invalid", "not a shortest double string")
    mant, _, exp = s.lower().partition("e")
    neg = mant.startswith("-")
    whole, _, frac = mant.lstrip("-").partition(".")
    v, d = int(whole + frac), len(frac) - (int(exp) if exp else 0)
    if d < 0: v, d = v * 10 ** (-d), 0
    return _exact_at(-v if neg else v, d, code)

@_ix
def from_money(units, nanos, code):
    """google.type.Money {currency_code, units, nanos}: exact, at scale 9."""
    if not (re.fullmatch(r"0|-?[1-9][0-9]*", units) and isinstance(nanos, int)): raise InterchangeError("form-invalid", "Money members")
    u = int(units)
    if not -999999999 <= nanos <= 999999999 or (u > 0 and nanos < 0) or (u < 0 and nanos > 0): raise InterchangeError("form-invalid", "Money sign rule")
    minor_unit(code)
    return f_make(u * 10 ** 9 + nanos, 9, code)

# ---------- Funds library vectors (re-evaluated in cel-go by ammaCelCheck-v0.7.go) ----------
KES = lambda a, fr=0, s=0: F(a, fr, s, "KES")
USD = lambda a, fr=0, s=0: F(a, fr, s, "USD")
LIB_CASES = [
    ("eq: same value at different scales is equal", "eq", [KES(2500, 37, 2), KES(2500, 370, 3)]),
    ("eq: zero with defaults omitted equals zero at scale 2", "eq", [KES(0), KES(0, 0, 2)]),
    ("ne: different values", "ne", [KES(2500, 37, 2), KES(2500, 4, 1)]),
    ("ne: same value at different scales is not unequal", "ne", [KES(2500, 37, 2), KES(2500, 370, 3)]),
    ("lt: 2500.37 < 2500.4", "lt", [KES(2500, 37, 2), KES(2500, 4, 1)]),
    ("lt: negative values use the floor convention", "lt", [KES(-2501, 63, 2), KES(-2500)]),
    ("lt: equal values are not less", "lt", [KES(3000), KES(3000, 0, 2)]),
    ("le: equal values at different scales", "le", [KES(3000), KES(3000, 0, 2)]),
    ("le: greater is not less or equal", "le", [KES(3000, 1, 2), KES(3000)]),
    ("gt: needs exact 128-bit arithmetic", "gt", [KES(INT64_MAX, 10**19 - 1, 19), KES(INT64_MAX, 10**19 - 2, 19)]),
    ("gt: equal values are not greater", "gt", [KES(1, 5, 1), KES(1, 50, 2)]),
    ("ge: smallest step below is not greater or equal", "ge", [KES(-1, 10**19 - 1, 19), KES(0)]),
    ("ge: equal values", "ge", [KES(-1, 5, 1), KES(-1, 50, 2)]),
    ("eq: different codes is an error", "eq", [KES(1), USD(1)]),
    ("lt: different codes is an error", "lt", [KES(1), USD(2)]),
    ("gt: fraction not below 10^scale is an error", "gt", [KES(1, 100, 2), KES(1)]),
    ("sameCode: same code", "sameCode", [KES(1), KES(2, 5, 1)]),
    ("sameCode: different codes is false, not an error", "sameCode", [KES(1), USD(1)]),
    ("sameCode: invalid Funds is an error", "sameCode", [F(1, 0, 20, "KES"), KES(1)]),
    ("add: result takes the larger scale", "add", [KES(2500, 37, 2), KES(0, 635, 3)]),
    ("add: negative plus positive to zero", "add", [KES(-1, 63, 2), KES(0, 37, 2)]),
    ("add: amount overflow is a limit", "add", [KES(INT64_MAX), KES(1)]),
    ("add: different codes is an error", "add", [KES(1), USD(1)]),
    ("sub: positive minus larger positive", "sub", [KES(1000, 0, 2), KES(2500, 37, 2)]),
    ("sub: smallest step at scale 19", "sub", [KES(0), KES(0, 1, 19)]),
    ("sub: amount underflow is a limit", "sub", [KES(INT64_MIN + 1), KES(2)]),
]
for mode in ROUNDING_MODES:
    LIB_CASES.append((f"mulRatio: 2.5 x 1/2 tie, {mode}", "mulRatio", [KES(2, 5, 1), 1, 2, mode]))
for mode in ROUNDING_MODES:
    LIB_CASES.append((f"mulRatio: -2.5 x 1/2 tie, {mode}", "mulRatio", [KES(-3, 5, 1), 1, 2, mode]))
LIB_CASES += [
    ("mulRatio: 90 percent of a whole-unit cap", "mulRatio", [KES(3000), 9, 10, "DOWN"]),
    ("mulRatio: non-tie rounds to nearest", "mulRatio", [KES(10, 0, 2), 1, 3, "HALF_EVEN"]),
    ("mulRatio: zero denominator is an error", "mulRatio", [KES(10), 1, 0, "DOWN"]),
    ("mulRatio: negative denominator is an error", "mulRatio", [KES(10), 1, -2, "DOWN"]),
    ("mulRatio: result overflow is a limit", "mulRatio", [KES(INT64_MAX // 2 + 1), 2, 1, "DOWN"]),
    ("mulRatio: 2/3 of whole KES 1, at scale 0, rounds at scale 0", "mulRatio", [KES(1), 2, 3, "HALF_EVEN"]),
    ("mulRatio with target scale: 2/3 of KES 1 at scale 2", "mulRatio", [KES(1), 2, 3, 2, "HALF_EVEN"]),
    ("mulRatio with target scale: 90% of KES 2,850.50 narrowed to scale 0", "mulRatio", [KES(2850, 50, 2), 9, 10, 0, "DOWN"]),
    ("mulRatio with target scale equal to the argument's scale matches the 4-argument form", "mulRatio", [KES(2, 5, 1), 1, 2, 1, "HALF_EVEN"]),
    ("mulRatio with target scale above 19 is a limit", "mulRatio", [KES(1), 1, 1, 20, "DOWN"]),
    ("rescale: widen", "rescale", [KES(2500, 37, 2), 4, "DOWN"]),
    ("rescale: narrow, tie to even (up)", "rescale", [KES(2500, 375, 3), 2, "HALF_EVEN"]),
    ("rescale: narrow, tie to even (down)", "rescale", [KES(2500, 365, 3), 2, "HALF_EVEN"]),
    ("rescale: negative tie, HALF_UP away from zero", "rescale", [KES(-1, 995, 3), 2, "HALF_UP"]),
    ("rescale: to scale 19", "rescale", [F(1, 0, 0, "JPY"), 19, "DOWN"]),
    ("rescale: scale above 19 is a limit", "rescale", [KES(1), 20, "DOWN"]),
    ("country: subdivision reduced to its country", "country", ["US-NM"]),
    ("country: a country code is unchanged", "country", ["KE"]),
    ("country: not a jurisdiction code is an error", "country", ["usa"]),
]
RATE_USD_KES = {"base": "USD", "quote": "KES", "num": 12945, "den": 100}     # USD 1 = KES 129.45
RATE_KES_USD = {"base": "KES", "quote": "USD", "num": 100, "den": 12945}     # KES 1 = USD 1/129.45
RATE_USD_JPY = {"base": "USD", "quote": "JPY", "num": 150495, "den": 1000}   # USD 1 = JPY 150.495
RATE_USD_KWD = {"base": "USD", "quote": "KWD", "num": 307, "den": 1000}      # USD 1 = KWD 0.307
LIB_CASES += [
    ("convert: USD 10.00 to KES at 129.45 lands at KES's minor unit", "convert", [USD(10, 0, 2), RATE_USD_KES, "HALF_EVEN"]),
    ("convert: KES 200,000.00 to USD at 100/12945, rounded down", "convert", [KES(200000, 0, 2), RATE_KES_USD, "DOWN"]),
    ("convert: the same, rounded up", "convert", [KES(200000, 0, 2), RATE_KES_USD, "UP"]),
    ("convert: a whole-unit amount still lands at the quote's minor unit", "convert", [USD(1), RATE_USD_KES, "HALF_EVEN"]),
    ("convert: to a currency with minor unit 0, rounded once (150.495 to 150)", "convert", [USD(1, 0, 2), RATE_USD_JPY, "HALF_UP"]),
    ("convert: to a currency with minor unit 3", "convert", [USD(10, 0, 2), RATE_USD_KWD, "HALF_EVEN"]),
    ("convert with a target scale: KES at scale 4", "convertAt", [USD(10, 0, 2), RATE_USD_KES, 4, "HALF_EVEN"]),
    ("convert with a target scale above 19 is a limit", "convertAt", [USD(10, 0, 2), RATE_USD_KES, 20, "HALF_EVEN"]),
    ("convert: amount not in the rate's base currency is an error", "convert", [KES(1), RATE_USD_KES, "DOWN"]),
    ("convert: result overflow is a limit", "convert", [KES(10**15, 0, 2), {"base": "KES", "quote": "USD", "num": 1000000, "den": 1}, "DOWN"]),
    ("rate: a zero denominator is an error", "convert", [KES(1), {"base": "KES", "quote": "USD", "num": 100, "den": 0}, "DOWN"]),
    ("rate: the same base and quote is an error", "convert", [KES(1), {"base": "KES", "quote": "KES", "num": 1, "den": 1}, "DOWN"]),
    ("rate: a quote currency not in the effective list is an error", "convert", [USD(1), {"base": "USD", "quote": "XAU", "num": 1, "den": 2000}, "DOWN"]),
]

def lib_eval(fn, args):
    bools = {"eq": amma_eq, "ne": amma_ne, "lt": amma_lt, "le": amma_le, "gt": amma_gt, "ge": amma_ge, "sameCode": amma_same_code}
    if fn in bools: return {"bool": bools[fn](*args)}
    if fn == "country": return {"string": amma_country(*args)}
    if fn == "mulRatio" and len(args) == 5: return {"funds": funds_wire(amma_mul_ratio_at(*args))}
    if fn == "convert": return {"funds": funds_wire(amma_convert(args[0], rate_check(dict(args[1])), args[2]))}
    if fn == "convertAt": return {"funds": funds_wire(amma_convert_at(args[0], rate_check(dict(args[1])), args[2], args[3]))}
    impl = {"add": amma_add, "sub": amma_sub, "mulRatio": amma_mul_ratio, "rescale": amma_rescale}[fn]
    return {"funds": funds_wire(impl(*args))}

def lib_cel(fn, args):
    if fn == "convertAt": fn = "convert"
    def arg(a, i):
        if isinstance(a, dict) and "base" in a: return rate_cel(a)
        if isinstance(a, dict): return funds_cel(a)
        if isinstance(a, str): return f'"{a}"'
        if fn in ("rescale",) and i == 1: return f"{a}u"
        if fn == "mulRatio" and len(args) == 5 and i == 3: return f"{a}u"
        if fn == "convert" and len(args) == 4 and i == 2: return f"{a}u"
        return str(a)
    return f"amma.{fn}(" + ", ".join(arg(a, i) for i, a in enumerate(args)) + ")"

fundsLibraryVectors = []
for desc, fn, args in LIB_CASES:
    try:
        expect = lib_eval(fn, args)
    except FundsError as e:
        expect = {"error": e.kind}
    fundsLibraryVectors.append({"description": desc, "expression": lib_cel(fn, args), "expect": expect})

# Constructors and formatting: amma.funds, amma.rate and amma.decimal, written as a method would write them.
def lib_vector(desc, expr, thunk, kind):
    try:
        v = thunk()
        expect = {kind: funds_wire(v) if kind == "funds" else v}
    except FundsError as e:
        expect = {"error": e.kind}
    fundsLibraryVectors.append({"description": desc, "expression": expr, "expect": expect})

lib_vector("funds: a whole amount is padded to KES's minor unit", 'amma.funds("3000", "KES")', lambda: amma_funds("3000", "KES"), "funds")
lib_vector("funds: one fraction digit is padded to two", 'amma.funds("2850.5", "KES")', lambda: amma_funds("2850.5", "KES"), "funds")
lib_vector("funds: digits beyond the minor unit are kept, not rounded", 'amma.funds("0.125", "KES")', lambda: amma_funds("0.125", "KES"), "funds")
lib_vector("funds: a negative decimal becomes the floor convention", 'amma.funds("-2500.37", "KES")', lambda: amma_funds("-2500.37", "KES"), "funds")
lib_vector("funds: JPY has minor unit 0", 'amma.funds("1000", "JPY")', lambda: amma_funds("1000", "JPY"), "funds")
lib_vector("funds: KWD has minor unit 3", 'amma.funds("1.5", "KWD")', lambda: amma_funds("1.5", "KWD"), "funds")
lib_vector("funds with a scale: whole KES", 'amma.funds("3000", "KES", 0u)', lambda: amma_funds("3000", "KES", 0), "funds")
lib_vector("funds with a scale: padded to scale 4", 'amma.funds("2850.5", "KES", 4u)', lambda: amma_funds("2850.5", "KES", 4), "funds")
lib_vector("funds: the largest amount", 'amma.funds("9223372036854775807.9999999999999999999", "KES")',
           lambda: amma_funds("9223372036854775807.9999999999999999999", "KES"), "funds")
lib_vector("funds: the smallest amount", 'amma.funds("-9223372036854775808", "KES")', lambda: amma_funds("-9223372036854775808", "KES"), "funds")
lib_vector("funds: a code not in the effective currency list is an error", 'amma.funds("1", "XAU")', lambda: amma_funds("1", "XAU"), "funds")
lib_vector("funds: the v0.5 surprise is gone: 2/3 of KES 1 is KES 0.67", 'amma.mulRatio(amma.funds("1", "KES"), 2, 3, "HALF_EVEN")',
           lambda: amma_mul_ratio(amma_funds("1", "KES"), 2, 3, "HALF_EVEN"), "funds")
lib_vector("decimal: a negative value", 'amma.decimal(amma.funds("-2500.37", "KES"))', lambda: amma_decimal(amma_funds("-2500.37", "KES")), "string")
lib_vector("decimal: a negative value above -1", 'amma.decimal(' + funds_cel(KES(-1, 63, 2)) + ')',
           lambda: amma_decimal(KES(-1, 63, 2)), "string")
lib_vector("decimal: trailing zeros of the scale are kept", 'amma.decimal(amma.funds("3000", "KES"))', lambda: amma_decimal(amma_funds("3000", "KES")), "string")
lib_vector("decimal: scale 0 has no point", 'amma.decimal(' + funds_cel(F(1000, 0, 0, "JPY")) + ')', lambda: amma_decimal(F(1000, 0, 0, "JPY")), "string")
lib_vector("decimal: the smallest step at scale 19", 'amma.decimal(' + funds_cel(KES(0, 1, 19)) + ')', lambda: amma_decimal(KES(0, 1, 19)), "string")
lib_vector("decimal: the int64 minimum", 'amma.decimal(' + funds_cel(KES(INT64_MIN)) + ')', lambda: amma_decimal(KES(INT64_MIN)), "string")
lib_vector("decimal: invalid Funds is an error", 'amma.decimal(' + funds_cel(KES(1, 100, 2)) + ')',
           lambda: amma_decimal(KES(1, 100, 2)), "string")
lib_vector("rate: a decimal rate as num and den (num)", 'amma.rate("USD", "KES", "129.45").num', lambda: str(amma_rate_decimal("USD", "KES", "129.45")["num"]), "int")
lib_vector("rate: a decimal rate as num and den (den)", 'amma.rate("USD", "KES", "129.45").den', lambda: str(amma_rate_decimal("USD", "KES", "129.45")["den"]), "int")
lib_vector("rate: a fixed peg, EUR 100 to XOF at 655.957", 'amma.convert(amma.funds("100", "EUR"), amma.rate("EUR", "XOF", "655.957"), "HALF_EVEN")',
           lambda: amma_convert(amma_funds("100", "EUR"), amma_rate_decimal("EUR", "XOF", "655.957"), "HALF_EVEN"), "funds")
lib_vector("convert then rescale rounds twice (150.495 to 150.50 to 151): why convert takes the target scale",
           'amma.rescale(amma.convert(amma.funds("1", "USD"), amma.rate("USD", "JPY", "150.495"), 2u, "HALF_UP"), 0u, "HALF_UP")',
           lambda: amma_rescale(amma_convert_at(amma_funds("1", "USD"), amma_rate_decimal("USD", "JPY", "150.495"), 2, "HALF_UP"), 0, "HALF_UP"), "funds")
lib_vector("convert rounds once (150.495 to 150)",
           'amma.convert(amma.funds("1", "USD"), amma.rate("USD", "JPY", "150.495"), "HALF_UP")',
           lambda: amma_convert(amma_funds("1", "USD"), amma_rate_decimal("USD", "JPY", "150.495"), "HALF_UP"), "funds")
assert next(v for v in fundsLibraryVectors if v["description"].startswith("convert rounds once"))["expect"] == {"funds": {"amount": "150", "code": "JPY"}}
assert next(v for v in fundsLibraryVectors if v["description"].startswith("convert then rescale"))["expect"] == {"funds": {"amount": "151", "code": "JPY"}}

# ---------- interchange vectors (re-checked in Go by ammaCelCheck-v0.7.go) ----------
def ix_vector(desc, direction, fmt, fn, *args):
    try:
        out = fn(*args)
        expect = {"funds": funds_wire(out)} if direction == "from" else ({"value": out} if fmt != "iso20022" else out)
    except InterchangeError as e:
        expect = {"error": e.kind}
    v = {"description": desc, direction: fmt}
    if direction == "from":
        v["input"] = list(args)
    else:
        v["funds"] = funds_wire(args[0])
    v["expect"] = expect
    return v

interchangeVectors = [
    ix_vector("decimal: padded to the minor unit", "from", "decimal", from_decimal, "2850.5", "KES"),
    ix_vector("decimal: negative, floor convention", "from", "decimal", from_decimal, "-2500.37", "KES"),
    ix_vector("decimal: exponent is not a decimal", "from", "decimal", from_decimal, "1e3", "KES"),
    ix_vector("decimal: a plus sign is not a decimal", "from", "decimal", from_decimal, "+5", "KES"),
    ix_vector("decimal: digit grouping is not a decimal", "from", "decimal", from_decimal, "1,000.00", "KES"),
    ix_vector("decimal: a locale decimal comma is not a decimal", "from", "decimal", from_decimal, "2850,50", "KES"),
    ix_vector("decimal: U+2212 MINUS SIGN is not a decimal", "from", "decimal", from_decimal, "−5", "KES"),
    ix_vector("decimal: full-width digits are not a decimal", "from", "decimal", from_decimal, "５", "KES"),
    ix_vector("decimal: a leading zero is not a decimal", "from", "decimal", from_decimal, "05", "KES"),
    ix_vector("decimal: '5.' is not a decimal", "from", "decimal", from_decimal, "5.", "KES"),
    ix_vector("decimal: '.5' is not a decimal", "from", "decimal", from_decimal, ".5", "KES"),
    ix_vector("decimal: negative zero is not a decimal", "from", "decimal", from_decimal, "-0.00", "KES"),
    ix_vector("decimal: surrounding space is not a decimal", "from", "decimal", from_decimal, " 5", "KES"),
    ix_vector("decimal: above the Funds range is a limit", "from", "decimal", from_decimal, "9223372036854775808", "KES"),
    ix_vector("decimal: 20 fraction digits is a limit", "from", "decimal", from_decimal, "0.12345678901234567890", "KES"),
    ix_vector("decimal: a code not in the effective list", "from", "decimal", from_decimal, "1", "XAU"),
    ix_vector("decimal: canonical text of a negative value", "to", "decimal", to_decimal, KES(-2501, 63, 2)),
    ix_vector("decimal: canonical text keeps the scale's zeros", "to", "decimal", to_decimal, KES(3000, 0, 2)),
    ix_vector("ISO 20022: KES 2850.50", "from", "iso20022", from_iso20022, "2850.50", "KES"),
    ix_vector("ISO 20022: fewer digits than the minor unit are padded", "from", "iso20022", from_iso20022, "2850.5", "KES"),
    ix_vector("ISO 20022: a whole amount", "from", "iso20022", from_iso20022, "2850", "KES"),
    ix_vector("ISO 20022: JPY has no minor unit", "from", "iso20022", from_iso20022, "1000", "JPY"),
    ix_vector("ISO 20022: KWD has three decimals", "from", "iso20022", from_iso20022, "1.234", "KWD"),
    ix_vector("ISO 20022: CLF has four decimals", "from", "iso20022", from_iso20022, "1.2345", "CLF"),
    ix_vector("ISO 20022: other xs:decimal forms of the same value", "from", "iso20022", from_iso20022, "+0100.50", "EUR"),
    ix_vector("ISO 20022: '.5' is an xs:decimal", "from", "iso20022", from_iso20022, ".5", "EUR"),
    ix_vector("ISO 20022: trailing zeros beyond the minor unit do not change the value", "from", "iso20022", from_iso20022, "10.400", "EUR"),
    ix_vector("ISO 20022: the largest amount (18 digits) fits", "from", "iso20022", from_iso20022, "999999999999999999", "JPY"),
    ix_vector("ISO 20022: 18 digits with two decimals fits", "from", "iso20022", from_iso20022, "9999999999999999.99", "USD"),
    ix_vector("ISO 20022: more precision than EUR's minor unit", "from", "iso20022", from_iso20022, "10.403", "EUR"),
    ix_vector("ISO 20022: negative amounts are outside minInclusive 0", "from", "iso20022", from_iso20022, "-1.00", "EUR"),
    ix_vector("ISO 20022: more than totalDigits 18", "from", "iso20022", from_iso20022, "1234567890123456789", "JPY"),
    ix_vector("ISO 20022: more than fractionDigits 5", "from", "iso20022", from_iso20022, "1.123456", "USD"),
    ix_vector("ISO 20022: an exponent is not an xs:decimal", "from", "iso20022", from_iso20022, "1E3", "USD"),
    ix_vector("ISO 20022: a lower-case Ccy", "from", "iso20022", from_iso20022, "1.00", "usd"),
    ix_vector("ISO 20022: a Ccy not in the effective list", "from", "iso20022", from_iso20022, "1.00", "XAU"),
    ix_vector("ISO 20022: a transaction amount to text and Ccy", "to", "iso20022", to_iso20022, KES(2850, 50, 2)),
    ix_vector("ISO 20022: JPY", "to", "iso20022", to_iso20022, F(1000, 0, 0, "JPY")),
    ix_vector("ISO 20022: zero extra digits are dropped exactly", "to", "iso20022", to_iso20022, KES(2850, 500, 3)),
    ix_vector("ISO 20022: a non-zero digit beyond the minor unit", "to", "iso20022", to_iso20022, KES(2850, 505, 3)),
    ix_vector("ISO 20022: a negative value has no ISO 20022 amount", "to", "iso20022", to_iso20022, KES(-1, 0, 2)),
    ix_vector("ISO 20022: 10^17 at USD's minor unit fits totalDigits 18", "to", "iso20022", to_iso20022, USD(10**17, 0, 2)),
    ix_vector("ISO 20022: 10^18 has 19 digits, beyond totalDigits 18", "to", "iso20022", to_iso20022, USD(10**18, 0, 2)),
    ix_vector("minor units: 285050 cents of KES", "from", "minor-units", from_minor_units, "285050", "KES"),
    ix_vector("minor units: a negative count, floor convention", "from", "minor-units", from_minor_units, "-37", "KES"),
    ix_vector("minor units: JPY", "from", "minor-units", from_minor_units, "1000", "JPY"),
    ix_vector("minor units: not an integer", "from", "minor-units", from_minor_units, "2850.50", "KES"),
    ix_vector("minor units: KES 2850.50 to 285050", "to", "minor-units", to_minor_units, KES(2850, 50, 2)),
    ix_vector("minor units: a digit beyond the minor unit", "to", "minor-units", to_minor_units, KES(2850, 505, 3)),
    ix_vector("binary64: 2850.5 is exact at KES's minor unit", "from", "binary64-shortest", from_binary64, "2850.5", "KES"),
    ix_vector("binary64: 0.1 + 0.2 is rejected, not rounded", "from", "binary64-shortest", from_binary64, "0.30000000000000004", "USD"),
    ix_vector("binary64: exponent form of an exact amount", "from", "binary64-shortest", from_binary64, "1.5e+3", "JPY"),
    ix_vector("binary64: 1e+21 is beyond the Funds range", "from", "binary64-shortest", from_binary64, "1e+21", "USD"),
    ix_vector("google.type.Money: negative nanos, floor convention", "from", "money", from_money, "-2500", -370000000, "KES"),
    ix_vector("google.type.Money: mixed signs are invalid", "from", "money", from_money, "1", -5, "KES"),
]
assert next(v for v in interchangeVectors if v["description"] == "ISO 20022: more precision than EUR's minor unit")["expect"] == {"error": "precision-exceeded"}
assert next(v for v in interchangeVectors if v["description"].startswith("binary64: 0.1"))["expect"] == {"error": "precision-exceeded"}

# ---------- operators ----------
# TEST KEYS ONLY. Every private key in this script and in the examples is derived from a published seed, so
# anyone can recompute it. These keys exist only to make the examples reproducible: they MUST NOT be used,
# or reused, to sign anything else, and no verifier should trust them outside these test vectors.
TEST_SEED_PREFIX = "AMMA-TEST-ONLY-NOT-FOR-USE-"

class Op:
    def __init__(self, name, seed):
        self.id = f"https://{name}.example/amma"
        self.key = Ed25519PrivateKey.from_private_bytes(hashlib.sha256((TEST_SEED_PREFIX + seed).encode()).digest())
        self.vm = f"{self.id}#test-key-1"
        pub = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64u(pub), "kid": "test-key-1", "use": "sig", "validFrom": KEY_VALID_FROM}
        self.pub = self.key.public_key()

KEY_VALID_FROM = "2026-01-01T00:00:00Z"   # every example operator's current test-key-1 is valid from here

def key_valid_at(jwk, t):
    """A signature made at t verifies only with a key valid at t: validFrom <= t, and t < retiredAt if retired."""
    return jwk["validFrom"] <= t and ("retiredAt" not in jwk or t < jwk["retiredAt"])

TREASURY = Op("treasury-bank", "treasury")      # home operator of the paying ministry; presenting operator
MOBILE = Op("mobile-money", "mobile")                 # home operator of the beneficiary
IND1 = Op("assurance-one", "ind1")                    # independent
IND2 = Op("assurance-two", "ind2")                    # independent
IND3 = Op("assurance-three", "ind3")                  # independent (slower; not used in quorum)
ALL = [TREASURY, MOBILE, IND1, IND2, IND3]

CTX = ["https://www.w3.org/ns/credentials/v2", "https://w3id.org/amma/v0.7"]
SCHEMA_ID = "https://w3id.org/amma/v0.7/decision-artifact.json"
PROFILE_VERSION = "2026-10-22"

def di_sign(doc, op, created):
    proof = {"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "created": created,
             "verificationMethod": op.vm, "proofPurpose": "assertionMethod"}
    cfg = dict(proof); cfg["@context"] = doc["@context"]
    unsecured = {k: v for k, v in doc.items() if k != "proof"}
    hash_data = sha(jcs(cfg)) + sha(jcs(unsecured))
    proof["proofValue"] = "z" + b58(op.key.sign(hash_data))
    out = dict(doc); out["proof"] = proof
    return out

def di_verify(doc, ops_by_vm):
    proof = dict(doc["proof"]); pv = proof.pop("proofValue")
    assert key_valid_at(ops_by_vm[proof["verificationMethod"]].jwk, proof["created"]), "key not valid when the proof was created"
    cfg = dict(proof); cfg["@context"] = doc["@context"]
    unsecured = {k: v for k, v in doc.items() if k != "proof"}
    ops_by_vm[proof["verificationMethod"]].pub.verify(b58dec(pv[1:]), sha(jcs(cfg)) + sha(jcs(unsecured)))
    return True

def msg_sign(msg, op, signed_at):
    sig = {"cryptosuite": "eddsa-jcs-2022", "verificationMethod": op.vm, "signedAt": signed_at}
    body = {k: v for k, v in msg.items() if k != "messageSignature"}
    sig["signatureValue"] = "z" + b58(op.key.sign(sha(jcs(sig)) + sha(jcs(body))))
    out = dict(msg); out["messageSignature"] = sig
    return out

def msg_verify(msg, ops_by_vm):
    sig = dict(msg["messageSignature"]); sv = sig.pop("signatureValue")
    assert key_valid_at(ops_by_vm[sig["verificationMethod"]].jwk, sig["signedAt"]), "key not valid when the message was signed"
    body = {k: v for k, v in msg.items() if k != "messageSignature"}
    ops_by_vm[sig["verificationMethod"]].pub.verify(b58dec(sv[1:]), sha(jcs(sig)) + sha(jcs(body)))
    return True

VM = {o.vm: o for o in ALL}

# ---------- RFC 9162 log ----------
def rfc_leaf(b): return sha(b"\x00" + b)
def rfc_node(l, r): return sha(b"\x01" + l + r)
def mth(leaves):
    n = len(leaves)
    if n == 1: return leaves[0]
    k = 1
    while k * 2 < n: k *= 2
    return rfc_node(mth(leaves[:k]), mth(leaves[k:]))
def path(m, leaves):
    n = len(leaves)
    if n == 1: return []
    k = 1
    while k * 2 < n: k *= 2
    if m < k: return path(m, leaves[:k]) + [mth(leaves[k:])]
    return path(m - k, leaves[k:]) + [mth(leaves[:k])]
def verify_inclusion(leaf_hash, index, size, proof, root):
    # RFC 9162 section 2.1.3.2
    fn, sn, r = index, size - 1, leaf_hash
    for p in proof:
        if sn == 0: return False
        if fn & 1 or fn == sn:
            r = rfc_node(p, r)
            if not fn & 1:
                while True:
                    fn >>= 1; sn >>= 1
                    if fn & 1 or fn == 0: break
        else:
            r = rfc_node(r, p)
        fn >>= 1; sn >>= 1
    return sn == 0 and r == root

def receipt(op, artifact, prior_entries, ts):
    entries = prior_entries + [jcs(artifact)]
    leaves = [rfc_leaf(e) for e in entries]
    idx = len(entries) - 1
    root = mth(leaves)
    sth = msg_sign({"treeSize": len(entries), "logRootHash": digest_enc(root), "timestamp": ts}, op, ts)
    r = {"logId": op.id + "/log", "leafIndex": idx, "treeSize": len(entries),
         "inclusionProof": [digest_enc(p) for p in path(idx, leaves)], "signedTreeHead": sth}
    assert verify_inclusion(leaves[idx], idx, len(entries), [digest_dec(p)[2:] for p in r["inclusionProof"]], root)
    return r

# ---------- the action ----------
T0 = "2026-10-12T14:00:00Z"
NONCE = "u" + b64u(sha(b"example-nonce")[:16])  # 'u' + 128 bits
CORR = "urn:uuid:5b0f6f8e-1f7a-4d1e-9a6b-0c2d5e7f9a31"

AMOUNT = KES(2850, 50, 2)  # KES 2,850.50
assert transaction_amount_valid(AMOUNT)
transaction = {
    "amount": funds_wire(AMOUNT),
    "sender": {"id": "urn:amma:party:7c1e0d2a9b", "homeOperator": TREASURY.id, "jurisdictions": ["KE"]},
    "receiver": {"id": "urn:amma:party:f30b8e61d4", "homeOperator": MOBILE.id, "jurisdictions": ["KE"]},
    "rail": "MOBILE-MONEY", "flowType": "G2P", "sector": "government",
    "memo": "Cash transfer program, cycle 2026-10"
}
references = [
    {"referenceType": "govstack:batchId", "value": "BATCH-2026-10-0042"},
    {"referenceType": "govstack:instructionID", "value": "INST-00000017"},
]
REQUESTED_AT = T0  # the request's requestedAt, bound by actionHash
# Request-level fields that methods can read (input source "request"); bound by actionHash.
REQUEST_FIELDS = {"mode": "human-present", "initiation": "batch", "approval": "dual-control",
                  "initiator": {"id": "urn:amma:actor:ke-moh-officer-0031", "actorType": "person", "role": "approver",
                                "actingFor": transaction["sender"]["id"]}}
action_hash_input = {"nonce": NONCE, "requestedAt": REQUESTED_AT, **REQUEST_FIELDS, "transactionDescriptor": transaction}
ACTION_HASH = D(jcs(action_hash_input))

# ---------- the network configuration: trust lists, datasets and jurisdiction groups ----------
trust = sorted(o.id for o in ALL)
# A dataset: the program's current cap, published by the treasury for one cycle. It has no default:
# an obligation that reads it is NOT_MET (reference-data-missing) if the configuration does not name it.
dataset_caps = {"@context": CTX, "type": "Dataset", "datasetKey": "ke-g2p-program-cap",
                "publisher": "urn:amma:authority:ke-national-treasury",
                "asOf": "2026-10-01T00:00:00Z", "validUntil": "2026-10-31T23:59:59Z",
                "valueType": "Funds", "value": funds_wire(KES(3000))}
DATASETS = [dataset_caps]
DATASET_REFS = [{"datasetKey": ds["datasetKey"], "digest": D(jcs(ds)),
                 "datasetUri": "https://treasury.example/amma/datasets/" + ds["datasetKey"] + "/2026-10.json"} for ds in DATASETS]
# A jurisdiction group defined by this network (an example list of East African Community members).
JURISDICTION_GROUPS = [{"name": "eac", "members": sorted(["BI", "CD", "KE", "RW", "SO", "SS", "TZ", "UG"])}]
GROUPS = {g["name"]: set(g["members"]) for g in JURISDICTION_GROUPS}
config_core = {"configurationVersion": 12, "effectiveFrom": "2026-10-12T06:00:00Z", "trustList": trust, "denyList": [], "datasets": DATASET_REFS,
               "jurisdictionGroups": JURISDICTION_GROUPS}
CONFIG_DIGEST = D(jcs(config_core))
network_config = msg_sign({**config_core, "issuedAt": "2026-10-12T00:00:00Z", "configurationDigest": CONFIG_DIGEST},
                          TREASURY, "2026-10-12T00:00:00Z")

def amma_in_group(j, group):
    if group not in GROUPS: raise FundsError("undefined jurisdiction group")
    return amma_country(j) in GROUPS[group]

# ---------- obligation definitions: CEL methods under the AMMA CEL profile ----------
METHOD_ELIGIBILITY = 'Result{verdict: eligibility == "eligible" ? "MET" : "NOT_MET"}\n'
METHOD_AMOUNT_CAP = """!amma.sameCode(payment, cap)
  ? Result{
      verdict: "NOT_MET",
      caveats: [Caveat{code: "fail:currency-not-allowed", parameters: {"allowedCode": cap.code, "code": payment.code}}]
    }
  : amma.gt(payment, cap)
    ? Result{
        verdict: "NOT_MET",
        caveats: [Caveat{code: "fail:exceeds-program-cap", parameters: {"capAmount": amma.decimal(cap), "code": cap.code}}]
      }
    : cel.bind(threshold, amma.mulRatio(cap, 9, 10, "DOWN"),
        Result{
          verdict: "MET",
          caveats: amma.gt(payment, threshold)
            ? [Caveat{
                code: "info:approaching-program-cap",
                message: "Within 10% of the program cap.\u2028Check the amount before the next cycle.",
                parameters: {"capAmount": amma.decimal(cap), "code": cap.code, "thresholdPercent": "90"}
              }]
            : []
        })
"""
METHOD_DUPLICATE = 'Result{verdict: paymentsThisCycle == 0 ? "MET" : "NOT_MET"}\n'
APPLIES_AMOUNT_CAP = 'transaction.flowType == "G2P" && "KE" in transaction.receiver.jurisdictions'

# Python oracles: the same rules, written independently of CEL.
def oracle_eligibility(inp):
    return {"verdict": "MET" if inp["eligibility"] == "eligible" else "NOT_MET"}

def oracle_amount_cap(inp):
    p, cap = inp["payment"], inp["cap"]
    if not amma_same_code(p, cap):
        return {"verdict": "NOT_MET", "caveats": [{"code": "fail:currency-not-allowed",
                                                   "parameters": {"allowedCode": cap["code"], "code": p["code"]}}]}
    if amma_gt(p, cap):
        return {"verdict": "NOT_MET", "caveats": [{"code": "fail:exceeds-program-cap",
                                                   "parameters": {"capAmount": amma_decimal(cap), "code": cap["code"]}}]}
    out = {"verdict": "MET"}
    if amma_gt(p, amma_mul_ratio(cap, 9, 10, "DOWN")):
        # The message holds U+2028 LINE SEPARATOR, which RFC 8785 writes literally (encoding/json escapes it).
        out["caveats"] = [{"code": "info:approaching-program-cap",
                           "message": "Within 10% of the program cap.\u2028Check the amount before the next cycle.",
                           "parameters": {"capAmount": amma_decimal(cap), "code": cap["code"], "thresholdPercent": "90"}}]
    return out

def oracle_duplicate(inp):
    return {"verdict": "MET" if inp["paymentsThisCycle"] == 0 else "NOT_MET"}

def ts_str(t):
    """The string CEL's string(timestamp) produces, for whole-second UTC times."""
    assert t.microsecond == 0
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")

def oracle_proof_of_life(inp):
    v, as_of, req = inp["lifeStatus"], inp["lifeStatusAsOf"], inp["requestedAt"]
    if v not in ("verified", "not-verified"):
        return {"verdict": "NOT_MET", "caveats": [{"code": "fail:proof-of-life-unavailable", "parameters": {"value": v}}]}
    if as_of + datetime.timedelta(days=90) < req:
        return {"verdict": "NOT_MET", "caveats": [{"code": "fail:proof-of-life-stale",
                                                   "parameters": {"asOf": ts_str(as_of), "maxAgeDays": "90"}}]}
    if v == "not-verified":
        return {"verdict": "NOT_MET", "caveats": [{"code": "fail:proof-of-life-not-verified"}]}
    return {"verdict": "MET", "caveats": [{"code": "info:proof-of-life-checked", "parameters": {"asOf": ts_str(as_of)}}]}

def oracle_applies_amount_cap(tx):
    return tx.get("flowType") == "G2P" and "KE" in tx.get("receiver", {}).get("jurisdictions", [])

def oracle_applies_proof_of_life(tx):
    return tx.get("flowType") == "G2P" and any(amma_in_group(j, "eac") for j in tx.get("receiver", {}).get("jurisdictions", []))

METHOD_SOURCES = {}
def definition(oid, otype, label, authority, auth_by, juris, inputs, method_text, applies_when=None, caveat_codes=None,
               provenance=None):
    md = D(method_text.encode("utf-8"))
    METHOD_SOURCES[md] = method_text
    d = {"@context": CTX, "id": oid, "type": "ObligationDefinition", "obligationType": otype, "version": "2026-09-01",
         "label": label, "authority": authority, "authorizedBy": auth_by, "authorizedAt": "2026-09-01T00:00:00Z",
         "inputs": inputs, "method": {"methodDigest": md,
                                      "methodUri": oid.replace("/obligations/", "/methods/") + ".cel"}}
    if juris: d["jurisdiction"] = juris
    if applies_when: d["appliesWhen"] = applies_when
    if caveat_codes: d["caveatCodes"] = sorted(caveat_codes, key=lambda c: c["code"])
    for k in ("sourceProvisions", "interpretation", "reviews"):
        if provenance and k in provenance: d[k] = provenance[k]
    return d

# ---------- provenance: source provisions, interpretations and reviews ----------
# Which provenance members each authority requires (the schema enforces this with if/then).
PROVENANCE_REQUIRED = {"law": ("sourceProvisions", "interpretation", "reviews"),
                       "regulation": ("sourceProvisions", "interpretation", "reviews"),
                       "budget": ("sourceProvisions",), "policy": ("sourceProvisions",), "contract": ("sourceProvisions",),
                       "mandate": (), "personal-rule": ()}
INTERPRETATIONS = {}   # digest -> the interpretation document's bytes, as the registry publishes them
REVIEW_RECORDS = []    # what the registry retains: the salt and the record behind each reviewRecordDigest

def interpretation(uri, text, note=None):
    b = text.encode("utf-8")
    INTERPRETATIONS[D(b)] = b
    out = {"digest": D(b), "uri": uri}
    if note: out["note"] = note
    return out

def review(definition_id, reviewed_by, reviewed_at, record=None):
    """A review by an office. The natural person who carried it out is named only in the record, which the
    registry retains; the definition carries a salted commitment to it, H(salt || record)."""
    r = {"reviewedBy": reviewed_by, "reviewedAt": reviewed_at}
    if record is not None:
        salt = sha(f"review-salt|{definition_id}|{reviewed_by}|{reviewed_at}".encode())[:16]
        rb = jcs(record)
        r["reviewRecordDigest"] = commitment(salt, rb)
        REVIEW_RECORDS.append({"definitionId": definition_id, "reviewedBy": reviewed_by, "salt": b64u(salt),
                               "recordMediaType": "application/json", "record": b64u(rb)})
    return r

def provenance_leaf(d):
    """The provenance leaf content: the definition's provenance members, exactly as published."""
    c = {"definitionId": d["id"], "authority": d["authority"], "authorizedBy": d["authorizedBy"], "version": d["version"]}
    for k in ("authorizedAt", "sourceProvisions", "interpretation", "reviews"):
        if k in d: c[k] = d[k]
    return c

PUBLIC = lambda code: {"code": code, "disclosureClass": "public"}
CONFIDENTIAL = lambda code: {"code": code}  # confidential is the default

# Provenance for each definition. Citations here are illustrative, except FATF Recommendation 16, which is real.
ID_ELIG = "https://registry.example/amma/obligations/ke-g2p-eligibility/2026-09-01"
ID_FX = "https://registry.example/amma/obligations/usd-equivalent-threshold/2026-09-01"
PROV_ELIG = {
    "sourceProvisions": [{"citation": "Cash transfer program regulations, beneficiary eligibility and enrollment (illustrative)",
                          "uri": "https://registry.example/amma/provisions/ke-social-protection/eligibility"}],
    "interpretation": interpretation("https://registry.example/amma/interpretations/ke-g2p-eligibility/2026-09-01.md",
        "A beneficiary is eligible for a cycle when enrolled in the program and not suspended at the start of the cycle. "
        "The beneficiary's home operator attests this as the party-data value \"eligible\".\n",
        note="Eligible means enrolled and not suspended at the start of the cycle, as attested by the beneficiary's home operator."),
    "reviews": [review(ID_ELIG, "urn:amma:authority:ke-social-protection:legal-office", "2026-08-28T09:00:00Z",
                       {"reviewer": "Example Reviewing Officer", "role": "legal officer", "decision": "approved",
                        "reviewedAt": "2026-08-28T09:00:00Z"})]}
PROV_CAP = {"sourceProvisions": [{"citation": "Program budget warrant for cycle 2026-10, per-transfer cap (illustrative)",
                                  "uri": "https://treasury.example/amma/provisions/ke-g2p-budget-warrant-2026-10"}]}
PROV_OPS = lambda section: {"sourceProvisions": [{"citation": f"Program operations manual, {section} (illustrative)",
                                                  "uri": "https://registry.example/amma/provisions/program-operations-manual"}]}
PROV_TEST = {"sourceProvisions": [{"citation": "Test only: no provision"}]}
PROV_FX = {
    "sourceProvisions": [{"citation": "FATF Recommendation 16 and its Interpretive Note, as revised in June 2025: information "
                                      "accompanying cross-border transfers above USD/EUR 1,000",
                          "uri": "https://www.fatf-gafi.org/en/publications/Fatfrecommendations/Fatf-recommendations.html"}],
    "interpretation": interpretation("https://registry.example/amma/interpretations/usd-equivalent-threshold/2026-09-01.md",
        "The threshold is tested on the USD equivalent of the transfer at the rate the sender's home operator applies, "
        "rounded down to the cent, so that a transfer is above the threshold only if its equivalent is strictly above USD 1,000.00.\n",
        note="USD equivalent at the sender's applied rate, rounded down; strictly above USD 1,000.00."),
    "reviews": [review(ID_FX, "urn:amma:authority:example-fiu:policy-office", "2026-08-30T12:00:00Z",
                       {"reviewer": "Example Policy Analyst", "role": "policy analyst", "decision": "approved",
                        "reviewedAt": "2026-08-30T12:00:00Z"}),
                review(ID_FX, "urn:amma:authority:example-fiu:legal-office", "2026-08-31T12:00:00Z")]}

DEF_ELIG = definition(ID_ELIG,
           "https://registry.example/amma/types/beneficiary-eligibility",
           "Beneficiary is enrolled and eligible for the program cycle", "regulation",
           "urn:amma:authority:ke-social-protection", "KE",
           [{"inputName": "eligibility", "source": "party-data", "party": "receiver", "key": "eligibility",
             "valueType": "string", "reusable": True}],
           METHOD_ELIGIBILITY, provenance=PROV_ELIG)
DEF_CAP = definition("https://registry.example/amma/obligations/ke-g2p-amount-cap/2026-09-01",
           "https://registry.example/amma/types/program-amount-cap",
           "Transfer does not exceed the program cap for the cycle", "budget",
           "urn:amma:authority:ke-national-treasury", "KE",
           [{"inputName": "payment", "source": "transaction", "key": "amount", "valueType": "Funds"},
            {"inputName": "cap", "source": "dataset", "key": "ke-g2p-program-cap", "valueType": "Funds"}],
           METHOD_AMOUNT_CAP, APPLIES_AMOUNT_CAP,
           [PUBLIC("info:approaching-program-cap"), PUBLIC("fail:currency-not-allowed"), PUBLIC("fail:exceeds-program-cap")],
           provenance=PROV_CAP)
DEF_DUP = definition("https://registry.example/amma/obligations/duplicate-payment/2026-09-01",
           "https://registry.example/amma/types/duplicate-payment-check",
           "No other payment to this beneficiary in this program cycle, across all of the beneficiary's accounts with its home operator", "policy",
           "urn:amma:authority:program-office", None,
           [{"inputName": "paymentsThisCycle", "source": "party-data", "party": "receiver", "key": "payments-this-cycle",
             "valueType": "int", "aggregation": "customer"}],
           METHOD_DUPLICATE, provenance=PROV_OPS("duplicate payments"))
# Party-data evidence: the beneficiary's proof of life, a periodic check by an outside verification
# service that a recipient of a recurring social transfer is alive. The beneficiary's home operator obtains
# the result before evaluation and attests it in a reusable attestation, with a salted commitment to the
# service's raw response; the method checks its freshness against the request's requestedAt.
# Its caveats are confidential (the default): a failure shows publicly only as fail:unspecified.
METHOD_PROOF_OF_LIFE = """lifeStatus != "verified" && lifeStatus != "not-verified"
  ? Result{verdict: "NOT_MET", caveats: [Caveat{code: "fail:proof-of-life-unavailable", parameters: {"value": lifeStatus}}]}
  : lifeStatusAsOf + duration("2160h") < requestedAt
    ? Result{
        verdict: "NOT_MET",
        caveats: [Caveat{code: "fail:proof-of-life-stale", parameters: {"asOf": string(lifeStatusAsOf), "maxAgeDays": "90"}}]
      }
    : lifeStatus == "not-verified"
      ? Result{verdict: "NOT_MET", caveats: [Caveat{code: "fail:proof-of-life-not-verified"}]}
      : Result{verdict: "MET", caveats: [Caveat{code: "info:proof-of-life-checked", parameters: {"asOf": string(lifeStatusAsOf)}}]}
"""
APPLIES_PROOF_OF_LIFE = 'transaction.flowType == "G2P" && transaction.receiver.jurisdictions.exists(j, amma.inGroup(j, "eac"))'
DEF_LIFE = definition("https://registry.example/amma/obligations/beneficiary-proof-of-life/2026-09-01",
           "https://registry.example/amma/types/beneficiary-proof-of-life-check",
           "The beneficiary's proof of life was verified within the last 90 days", "policy",
           "urn:amma:authority:program-office", None,
           [{"inputName": "lifeStatus", "source": "party-data", "party": "receiver", "key": "proof-of-life",
             "valueType": "string", "reusable": True},
            {"inputName": "lifeStatusAsOf", "source": "party-data", "party": "receiver", "key": "proof-of-life",
             "field": "asOf", "valueType": "timestamp", "reusable": True},
            {"inputName": "requestedAt", "source": "request", "key": "requestedAt", "valueType": "timestamp"}],
           METHOD_PROOF_OF_LIFE, APPLIES_PROOF_OF_LIFE,
           [CONFIDENTIAL("fail:proof-of-life-not-verified"), CONFIDENTIAL("fail:proof-of-life-stale"),
            CONFIDENTIAL("fail:proof-of-life-unavailable"), CONFIDENTIAL("info:proof-of-life-checked")],
           provenance=PROV_OPS("beneficiary controls, proof of life before each recurring social transfer"))
DEFS = [DEF_ELIG, DEF_CAP, DEF_DUP, DEF_LIFE]

# Definitions used only by vectors.
METHOD_UNDECLARED = ('Result{verdict: amma.gt(payment, amma.funds("100", "KES")) ? "NOT_MET" : "MET", '
                     'caveats: [Caveat{code: "info:undeclared-note"}]}\n')
DEF_UNDECLARED = definition("https://registry.example/amma/obligations/undeclared-caveat/2026-09-01",
           "https://registry.example/amma/types/undeclared-caveat-test",
           "Test only: emits a caveat code it does not declare", "policy",
           "urn:amma:authority:test", None,
           [{"inputName": "payment", "source": "transaction", "key": "amount", "valueType": "Funds"}],
           METHOD_UNDECLARED, None, [PUBLIC("info:declared-note")], provenance=PROV_TEST)
METHOD_PREFIX = ('amma.gt(payment, amma.funds("100", "KES"))\n'
                 '  ? Result{verdict: "NOT_MET", caveats: [Caveat{code: "review:large-payment"}]}\n'
                 '  : Result{verdict: "MET", caveats: [Caveat{code: "fail:small-payment"}]}\n')
DEF_PREFIX = definition("https://registry.example/amma/obligations/prefix-verdict/2026-09-01",
           "https://registry.example/amma/types/prefix-verdict-test",
           "Test only: emits caveat codes whose prefix does not allow the verdict", "policy",
           "urn:amma:authority:test", None,
           [{"inputName": "payment", "source": "transaction", "key": "amount", "valueType": "Funds"}],
           METHOD_PREFIX, None, [PUBLIC("fail:small-payment"), PUBLIC("review:large-payment")], provenance=PROV_TEST)
# Dual control: reads request-level fields, bound by actionHash.
METHOD_DUAL = """approval == "dual-control" && initiator.actorType == "person"
  ? Result{verdict: "MET"}
  : Result{verdict: "NOT_MET", caveats: [Caveat{code: "fail:dual-control-required", parameters: {"approval": approval}}]}
"""
DEF_DUAL = definition("https://registry.example/amma/obligations/dual-control/2026-09-01",
           "https://registry.example/amma/types/dual-control-approval",
           "Disbursements are approved under dual control and initiated by a person", "policy",
           "urn:amma:authority:program-office", None,
           [{"inputName": "approval", "source": "request", "key": "approval", "valueType": "string"},
            {"inputName": "initiator", "source": "request", "key": "initiator", "valueType": "Actor"}],
           METHOD_DUAL, None, [PUBLIC("fail:dual-control-required")], provenance=PROV_OPS("dual control"))
# Currency conversion with the rate the sender's home operator applies, read as party data, so the rate
# is recorded in this obligation's evidence and every operator uses the same one.
METHOD_FX = """cel.bind(usd, amma.convert(payment, rate, "DOWN"),
  amma.gt(usd, amma.funds("1000", "USD"))
    ? Result{verdict: "MET", caveats: [Caveat{code: "duty:full-originator-information", parameters: {"usdEquivalent": amma.decimal(usd)}}]}
    : Result{verdict: "MET"})
"""
DEF_FX = definition(ID_FX,
           "https://registry.example/amma/types/usd-equivalent-threshold",
           "Transfers above the equivalent of USD 1,000 carry full originator information", "regulation",
           "urn:amma:authority:example-fiu", None,
           [{"inputName": "payment", "source": "transaction", "key": "amount", "valueType": "Funds"},
            {"inputName": "rate", "source": "party-data", "party": "sender", "key": "fx-rate-applied", "valueType": "Rate"}],
           METHOD_FX, None, [PUBLIC("duty:full-originator-information")], provenance=PROV_FX)
# A personal rule against typing mistakes: the payer's own guard against an extra zero. Its authority is
# personal-rule, so it needs no source provision, and authorizedBy is the payer's own opaque party identifier.
# The usual amount is attested by the payer's home operator from the payer's history.
METHOD_TYPO = """!amma.sameCode(payment, usual)
  ? Result{verdict: "MET", caveats: [Caveat{code: "review:unusual-currency", parameters: {"code": payment.code, "usualCode": usual.code}}]}
  : amma.gt(payment, amma.mulRatio(usual, 100, 1, "DOWN"))
    ? Result{
        verdict: "NOT_MET",
        caveats: [Caveat{code: "fail:over-100x-usual", parameters: {"amount": amma.decimal(payment), "usual": amma.decimal(usual)}}]
      }
    : amma.gt(payment, amma.mulRatio(usual, 10, 1, "DOWN"))
      ? Result{verdict: "MET", caveats: [Caveat{code: "review:over-10x-usual", parameters: {"amount": amma.decimal(payment), "usual": amma.decimal(usual)}}]}
      : Result{verdict: "MET"}
"""
DEF_TYPO = definition("https://registry.example/amma/obligations/personal-typo-guard/2026-09-01",
           "https://registry.example/amma/types/personal-typo-guard",
           "Flag a payment above 10 times my usual amount, and refuse one above 100 times", "personal-rule",
           "urn:amma:party:2d9f41c7e8", None,
           [{"inputName": "payment", "source": "transaction", "key": "amount", "valueType": "Funds"},
            {"inputName": "usual", "source": "party-data", "party": "sender", "key": "usual-payment-amount",
             "valueType": "Funds", "reusable": True}],
           METHOD_TYPO, None, [PUBLIC("fail:over-100x-usual"), PUBLIC("review:over-10x-usual"), PUBLIC("review:unusual-currency")])
VECTOR_DEFS = [DEF_UNDECLARED, DEF_PREFIX, DEF_DUAL, DEF_FX, DEF_TYPO]

def oracle_typo(inp):
    p, u = inp["payment"], inp["usual"]
    if not amma_same_code(p, u):
        return {"verdict": "MET", "caveats": [{"code": "review:unusual-currency", "parameters": {"code": p["code"], "usualCode": u["code"]}}]}
    params = lambda: {"amount": amma_decimal(p), "usual": amma_decimal(u)}
    if amma_gt(p, amma_mul_ratio(u, 100, 1, "DOWN")):
        return {"verdict": "NOT_MET", "caveats": [{"code": "fail:over-100x-usual", "parameters": params()}]}
    if amma_gt(p, amma_mul_ratio(u, 10, 1, "DOWN")):
        return {"verdict": "MET", "caveats": [{"code": "review:over-10x-usual", "parameters": params()}]}
    return {"verdict": "MET"}

def oracle_dual(inp):
    if inp["approval"] == "dual-control" and inp["initiator"].get("actorType") == "person": return {"verdict": "MET"}
    return {"verdict": "NOT_MET", "caveats": [{"code": "fail:dual-control-required", "parameters": {"approval": inp["approval"]}}]}

def oracle_fx(inp):
    usd = amma_convert(inp["payment"], inp["rate"], "DOWN")
    if amma_gt(usd, amma_funds("1000", "USD")):
        return {"verdict": "MET", "caveats": [{"code": "duty:full-originator-information", "parameters": {"usdEquivalent": amma_decimal(usd)}}]}
    return {"verdict": "MET"}

ORACLES = {DEF_ELIG["id"]: oracle_eligibility, DEF_CAP["id"]: oracle_amount_cap, DEF_DUP["id"]: oracle_duplicate,
           DEF_LIFE["id"]: oracle_proof_of_life, DEF_DUAL["id"]: oracle_dual, DEF_FX["id"]: oracle_fx, DEF_TYPO["id"]: oracle_typo,
           DEF_UNDECLARED["id"]: lambda inp: {"verdict": "NOT_MET" if amma_gt(inp["payment"], KES(100)) else "MET",
                                              "caveats": [{"code": "info:undeclared-note"}]},
           DEF_PREFIX["id"]: lambda inp: ({"verdict": "NOT_MET", "caveats": [{"code": "review:large-payment"}]}
                                          if amma_gt(inp["payment"], KES(100)) else
                                          {"verdict": "MET", "caveats": [{"code": "fail:small-payment"}]})}
def def_digest(d): return D(jcs(d))

# ---------- caveat rules: prefixes, declarations and disclosure ----------
PREFIX_VERDICTS = {"fail": {"NOT_MET"}, "review": {"MET"}, "duty": {"MET", "NOT_MET"}, "info": {"MET", "NOT_MET"}}
WITHHELD_CLASSES = ("restricted", "confidential", "internal")

def method_error(d, result):
    """True if the method result breaks a caveat rule: undeclared code, or a prefix that does not allow the verdict.
    That is a method-error with errorKind result-invalid."""
    declared = {c["code"] for c in d.get("caveatCodes", [])}
    for c in result.get("caveats", []):
        if c["code"] not in declared: return True
        if result["verdict"] not in PREFIX_VERDICTS[c["code"].split(":", 1)[0]]: return True
    return False

def split_caveats(d, otype, result):
    """Public caveats (as recorded in the artifact) and withheld caveats by class, per the definition's declarations."""
    decl = {c["code"]: c for c in d.get("caveatCodes", [])}
    public, withheld = [], {k: [] for k in WITHHELD_CLASSES}
    for c in result.get("caveats", []):
        rec = {"obligationType": otype, **c}
        cls = decl[c["code"]].get("disclosureClass", "confidential")
        if cls == "public":
            public.append(rec)
        else:
            entry = {"caveat": rec}
            if cls == "restricted": entry["recipients"] = decl[c["code"]]["recipients"]
            withheld[cls].append(entry)
    if result["verdict"] == "NOT_MET" and not any(c["code"].startswith("fail:") for c in public):
        public.append({"obligationType": otype, "code": "fail:unspecified"})
    return public, withheld

# ---------- party data from the beneficiary's home operator ----------
history_sth = msg_sign({"treeSize": 88412, "logRootHash": D(b"mobile-money-history-root"), "timestamp": "2026-10-12T13:59:58Z"}, MOBILE, "2026-10-12T13:59:58Z")
history_sth_early = msg_sign({"treeSize": 88377, "logRootHash": D(b"mobile-money-history-root-early"), "timestamp": "2026-10-12T13:58:30Z"}, MOBILE, "2026-10-12T13:58:30Z")
# The raw proof-of-life response from the verification service. It never enters an attestation or
# evidence node: the attestation carries a salted commitment to it, and the home operator retains it.
# The salt matters: a response this short has few possible values and could otherwise be guessed.
LIFE_RAW = b'{"lifeStatus":"verified","verifiedAt":"2026-09-22T09:15:00Z"}'
LIFE_SALT = sha(b"example-proof-of-life-salt")[:16]
LIFE_EVIDENCE_DIGEST = commitment(LIFE_SALT, LIFE_RAW)
# Reusable: no actionHash, so any action of this party whose requestedAt lies in [validFrom, validUntil] may use it.
party_data_reusable = di_sign({
    "@context": CTX, "id": "urn:uuid:8b4d2f10-7c3e-4a5b-9d6e-1f2a3b4c5d6e",
    "type": ["VerifiableCredential", "PartyDataAttestation"], "issuer": MOBILE.id,
    "validFrom": "2026-10-12T13:58:31Z", "validUntil": "2026-10-12T14:30:00Z",
    "credentialSubject": {"id": transaction["receiver"]["id"],
        "partyData": [{"key": "eligibility", "valueType": "string", "value": "eligible", "asOf": "2026-10-01T00:00:00Z"},
                      {"key": "proof-of-life", "valueType": "string", "value": "verified", "asOf": "2026-09-22T09:15:00Z",
                       "evidenceDigest": LIFE_EVIDENCE_DIGEST, "evidenceSource": "example:proof-of-life"}],
        "historyTreeHead": history_sth_early}}, MOBILE, "2026-10-12T13:58:31Z")
# Action-bound: a value computed for this action, across every identifier the home operator holds for the customer.
party_data = di_sign({
    "@context": CTX, "id": "urn:uuid:3e9a1c55-6a0f-4c4f-8b0e-2f6d1a7c9e10",
    "type": ["VerifiableCredential", "PartyDataAttestation"], "issuer": MOBILE.id,
    "validFrom": "2026-10-12T13:59:59Z", "validUntil": "2026-10-12T14:15:00Z",
    "credentialSubject": {"id": transaction["receiver"]["id"], "actionHash": ACTION_HASH,
        "partyData": [{"key": "payments-this-cycle", "valueType": "int", "value": "0", "aggregation": "customer"}],
        "historyTreeHead": history_sth}}, MOBILE, "2026-10-12T13:59:59Z")
PARTY_DATA_ATTESTATIONS = [party_data, party_data_reusable]
party_data_evidence = [{"attestationId": party_data_reusable["id"], "key": "proof-of-life", "salt": b64u(LIFE_SALT),
                        "evidenceMediaType": "application/json", "evidence": b64u(LIFE_RAW)}]
assert commitment(base64.urlsafe_b64decode(party_data_evidence[0]["salt"] + "=="),
                  base64.urlsafe_b64decode(party_data_evidence[0]["evidence"] + "==")) == LIFE_EVIDENCE_DIGEST

# ---------- bind inputs and evaluate (Python oracle) ----------
def check_sizes(w):
    """size-range for a list of more than MAX_LIST_ITEMS items or a string of more than MAX_STRING_BYTES UTF-8
    bytes, at any depth. Checked after the value's form."""
    if isinstance(w, list):
        if len(w) > MAX_LIST_ITEMS: raise FundsError("size-range", "list longer than 10,000 items")
        for x in w: check_sizes(x)
    elif isinstance(w, dict):
        for x in w.values(): check_sizes(x)
    elif isinstance(w, str) and len(w.encode("utf-8")) > MAX_STRING_BYTES:
        raise FundsError("size-range", "string longer than 65,536 bytes")

def from_wire(value_type, w):
    """Bind a value from its canonical JSON form. Not in that form: InputInvalid (input-invalid). In that form
    but beyond a structural limit: FundsError with a limit kind (limit-exceeded)."""
    v = from_wire_form(value_type, w)
    check_sizes(w)
    return v

def from_wire_form(value_type, w):
    if value_type == "Funds": return funds_from_wire(w)
    if value_type == "Rate": return rate_from_wire(w)
    if value_type == "Actor":
        if not (isinstance(w, dict) and {"id", "actorType"} <= set(w) <= {"id", "actorType", "role", "actingFor"}
                and w["actorType"] in ("person", "agent", "system")): raise InputInvalid("not an Actor")
        return w
    if value_type == "int":
        if not (isinstance(w, str) and re.fullmatch(r"0|-?[1-9][0-9]*", w)): raise InputInvalid("int must be a decimal JSON string")
        if not INT64_MIN <= int(w) <= INT64_MAX: raise FundsError("int-range", "int outside int64")
        return int(w)
    if value_type == "string":
        if not isinstance(w, str): raise InputInvalid("not a string")
        return w
    if value_type == "timestamp":
        if not (isinstance(w, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{3}|\.[0-9]{6}|\.[0-9]{9})?Z", w)):
            raise InputInvalid("timestamp must be RFC 3339 in UTC with Z")
        return datetime.datetime.fromisoformat(w.replace("Z", "+00:00"))
    raise ValueError(value_type)

def party_data_item(i):
    """The one party data item a party-data input binds, applying the party, reusable, validity and aggregation rules."""
    party = transaction[i["party"]]
    found = []
    for a in PARTY_DATA_ATTESTATIONS:
        cs = a["credentialSubject"]
        if a["issuer"] != party["homeOperator"] or cs["id"] != party["id"]: continue
        bound = cs.get("actionHash")
        if bound is not None and bound != ACTION_HASH: continue
        if bound is None and not i.get("reusable", False): continue
        assert a["validFrom"] <= REQUESTED_AT <= a["validUntil"], "attestation not valid at requestedAt"
        found += [item for item in cs["partyData"] if item["key"] == i["key"]]
    assert len(found) == 1, ("exactly one item per key", i)
    if i.get("aggregation") == "customer": assert found[0].get("aggregation") == "customer"
    return found[0]

def dataset_for(key):
    ref = next(r for r in DATASET_REFS if r["datasetKey"] == key)
    ds = next(x for x in DATASETS if D(jcs(x)) == ref["digest"])
    assert ds["asOf"] <= REQUESTED_AT <= ds["validUntil"], "dataset not valid at requestedAt"
    return ds

def bind(d):
    out = {}
    for i in d["inputs"]:
        if i["source"] == "transaction" and i["key"] == "amount":
            out[i["inputName"]] = funds_from_wire(transaction["amount"])
        elif i["source"] == "request":
            out[i["inputName"]] = from_wire(i["valueType"], REQUESTED_AT if i["key"] == "requestedAt" else REQUEST_FIELDS[i["key"]])
        elif i["source"] == "dataset":
            ds = dataset_for(i["key"])
            assert ds["valueType"] == i["valueType"]
            out[i["inputName"]] = from_wire(i["valueType"], ds["value"])
        elif i["source"] == "party-data":
            item = party_data_item(i)
            if i.get("field", "value") == "asOf":
                out[i["inputName"]] = from_wire("timestamp", item["asOf"])
            else:
                assert item["valueType"] == i["valueType"]
                out[i["inputName"]] = from_wire(i["valueType"], item["value"])
        else:
            raise ValueError(i)
    return out

# obligationsEvaluated is ordered by obligationType, then definitionDigest (code point order)
DEFS_SORTED = sorted(DEFS, key=lambda d: (d["obligationType"], def_digest(d)))
assert oracle_applies_amount_cap(transaction)
assert oracle_applies_proof_of_life(transaction)

# ---------- evidence tree ----------
def leaf_hash(leaf_type, content): return D(b"\x00" + jcs({"leafType": leaf_type, "content": content}))
def node_hash(node_type, label, children):
    return D(b"\x01" + jcs({"nodeType": node_type, "label": label, "childHashes": sorted(children, key=digest_dec)}))

def withheld_salt(op, otype, cls, tag=""):
    # Every operator draws a fresh 16-byte salt per withheld-caveats leaf. These examples derive it from fixed
    # values so the output is reproducible.
    return b64u(sha(f"withheld-salt|{op.id}|{otype}|{cls}|{tag}".encode())[:16])

def obligation_subtree(op, d, verdict, public, withheld, add_leaf, add_node, tag="", reason=None, error_kind=None):
    """The obligation node: evaluation leaf, provenance leaf and one withheld-caveats leaf per non-public class."""
    content = {"obligationType": d["obligationType"], "definitionDigest": def_digest(d),
               "methodDigest": d["method"]["methodDigest"], "obligationVerdict": verdict}
    if public: content["caveats"] = public
    if verdict == "NOT_MET": content["reasonCodes"] = ["obligation-not-met"]
    if verdict == "UNDETERMINED": content["reasonCodes"] = [reason]
    if error_kind: content["errorKind"] = error_kind
    kids = [add_leaf("obligation-evaluation", content, "public"),
            add_leaf("provenance", provenance_leaf(d), "public")]
    for cls in WITHHELD_CLASSES:
        kids.append(add_leaf("withheld-caveats", {"disclosureClass": cls, "salt": withheld_salt(op, d["obligationType"], cls, tag),
                                                  "caveats": withheld[cls]}, cls))
    return add_node("obligation", d["obligationType"], kids), content

def evaluate_all():
    """The obligation results, identical for every operator."""
    out = []
    for d in DEFS_SORTED:
        res = ORACLES[d["id"]](bind(d))
        assert not method_error(d, res), d["id"]
        public, withheld = split_caveats(d, d["obligationType"], res)
        verdict = "NOT_MET" if res["verdict"] == "NOT_MET" else ("MET_WITH_CAVEATS" if public else "MET")
        out.append((d, verdict, public, withheld))
    return out
RESULTS = evaluate_all()
# The proof-of-life obligation is MET with a confidential caveat only, so its public verdict is MET.
assert next(v for d, v, p, w in RESULTS if d is DEF_LIFE) == "MET"
assert next(w for d, v, p, w in RESULTS if d is DEF_LIFE)["confidential"]

def build_tree(op):
    nodes = []
    def add_leaf(leaf_type, content, disclosure):
        h = leaf_hash(leaf_type, content)
        nodes.append({"nodeHash": h, "leafType": leaf_type, "content": content, "disclosureClass": disclosure})
        return h
    def add_node(node_type, label, children):
        ch = sorted(children, key=digest_dec)
        h = node_hash(node_type, label, ch)
        nodes.append({"nodeHash": h, "nodeType": node_type, "label": label, "childHashes": ch})
        return h
    in_tx = add_leaf("transaction-input", {"actionHash": ACTION_HASH, "requestedAt": REQUESTED_AT, **REQUEST_FIELDS,
                                           "transactionDescriptor": transaction}, "public")
    in_codes = [add_leaf("code-list-input", ref, "public") for ref in DEFAULT_CODE_LISTS]
    in_pds = [add_leaf("party-data-input", {"attestationId": a["id"], "attestationDigest": D(jcs(a)), "issuer": a["issuer"]}, "restricted")
              for a in PARTY_DATA_ATTESTATIONS]
    in_ref = add_leaf("reference-input", {"references": references}, "public")
    in_ds = [add_leaf("dataset-input", {"datasetKey": r["datasetKey"], "digest": r["digest"]}, "public") for r in DATASET_REFS]
    in_grp = [add_leaf("jurisdiction-group-input", g, "public") for g in JURISDICTION_GROUPS]
    inputs = add_node("inputs-branch", "inputs-branch", [in_tx, *in_codes, *in_pds, in_ref, *in_ds, *in_grp])
    ob_nodes = {"KE": [], "general": []}
    evaluations, caveats = [], []
    for d, verdict, public, withheld in RESULTS:
        on, _ = obligation_subtree(op, d, verdict, public, withheld, add_leaf, add_node)
        ob_nodes[d.get("jurisdiction", "general")].append(on)
        e = {"obligationType": d["obligationType"], "obligationVersion": d["version"], "definitionDigest": def_digest(d),
             "obligationVerdict": verdict, "nodeHash": on}
        if "jurisdiction" in d: e["jurisdiction"] = d["jurisdiction"]
        if public: e["caveats"] = public
        if verdict == "NOT_MET": e["reasonCodes"] = ["obligation-not-met"]
        evaluations.append(e)
        caveats += public
    g_ke = add_node("group", "KE", ob_nodes["KE"])
    g_gen = add_node("group", "general", ob_nodes["general"])
    obligations = add_node("obligations-branch", "obligations-branch", [g_ke, g_gen])
    root = add_node("root", "root", [inputs, obligations])
    return {"nodes": nodes, "root": root, "inputs": inputs, "obligations": obligations, "evaluations": evaluations, "caveats": caveats}

DEFAULT_CODE_LISTS = [{"listType": l["listType"], "digest": D(jcs(l))} for l in sorted(CODE_LISTS, key=lambda l: l["listType"])]
TREES = {op.id: build_tree(op) for op in (IND1, IND2, MOBILE, TREASURY)}
nodes = TREES[IND1.id]["nodes"]

def aggregate(verdicts, caveats):
    if "NOT_MET" in verdicts: return "NOT_MET"
    if "UNDETERMINED" in verdicts: return "UNDETERMINED"
    return "MET_WITH_CAVEATS" if caveats else "MET"
VERDICT = aggregate([v for d, v, p, w in RESULTS], [c for d, v, p, w in RESULTS for c in p])
assert VERDICT == "MET_WITH_CAVEATS"

# ---------- decision artifacts ----------
def decision(op, uuid, role, ts):
    t = TREES[op.id]
    return di_sign({
        "@context": CTX, "id": f"urn:uuid:{uuid}", "type": ["VerifiableCredential", "DecisionArtifact"],
        "issuer": op.id, "validFrom": ts, "validUntil": "2026-10-12T14:15:00Z",
        "credentialSchema": {"id": SCHEMA_ID, "type": "JsonSchema"},
        "credentialSubject": {
            "verdict": VERDICT, "caveats": t["caveats"], "actionHash": ACTION_HASH, "rootHash": t["root"], "inputsHash": t["inputs"],
            "obligationsHash": t["obligations"], "nonce": NONCE, "correlationId": CORR, "requestedAt": REQUESTED_AT,
            "evaluationTimestamp": ts, "timeSource": "operator-log", "conformanceLevel": "networked", **REQUEST_FIELDS,
            "operatorRole": role, "presentingOperator": TREASURY.id, "jurisdictions": ["KE"],
            "transactionDescriptor": transaction, "obligationsEvaluated": t["evaluations"], "references": references,
            "configurationDigest": CONFIG_DIGEST}}, op, ts)

da_ind1 = decision(IND1, "9d2c4b6e-0a1f-4e7b-8c3d-1f2e3a4b5c6d", "independent", "2026-10-12T14:00:01Z")
da_ind2 = decision(IND2, "a41f7c2e-5b3d-4a9e-9f10-2b3c4d5e6f70", "independent", "2026-10-12T14:00:01Z")
da_mobile = decision(MOBILE, "c7e8f9a0-1b2c-4d3e-8f4a-5b6c7d8e9f01", "home", "2026-10-12T14:00:01Z")
da_presenting = decision(TREASURY, "e1d2c3b4-a596-4877-8a69-5b4c3d2e1f00", "presenting", "2026-10-12T14:00:01Z")

# All four agree on everything a quorum compares. Their evidence trees differ only in the salts of the
# withheld-caveats leaves, so rootHash, obligationsHash and the obligation nodeHash values differ.
TREE_SPECIFIC = ("operatorRole", "rootHash", "obligationsHash")
def comparable(a):
    s = {k: v for k, v in a["credentialSubject"].items() if k not in TREE_SPECIFIC}
    s["obligationsEvaluated"] = [{k: v for k, v in e.items() if k != "nodeHash"} for e in s["obligationsEvaluated"]]
    return s
for a in (da_ind2, da_mobile, da_presenting):
    assert comparable(a) == comparable(da_ind1)
    assert a["credentialSubject"]["inputsHash"] == da_ind1["credentialSubject"]["inputsHash"]
    assert a["credentialSubject"]["rootHash"] != da_ind1["credentialSubject"]["rootHash"]
all_caveats = da_ind1["credentialSubject"]["caveats"]
evaluations = da_ind1["credentialSubject"]["obligationsEvaluated"]

# ---------- quorum presentation (unsigned by the presenting operator) ----------
quorum = {
    "@context": CTX, "id": "urn:uuid:0f1e2d3c-4b5a-4968-8776-655443322110",
    "type": ["VerifiablePresentation", "QuorumPresentation"], "holder": TREASURY.id,
    "verifiableCredential": [da_ind1, da_ind2, da_mobile],
    "actionHash": ACTION_HASH, "correlationId": CORR, "overallVerdict": VERDICT, "caveats": all_caveats,
    "coverage": [{"obligationType": e["obligationType"], "definitionDigest": e["definitionDigest"],
                  "operators": [IND1.id, IND2.id], "obligationVerdict": e["obligationVerdict"]} for e in evaluations],
    "configurationDigest": CONFIG_DIGEST, "assembledAt": "2026-10-12T14:00:02Z"}

# ---------- messages ----------
request = msg_sign({
    "type": "EvaluationRequest", "requestId": "urn:uuid:11111111-2222-4333-8444-555555555555",
    "correlationId": CORR, "nonce": NONCE, "requestedAt": REQUESTED_AT, **REQUEST_FIELDS,
    "transactionDescriptor": transaction, "references": references, "presentingOperator": TREASURY.id,
    "requesterId": "urn:amma:party:7c1e0d2a9b", "configurationDigest": CONFIG_DIGEST}, TREASURY, T0)

# give IND1 a log with two earlier entries
prior = [jcs({"example": "earlier-entry-1"}), jcs({"example": "earlier-entry-2"})]
rcpt = receipt(IND1, da_ind1, prior, "2026-10-12T14:00:01Z")
response = msg_sign({"type": "EvaluationResponse", "requestId": request["requestId"], "decisionArtifact": da_ind1,
                     "logReceipt": rcpt, "evaluationDurationMs": 41}, IND1, "2026-10-12T14:00:01Z")

# IND1 rotated its signing key on 2026-01-01: test-key-0 is retired but stays in the profile, so that what it signed
# before then remains verifiable.
_old = Ed25519PrivateKey.from_private_bytes(hashlib.sha256((TEST_SEED_PREFIX + "ind1-2025").encode()).digest()).public_key()
IND1_RETIRED_JWK = {"kty": "OKP", "crv": "Ed25519", "kid": "test-key-0", "use": "sig", "validFrom": "2025-01-01T00:00:00Z",
                    "retiredAt": KEY_VALID_FROM,
                    "x": b64u(_old.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))}
# ---------- JCS vectors: RFC 8785 canonical forms, written directly (re-checked in Go) ----------
# Each input is the bytes of a JSON text (base64url), so invalid UTF-8 can be expressed. A valid input has
# exactly one canonical form; an invalid one MUST be rejected, never repaired.
jcsVectors = []
def jcs_vector(desc, raw, canonical_text=None):
    try:
        out = jcs(parse_json(raw)); ok = True
    except JCSError:
        out = None; ok = False
    assert ok == (canonical_text is not None), desc
    v = {"description": desc, "input": b64u(raw), "valid": ok}
    if ok:
        assert out == canonical_text.encode("utf-8"), (desc, out)
        v["canonical"] = b64u(out); v["digest"] = D(out)
    jcsVectors.append(v)

jcs_vector("U+2028 and U+2029, escaped in the input, are written literally",
           b'{"message":"line\\u2028separator\\u2029paragraph"}', '{"message":"line separator paragraph"}')
jcs_vector("U+2028 and U+2029, literal in the input, stay literal",
           '{"message":"line separator paragraph"}'.encode("utf-8"), '{"message":"line separator paragraph"}')
jcs_vector("Every C0 control: the short forms \\b \\t \\n \\f \\r, otherwise \\u00xx in lowercase hex",
           ('"' + "".join("\\u%04X" % c for c in range(0x20)) + '"').encode(),
           '"' + "".join({8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r"}.get(c, "\\u%04x" % c) for c in range(0x20)) + '"')
jcs_vector("U+007F and the C1 controls are written literally",
           b'"\\u007f\\u0080\\u009f"', '"\u007f\u0080\u009f"')
jcs_vector("Quotation mark and reverse solidus are escaped; solidus and HTML characters are not",
           b'"\\" \\\\ \\/ < > &"', '"\\" \\\\ / < > &"')
jcs_vector("A character outside the BMP, escaped as a surrogate pair, is written as UTF-8",
           b'"\\ud83d\\ude00"', '"\U0001F600"')
jcs_vector("Members are sorted by UTF-16 code units (RFC 8785 section 3.2.3)",
           b'{"\\u20ac":"Euro Sign","\\r":"Carriage Return","\\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One",'
           b'"\\ud83d\\ude00":"Emoji: Grinning Face","\\u0080":"Control","\\u00f6":"Latin Small Letter O With Diaeresis"}',
           '{"\\r":"Carriage Return","1":"One","\u0080":"Control","ö":"Latin Small Letter O With Diaeresis",'
           '"€":"Euro Sign","\U0001F600":"Emoji: Grinning Face","דּ":"Hebrew Letter Dalet With Dagesh"}')
jcs_vector("Whitespace is removed and nesting is kept",
           b' { "b" : [ 1 , { "d" : null , "c" : true } ] , "a" : "\\u0041" } ', '{"a":"A","b":[1,{"c":true,"d":null}]}')
jcs_vector("Integers up to 2^53-1 in magnitude; -0 is written 0",
           b'[0,-0,-1,9007199254740991,-9007199254740991]', '[0,0,-1,9007199254740991,-9007199254740991]')
jcs_vector("Invalid UTF-8 is rejected, not replaced with U+FFFD", b'{"message":"\xff"}')
jcs_vector("A lone high surrogate escape is rejected", b'{"message":"\\ud800"}')
jcs_vector("A lone low surrogate escape is rejected", b'{"message":"\\udc00x"}')
jcs_vector("A duplicate member name is rejected", b'{"a":"1","a":"2"}')
jcs_vector("A number with a fraction is rejected, even when it is integral", b'{"n":1.0}')
jcs_vector("A number with an exponent is rejected", b'{"n":1e2}')
jcs_vector("An integer beyond 2^53-1 is rejected: such values are JSON strings in AMMA", b'{"n":9007199254740992}')

keyValidityVectors = []
for desc, jwk, t in [("current key, after validFrom", IND1.jwk, "2026-10-12T14:00:01Z"),
                     ("current key, exactly at validFrom", IND1.jwk, KEY_VALID_FROM),
                     ("current key, before validFrom", IND1.jwk, "2025-12-31T23:59:59Z"),
                     ("retired key, before retiredAt", IND1_RETIRED_JWK, "2025-12-31T23:59:59Z"),
                     ("retired key, exactly at retiredAt", IND1_RETIRED_JWK, KEY_VALID_FROM),
                     ("retired key, after retiredAt", IND1_RETIRED_JWK, "2026-10-12T14:00:01Z")]:
    keyValidityVectors.append({"description": desc, "kid": jwk["kid"], "signedAt": t, "expect": key_valid_at(jwk, t)})
assert [v["expect"] for v in keyValidityVectors] == [True, True, False, True, False, False]

profile = {"type": "OperatorProfile", "profileVersion": PROFILE_VERSION, "operatorId": IND1.id, "operatorName": "Assurance One",
           "roles": ["independent"], "conformanceLevel": "networked",
           "capabilities": [{"name": "org.w3id.amma.evaluate", "version": PROFILE_VERSION},
                            {"name": "org.w3id.amma.lookup", "version": PROFILE_VERSION},
                            {"name": "org.w3id.amma.checkout", "version": PROFILE_VERSION, "extends": "dev.ucp.shopping.checkout"}],
           "endpoints": {"evaluate": IND1.id + "/evaluate", "lookup": IND1.id + "/lookup", "audit": IND1.id + "/audit",
                         "consistency": IND1.id + "/consistency", "resolve": IND1.id + "/resolve", "configuration": IND1.id + "/configuration"},
           "transports": ["rest", "mcp", "a2a"], "keys": [IND1_RETIRED_JWK, IND1.jwk],
           "supportedHashAlgorithms": ["sha2-256", "sha2-384"], "supportedCryptosuites": ["eddsa-jcs-2022", "ecdsa-jcs-2019"],
           "trustList": trust, "denyList": [], "configurationDigest": CONFIG_DIGEST, "logId": IND1.id + "/log"}

# a malformed request still yields a logged NOT_MET artifact
raw = b'{"type":"EvaluationRequest","transactionDescriptor":{"amount":{"amount":"twelve","code":"USD"}}'
MAL_LEAF = leaf_hash("transaction-input", {"rawRequestDigest": D(raw)})
MAL_INPUTS = node_hash("inputs-branch", "inputs-branch", [MAL_LEAF])
MAL_OBLIGATIONS = node_hash("obligations-branch", "obligations-branch", [])
MAL_ROOT = node_hash("root", "root", [MAL_INPUTS, MAL_OBLIGATIONS])
malformed_tree = [
    {"nodeHash": MAL_LEAF, "leafType": "transaction-input", "content": {"rawRequestDigest": D(raw)}, "disclosureClass": "public"},
    {"nodeHash": MAL_INPUTS, "nodeType": "inputs-branch", "label": "inputs-branch", "childHashes": [MAL_LEAF]},
    {"nodeHash": MAL_OBLIGATIONS, "nodeType": "obligations-branch", "label": "obligations-branch", "childHashes": []},
    {"nodeHash": MAL_ROOT, "nodeType": "root", "label": "root", "childHashes": sorted([MAL_INPUTS, MAL_OBLIGATIONS], key=digest_dec)},
]
da_malformed = di_sign({
    "@context": CTX, "id": "urn:uuid:7a6b5c4d-3e2f-4a1b-9c8d-7e6f5a4b3c2d", "type": ["VerifiableCredential", "DecisionArtifact"],
    "issuer": IND1.id, "validFrom": "2026-10-12T14:05:00Z", "validUntil": "2026-10-12T14:05:00Z",
    "credentialSubject": {"verdict": "NOT_MET", "reasonCodes": ["malformed-request"], "actionHash": D(raw),
        "rootHash": MAL_ROOT, "inputsHash": MAL_INPUTS, "obligationsHash": MAL_OBLIGATIONS,
        "nonce": "u" + b64u(sha(b"malformed-nonce")[:16]), "correlationId": "urn:uuid:unknown-" + D(raw)[1:17],
        "evaluationTimestamp": "2026-10-12T14:05:00Z", "conformanceLevel": "networked", "mode": "human-not-present",
        "operatorRole": "independent", "configurationDigest": CONFIG_DIGEST,
        "delegationChain": {"principal": "urn:amma:party:unknown", "agent": "urn:amma:agent:unknown", "delegationDepth": 1,
                            "scopeConstraints": {"maxAmount": funds_wire(F(50, 0, 2, "USD")), "allowedCurrencies": ["USD"]}}}},
    IND1, "2026-10-12T14:05:00Z")

# A batch whose total is beyond the Funds range. Each of its four items, KES 2,500,000,000,000,000,000.00, is a valid
# transaction amount, but their sum, the batch action's amount, exceeds int64 major units. The request is well formed;
# AMMA cannot represent it, so every operator records UNDETERMINED with limit-exceeded (errorKind funds-range) and no
# operator can make a finding. The items are still decided one by one, and the requester can split the batch.
BATCH_ITEM = KES(2500000000000000000, 0, 2)
assert transaction_amount_valid(BATCH_ITEM)
BATCH_TOTAL = 4 * BATCH_ITEM["amount"]
assert BATCH_TOTAL > INT64_MAX
LIMIT_NONCE = "u" + b64u(sha(b"limit-nonce")[:16])
LIMIT_CORR = "urn:uuid:6c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f"
limit_request_body = {"type": "EvaluationRequest", "requestId": "urn:uuid:77777777-8888-4999-8aaa-bbbbbbbbbbbb",
    "correlationId": LIMIT_CORR, "nonce": LIMIT_NONCE, "requestedAt": "2026-10-12T14:10:00Z", "mode": "human-present",
    "initiation": "batch", "transactionDescriptor": {"amount": {"amount": str(BATCH_TOTAL), "scale": 2, "code": "KES"},
        "sender": transaction["sender"], "receiver": {"id": "urn:amma:party:batch-0042", "homeOperator": TREASURY.id},
        "flowType": "G2P", "sector": "government", "batchSize": 4},
    "references": [{"referenceType": "govstack:batchId", "value": "BATCH-2026-10-0043"}],
    "presentingOperator": TREASURY.id, "requesterId": "urn:amma:party:7c1e0d2a9b", "configurationDigest": CONFIG_DIGEST}
raw_limit = jcs(limit_request_body)
LIM_LEAF = leaf_hash("transaction-input", {"rawRequestDigest": D(raw_limit)})
LIM_INPUTS = node_hash("inputs-branch", "inputs-branch", [LIM_LEAF])
LIM_OBLIGATIONS = node_hash("obligations-branch", "obligations-branch", [])
LIM_ROOT = node_hash("root", "root", [LIM_INPUTS, LIM_OBLIGATIONS])
limit_tree = [
    {"nodeHash": LIM_LEAF, "leafType": "transaction-input", "content": {"rawRequestDigest": D(raw_limit)}, "disclosureClass": "public"},
    {"nodeHash": LIM_INPUTS, "nodeType": "inputs-branch", "label": "inputs-branch", "childHashes": [LIM_LEAF]},
    {"nodeHash": LIM_OBLIGATIONS, "nodeType": "obligations-branch", "label": "obligations-branch", "childHashes": []},
    {"nodeHash": LIM_ROOT, "nodeType": "root", "label": "root", "childHashes": sorted([LIM_INPUTS, LIM_OBLIGATIONS], key=digest_dec)},
]
def limit_decision(op, uuid, ts):
    return di_sign({
        "@context": CTX, "id": f"urn:uuid:{uuid}", "type": ["VerifiableCredential", "DecisionArtifact"],
        "issuer": op.id, "validFrom": ts, "validUntil": "2026-10-12T14:25:00Z",
        "credentialSubject": {"verdict": "UNDETERMINED", "reasonCodes": ["limit-exceeded"], "errorKind": "funds-range",
            "actionHash": D(raw_limit), "rootHash": LIM_ROOT, "inputsHash": LIM_INPUTS, "obligationsHash": LIM_OBLIGATIONS,
            "nonce": LIMIT_NONCE, "correlationId": LIMIT_CORR, "evaluationTimestamp": ts, "conformanceLevel": "networked",
            "mode": "human-present", "operatorRole": "independent", "presentingOperator": TREASURY.id,
            "configurationDigest": CONFIG_DIGEST}}, op, ts)
da_limit_ind1 = limit_decision(IND1, "1b2c3d4e-5f60-4718-8a9b-0c1d2e3f4a5b", "2026-10-12T14:10:01Z")
da_limit_ind2 = limit_decision(IND2, "2c3d4e5f-6071-4829-9bac-1d2e3f4a5b6c", "2026-10-12T14:10:01Z")
# Every independent operator abstained with the same deterministic reason code, so the presentation carries that
# code rather than quorum-not-met: the record says why no finding could be made.
limit_quorum = {
    "@context": CTX, "id": "urn:uuid:3d4e5f60-7182-493a-acbd-2e3f4a5b6c7d",
    "type": ["VerifiablePresentation", "QuorumPresentation"], "holder": TREASURY.id,
    "verifiableCredential": [da_limit_ind1, da_limit_ind2],
    "actionHash": D(raw_limit), "correlationId": LIMIT_CORR, "overallVerdict": "UNDETERMINED", "reasonCodes": ["limit-exceeded"],
    "coverage": [], "configurationDigest": CONFIG_DIGEST, "assembledAt": "2026-10-12T14:10:02Z"}

conflict = msg_sign({"type": "VerdictConflictReport", "reporter": TREASURY.id, "correlationId": CORR, "actionHash": ACTION_HASH,
                     "decisionIds": [da_ind1["id"], "urn:uuid:5f5f5f5f-6e6e-4d7d-8c8c-9b9b9b9b9b9b"],
                     "detectedAt": "2026-10-12T14:00:09Z", "late": True}, TREASURY, "2026-10-12T14:00:09Z")

# ---------- method vectors: each method against alternative inputs (re-evaluated in cel-go) ----------
def method_vector(d, desc, wire_inputs):
    """wire_inputs: inputName -> value in its canonical JSON form."""
    py = {}
    try:
        for i in d["inputs"]:
            py[i["inputName"]] = from_wire(i["valueType"], wire_inputs[i["inputName"]])
    except InputInvalid:
        return {"description": desc, "definitionId": d["id"], "inputs": wire_inputs, "expect": {"undetermined": "input-invalid"}}
    except FundsError as e:  # a well-formed input beyond a structural limit
        return {"description": desc, "definitionId": d["id"], "inputs": wire_inputs,
                "expect": {"undetermined": reason_for(e.kind), "errorKind": e.kind}}
    try:
        result = ORACLES[d["id"]](py)
        expect = {"undetermined": "method-error", "errorKind": "result-invalid"} if method_error(d, result) else {"result": result}
    except FundsError as e:  # an evaluation error inside the method
        expect = {"undetermined": reason_for(e.kind), "errorKind": e.kind}
    return {"description": desc, "definitionId": d["id"], "inputs": wire_inputs, "expect": expect}

methodVectors = [
    method_vector(DEF_CAP, "KES 2,850.50: above 90% of the cap", {"payment": funds_wire(KES(2850, 50, 2)), "cap": funds_wire(KES(3000))}),
    method_vector(DEF_CAP, "KES 2,500.00: below the caveat threshold", {"payment": funds_wire(KES(2500, 0, 2)), "cap": funds_wire(KES(3000))}),
    method_vector(DEF_CAP, "KES 2,700.00: exactly at the threshold, no caveat", {"payment": funds_wire(KES(2700, 0, 2)), "cap": funds_wire(KES(3000))}),
    method_vector(DEF_CAP, "KES 3,000.00: exactly at the cap", {"payment": funds_wire(KES(3000, 0, 2)), "cap": funds_wire(KES(3000))}),
    method_vector(DEF_CAP, "KES 3,000.01: over the cap", {"payment": funds_wire(KES(3000, 1, 2)), "cap": funds_wire(KES(3000))}),
    method_vector(DEF_CAP, "USD 10.00: wrong currency", {"payment": funds_wire(F(10, 0, 2, "USD")), "cap": funds_wire(KES(3000))}),
    method_vector(DEF_CAP, "Non-canonical Funds (fraction 500 at scale 2)", {"payment": {"amount": "2500", "fraction": "500", "scale": 2, "code": "KES"}, "cap": funds_wire(KES(3000))}),
    method_vector(DEF_CAP, "Non-canonical Funds (int64 as a JSON number)", {"payment": {"amount": 2500, "scale": 2, "code": "KES"}, "cap": funds_wire(KES(3000))}),
    method_vector(DEF_ELIG, "Eligible", {"eligibility": "eligible"}),
    method_vector(DEF_ELIG, "Suspended", {"eligibility": "suspended"}),
    method_vector(DEF_DUP, "No earlier payment", {"paymentsThisCycle": "0"}),
    method_vector(DEF_DUP, "One earlier payment", {"paymentsThisCycle": "1"}),
    method_vector(DEF_DUP, "Integer party data as a JSON number", {"paymentsThisCycle": 0}),
    method_vector(DEF_UNDECLARED, "A caveat code the definition does not declare", {"payment": funds_wire(KES(10, 0, 2))}),
    method_vector(DEF_UNDECLARED, "An undeclared caveat code on NOT_MET", {"payment": funds_wire(KES(500, 0, 2))}),
    method_vector(DEF_LIFE, "Verified, checked 20 days before the request",
                  {"lifeStatus": "verified", "lifeStatusAsOf": "2026-09-22T09:15:00Z", "requestedAt": "2026-10-12T14:00:00Z"}),
    method_vector(DEF_LIFE, "Verified, checked exactly 90 days before the request",
                  {"lifeStatus": "verified", "lifeStatusAsOf": "2026-07-14T14:00:00Z", "requestedAt": "2026-10-12T14:00:00Z"}),
    method_vector(DEF_LIFE, "Verified, but checked 90 days and 1 second before the request",
                  {"lifeStatus": "verified", "lifeStatusAsOf": "2026-07-14T13:59:59Z", "requestedAt": "2026-10-12T14:00:00Z"}),
    method_vector(DEF_LIFE, "Not verified",
                  {"lifeStatus": "not-verified", "lifeStatusAsOf": "2026-09-22T09:15:00Z", "requestedAt": "2026-10-12T14:00:00Z"}),
    method_vector(DEF_LIFE, "The verification service was unavailable, attested as such",
                  {"lifeStatus": "unavailable", "lifeStatusAsOf": "2026-09-22T09:15:00Z", "requestedAt": "2026-10-12T14:00:00Z"}),
    method_vector(DEF_LIFE, "Timestamp with an offset instead of Z",
                  {"lifeStatus": "verified", "lifeStatusAsOf": "2026-09-22T09:15:00+00:00", "requestedAt": "2026-10-12T14:00:00Z"}),
    method_vector(DEF_CAP, "A cap of KES 2,500 from a later dataset edition", {"payment": funds_wire(KES(2850, 50, 2)), "cap": funds_wire(KES(2500))}),
    method_vector(DEF_PREFIX, "review: on NOT_MET is not allowed", {"payment": funds_wire(KES(500, 0, 2))}),
    method_vector(DEF_PREFIX, "fail: on MET is not allowed", {"payment": funds_wire(KES(10, 0, 2))}),
    method_vector(DEF_DUAL, "Dual control by a person", {"approval": "dual-control",
                  "initiator": {"id": "urn:amma:actor:ke-moh-officer-0031", "actorType": "person", "role": "approver"}}),
    method_vector(DEF_DUAL, "Single approval by policy", {"approval": "policy-automated",
                  "initiator": {"id": "urn:amma:agent:disbursement-bot", "actorType": "agent"}}),
    method_vector(DEF_DUAL, "Approval not stated (absent fields bind as empty)", {"approval": "",
                  "initiator": {"id": "urn:amma:actor:unknown", "actorType": "person"}}),
    method_vector(DEF_DUAL, "Initiator with an unknown actorType", {"approval": "dual-control",
                  "initiator": {"id": "urn:amma:actor:x", "actorType": "robot"}}),
    method_vector(DEF_FX, "KES 200,000.00 at the applied rate is above USD 1,000",
                  {"payment": funds_wire(KES(200000, 0, 2)), "rate": rate_wire(RATE_KES_USD)}),
    method_vector(DEF_FX, "KES 100,000.00 at the applied rate is below USD 1,000",
                  {"payment": funds_wire(KES(100000, 0, 2)), "rate": rate_wire(RATE_KES_USD)}),
    method_vector(DEF_FX, "A rate whose base is not the payment's currency",
                  {"payment": funds_wire(KES(200000, 0, 2)), "rate": rate_wire(RATE_USD_KES)}),
    method_vector(DEF_FX, "A rate with a zero denominator",
                  {"payment": funds_wire(KES(200000, 0, 2)), "rate": {"base": "KES", "quote": "USD", "num": "100", "den": "0"}}),
    method_vector(DEF_FX, "The USD equivalent is at USD's minor unit: KES 129,450.00 is USD 1,000.00, not above",
                  {"payment": funds_wire(KES(129450, 0, 2)), "rate": rate_wire(RATE_KES_USD)}),
    method_vector(DEF_FX, "KES 129,450.13 is USD 1,000.00 rounded down, still not above",
                  {"payment": funds_wire(KES(129450, 13, 2)), "rate": rate_wire(RATE_KES_USD)}),
    method_vector(DEF_FX, "KES 129,451.30 is USD 1,000.01, above",
                  {"payment": funds_wire(KES(129451, 30, 2)), "rate": rate_wire(RATE_KES_USD)}),
    method_vector(DEF_CAP, "A Funds input whose amount is beyond int64 is a limit, not malformed",
                  {"payment": {"amount": "9223372036854775808", "scale": 2, "code": "KES"}, "cap": funds_wire(KES(3000))}),
    method_vector(DEF_CAP, "A Funds input with 20 decimal places is a limit",
                  {"payment": {"amount": "1", "fraction": "1", "scale": 20, "code": "KES"}, "cap": funds_wire(KES(3000))}),
    method_vector(DEF_DUP, "An integer beyond int64 is a limit", {"paymentsThisCycle": "99999999999999999999"}),
    method_vector(DEF_TYPO, "Close to the usual amount", {"payment": funds_wire(KES(280, 0, 2)), "usual": funds_wire(KES(285, 0, 2))}),
    method_vector(DEF_TYPO, "Exactly 10 times the usual amount is not above it", {"payment": funds_wire(KES(2850, 0, 2)), "usual": funds_wire(KES(285, 0, 2))}),
    method_vector(DEF_TYPO, "One extra zero: flagged for review", {"payment": funds_wire(KES(28500, 0, 2)), "usual": funds_wire(KES(285, 0, 2))}),
    method_vector(DEF_TYPO, "Two extra zeros: refused", {"payment": funds_wire(KES(285000, 0, 2)), "usual": funds_wire(KES(285, 0, 2))}),
    method_vector(DEF_TYPO, "A shifted decimal point (KES 285.05 where 28.50 is usual): review",
                  {"payment": funds_wire(KES(285, 5, 2)), "usual": funds_wire(KES(28, 50, 2))}),
    method_vector(DEF_TYPO, "A different currency from usual: review", {"payment": funds_wire(USD(25, 0, 2)), "usual": funds_wire(KES(285, 0, 2))}),
    method_vector(DEF_TYPO, "100 times a usual amount near the int64 limit overflows: limit-exceeded",
                  {"payment": funds_wire(KES(1, 0, 2)), "usual": funds_wire(KES(INT64_MAX // 10, 0, 2))}),
]
# v0.7: a NOT_MET result may carry caveats, which say why the obligation was not met.
assert next(v for v in methodVectors if v["description"] == "KES 3,000.01: over the cap")["expect"] == {"result": {
    "verdict": "NOT_MET", "caveats": [{"code": "fail:exceeds-program-cap", "parameters": {"capAmount": "3000", "code": "KES"}}]}}
assert next(v for v in methodVectors if v["description"] == "USD 10.00: wrong currency")["expect"]["result"]["caveats"][0]["code"] == "fail:currency-not-allowed"
assert all(v["expect"] == {"undetermined": "method-error", "errorKind": "result-invalid"} for v in methodVectors if v["definitionId"] in (DEF_UNDECLARED["id"], DEF_PREFIX["id"]))
# An evaluation error in the Funds library (a rate in the wrong base currency) is UNDETERMINED, never NOT_MET.
assert next(v for v in methodVectors if v["description"] == "A rate whose base is not the payment's currency")["expect"] == {"undetermined": "method-error", "errorKind": "currency-mismatch"}
# A structural limit is UNDETERMINED with limit-exceeded, at binding and during evaluation.
assert next(v for v in methodVectors if v["description"].startswith("A Funds input whose amount is beyond int64"))["expect"] == {"undetermined": "limit-exceeded", "errorKind": "funds-range"}
assert next(v for v in methodVectors if v["description"].startswith("100 times a usual amount"))["expect"] == {"undetermined": "limit-exceeded", "errorKind": "funds-range"}
assert next(v for v in methodVectors if v["description"] == "Two extra zeros: refused")["expect"]["result"]["verdict"] == "NOT_MET"
assert next(v for v in methodVectors if v["description"] == "A rate with a zero denominator")["expect"] == {"undetermined": "input-invalid"}
assert next(v for v in methodVectors if v["description"] == "Initiator with an unknown actorType")["expect"] == {"undetermined": "input-invalid"}
assert all(v["expect"] == {"undetermined": "input-invalid"} for v in methodVectors if v["description"].startswith("Non-canonical"))

def tx_variant(**changes):
    t = json.loads(json.dumps(transaction))
    for k, v in changes.items(): t[k] = v
    return t
appliesWhenVectors = []
for desc, tx in [("G2P to a KE receiver", transaction),
                 ("B2C flow", tx_variant(flowType="B2C")),
                 ("G2P to a UG receiver", tx_variant(receiver={**transaction["receiver"], "jurisdictions": ["UG"]}))]:
    appliesWhenVectors.append({"description": desc, "definitionId": DEF_CAP["id"], "transaction": tx,
                               "expect": oracle_applies_amount_cap(tx)})
for desc, tx in [("G2P to a KE receiver (in eac)", transaction),
                 ("G2P to a UG receiver (in eac)", tx_variant(receiver={**transaction["receiver"], "jurisdictions": ["UG"]})),
                 ("G2P to a TZ subdivision (in eac)", tx_variant(receiver={**transaction["receiver"], "jurisdictions": ["TZ-01"]})),
                 ("G2P to a ZA receiver (not in eac)", tx_variant(receiver={**transaction["receiver"], "jurisdictions": ["ZA"]})),
                 ("B2C payment to a KE receiver", tx_variant(flowType="B2C"))]:
    appliesWhenVectors.append({"description": desc, "definitionId": DEF_LIFE["id"], "transaction": tx,
                               "expect": oracle_applies_proof_of_life(tx)})

# ---------- profile vectors: expressions the static validation must accept or reject ----------
METHOD_VARS = {"payment": "Funds", "cap": "Funds", "eligibility": "string", "paymentsThisCycle": "int", "rate": "Rate"}
profileVectors = [
    {"description": "The amount-cap method", "environment": "method", "inputs": METHOD_VARS, "expression": METHOD_AMOUNT_CAP, "valid": True},
    {"description": "Integer division is allowed", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: paymentsThisCycle / 2 == 0 ? "MET" : "NOT_MET"}', "valid": True},
    {"description": "exists over a list is allowed", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: ["KES", "UGX"].exists(c, c == payment.code) ? "MET" : "NOT_MET"}', "valid": True},
    {"description": "Timestamp accessor without a time zone is allowed", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: timestamp("2026-10-12T14:00:00Z").getHours() == 14 ? "MET" : "NOT_MET"}', "valid": True},
    {"description": "all, exists_one, map and filter over lists", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: [1, 2, 3].all(x, x > 0) && [1, 2, 3].exists_one(x, x == 2) && size([1, 2, 3].map(x, x * 2).filter(x, x > 2)) == 2 ? "MET" : "NOT_MET"}', "valid": True},
    {"description": "has() and all() over a map are allowed", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: has(payment.code) && {"a": 1}.all(k, k == "a") ? "MET" : "NOT_MET"}', "valid": True},
    {"description": "int and uint ordering comparison is allowed", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: payment.scale < 3 && payment.scale == 2u && payment.fraction < 100u ? "MET" : "NOT_MET"}', "valid": True},
    {"description": "int and uint equality does not type-check", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: payment.scale == 2 ? "MET" : "NOT_MET"}', "valid": False, "rule": "type-check"},
    {"description": "Timestamp and duration arithmetic", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: timestamp("2026-10-12T14:00:00Z") + duration("1h") > timestamp("2026-10-12T14:30:00Z") ? "MET" : "NOT_MET"}', "valid": True},
    {"description": "String functions and conversions", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: eligibility.startsWith("elig") && size(string(paymentsThisCycle)) == 1 && int("7") == 7 ? "MET" : "NOT_MET"}', "valid": True},
    {"description": "A message with caveat text", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: "MET", caveats: [Caveat{code: "info:note", message: "Paid in " + payment.code}]}', "valid": True},
    {"description": "appliesWhen over the transaction", "environment": "appliesWhen", "inputs": {},
     "expression": APPLIES_AMOUNT_CAP, "valid": True},
    {"description": "Double literal", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: payment.amount < 3000.0 ? "MET" : "NOT_MET"}', "valid": False, "rule": "no-double"},
    {"description": "Double literal in a heterogeneous comparison", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: 1.5 > 1.0 ? "MET" : "NOT_MET"}', "valid": False, "rule": "no-double"},
    {"description": "Conversion to double", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: string(double(paymentsThisCycle)) == "0" ? "MET" : "NOT_MET"}', "valid": False, "rule": "no-double"},
    {"description": "dyn", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: dyn(paymentsThisCycle) == 0 ? "MET" : "NOT_MET"}', "valid": False, "rule": "no-dyn"},
    {"description": "Heterogeneous list literal is list(dyn)", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: size([1, "a"]) == 2 ? "MET" : "NOT_MET"}', "valid": False, "rule": "no-dyn"},
    {"description": "map macro over a map", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: {"a": 1, "b": 2}.map(k, k)[0] == "a" ? "MET" : "NOT_MET"}', "valid": False, "rule": "no-map-to-list"},
    {"description": "Timestamp accessor with a time zone", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: timestamp("2026-10-12T14:00:00Z").getHours("Africa/Nairobi") == 17 ? "MET" : "NOT_MET"}', "valid": False, "rule": "no-time-zone"},
    {"description": "Function outside the closed set (matches)", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: eligibility.matches("^elig") ? "MET" : "NOT_MET"}', "valid": False, "rule": "closed-function-set"},
    {"description": "Rounding mode that is not a literal", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: amma.gt(payment, amma.mulRatio(payment, 1, 2, "DO" + "WN")) ? "MET" : "NOT_MET"}', "valid": False, "rule": "rounding-mode-literal"},
    {"description": "Unknown rounding mode", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: amma.gt(payment, amma.rescale(payment, 0u, "ROUND")) ? "MET" : "NOT_MET"}', "valid": False, "rule": "rounding-mode-literal"},
    {"description": "Every comparator and sameCode", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: amma.sameCode(payment, amma.funds("0", "KES")) && amma.ge(payment, amma.funds("0", "KES")) && amma.le(payment, amma.funds("3000", "KES")) && amma.ne(payment, amma.funds("1", "KES")) && !amma.eq(payment, amma.funds("1", "KES")) && !amma.lt(payment, amma.funds("0", "KES")) ? "MET" : "NOT_MET"}', "valid": True},
    {"description": "The three-way primitive is not callable", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: amma.cmp(payment, amma.funds("3000", "KES")) <= 0 ? "MET" : "NOT_MET"}', "valid": False, "rule": "type-check"},
    {"description": "== on two Funds values", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: payment == amma.funds("3000", "KES") ? "MET" : "NOT_MET"}', "valid": False, "rule": "no-funds-equality"},
    {"description": "!= on two Funds values", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: payment != amma.funds("3000", "KES") ? "MET" : "NOT_MET"}', "valid": False, "rule": "no-funds-equality"},
    {"description": "in with a list of Funds", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: payment in [amma.funds("3000", "KES")] ? "MET" : "NOT_MET"}', "valid": False, "rule": "no-funds-equality"},
    {"description": "== on lists of Funds", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: [payment] == [amma.funds("3000", "KES")] ? "MET" : "NOT_MET"}', "valid": False, "rule": "no-funds-equality"},
    {"description": "== on messages that contain Funds", "environment": "appliesWhen", "inputs": {},
     "expression": 'transaction == TransactionDescriptor{flowType: "G2P"}', "valid": False, "rule": "no-funds-equality"},
    {"description": "== on Funds fields is allowed", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: payment.code == "KES" && payment.scale == 2u ? "MET" : "NOT_MET"}', "valid": True},
    {"description": "Result type is not Result", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'eligibility == "eligible"', "valid": False, "rule": "result-type"},
    {"description": "Undeclared variable", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: undeclared == 0 ? "MET" : "NOT_MET"}', "valid": False, "rule": "type-check"},
    {"description": "Method inputs are not visible to appliesWhen", "environment": "appliesWhen", "inputs": {},
     "expression": 'payment.code == "KES"', "valid": False, "rule": "type-check"},
    {"description": "Source longer than 16384 bytes", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: "MET"}' + " " * 16384, "valid": False, "rule": "size"},
    {"description": "Source of exactly 16384 bytes", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: "MET"}' + " " * (16384 - len('Result{verdict: "MET"}')), "valid": True},
    {"description": "Function outside the closed set (matches, global form)", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: matches(eligibility, "^elig") ? "MET" : "NOT_MET"}', "valid": False, "rule": "closed-function-set"},
    {"description": "Function outside the closed set (type)", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: type(paymentsThisCycle) == int ? "MET" : "NOT_MET"}', "valid": False, "rule": "closed-function-set"},
    {"description": "mulRatio with a target scale", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: amma.gt(payment, amma.mulRatio(amma.funds("3000", "KES"), 9, 10, 2u, "DOWN")) ? "MET" : "NOT_MET"}', "valid": True},
    {"description": "mulRatio with a target scale and a rounding mode that is not a literal", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: amma.gt(payment, amma.mulRatio(payment, 9, 10, 2u, eligibility)) ? "MET" : "NOT_MET"}', "valid": False, "rule": "rounding-mode-literal"},
    {"description": "Timestamp input compared with a duration window", "environment": "method",
     "inputs": {"lifeStatusAsOf": "timestamp", "requestedAt": "timestamp"},
     "expression": 'Result{verdict: lifeStatusAsOf + duration("2160h") >= requestedAt ? "MET" : "NOT_MET"}', "valid": True},
    {"description": "cel.bind names a subexpression", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'cel.bind(half, amma.mulRatio(cap, 1, 2, "DOWN"), Result{verdict: amma.gt(payment, half) ? "NOT_MET" : "MET"})', "valid": True},
    {"description": "cel.bind may not shadow an input", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'cel.bind(payment, cap, Result{verdict: amma.gt(payment, cap) ? "NOT_MET" : "MET"})', "valid": False, "rule": "bind-shadowing"},
    {"description": "amma.convert with a Rate input", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: amma.gt(amma.convert(payment, rate, "DOWN"), amma.funds("1000", "USD")) ? "MET" : "NOT_MET"}', "valid": True},
    {"description": "The v0.5 integer form of amma.convert no longer exists", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: amma.gt(amma.convert(payment, 100, 12945, "USD", "HALF_EVEN"), amma.funds("1000", "USD")) ? "MET" : "NOT_MET"}', "valid": False, "rule": "type-check"},
    {"description": "amma.convert with a rounding mode that is not a literal", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: amma.gt(amma.convert(payment, rate, eligibility), amma.funds("0", "USD")) ? "MET" : "NOT_MET"}', "valid": False, "rule": "rounding-mode-literal"},
    {"description": "amma.convert with a target scale", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: amma.gt(amma.convert(payment, rate, 4u, "HALF_EVEN"), amma.funds("1000", "USD")) ? "MET" : "NOT_MET"}', "valid": True},
    {"description": "amma.convert with a decimal rate written in the method", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: amma.gt(amma.convert(payment, amma.rate("KES", "USD", "0.0077"), "DOWN"), amma.funds("1000", "USD")) ? "MET" : "NOT_MET"}', "valid": True},
    {"description": "amma.rate from integer inputs, with literal currency codes", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: amma.gt(amma.convert(payment, amma.rate("KES", "USD", rate.num, rate.den), "DOWN"), amma.funds("1000", "USD")) ? "MET" : "NOT_MET"}', "valid": True},
    {"description": "amma.country and amma.inGroup with a literal group", "environment": "appliesWhen", "inputs": {},
     "expression": 'amma.country(transaction.receiver.jurisdictions[0]) == "KE" && transaction.sender.jurisdictions.exists(j, amma.inGroup(j, "eac"))', "valid": True},
    {"description": "amma.inGroup with a group that is not a literal", "environment": "appliesWhen", "inputs": {},
     "expression": 'transaction.receiver.jurisdictions.exists(j, amma.inGroup(j, transaction.rail))', "valid": False, "rule": "group-literal"},
    {"description": "Rate fields are readable", "environment": "method", "inputs": METHOD_VARS,
     "expression": 'Result{verdict: rate.base == payment.code && rate.den > 0 ? "MET" : "NOT_MET"}', "valid": True},
    {"description": "amma.funds with literal arguments", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"2850.50\", \"KES\")) ? \"MET\" : \"NOT_MET\"}", "valid": True},
    {"description": "amma.funds with a negative decimal", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"-2500.37\", \"KES\")) ? \"MET\" : \"NOT_MET\"}", "valid": True},
    {"description": "amma.funds with a scale", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"3000\", \"KES\", 0u)) ? \"MET\" : \"NOT_MET\"}", "valid": True},
    {"description": "amma.decimal in a caveat parameter", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: \"MET\", caveats: [Caveat{code: \"info:note\", parameters: {\"amount\": amma.decimal(payment)}}]}", "valid": True},
    {"description": "A Funds message literal", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, Funds{amount: 3000, code: \"KES\"}) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "A fully qualified Funds message literal", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.v0_7.Funds{amount: 3000, code: \"KES\"}) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "A Rate message literal", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(amma.convert(payment, Rate{base: \"KES\", quote: \"USD\", num: 100, den: 12945}, \"DOWN\"), amma.funds(\"1000\", \"USD\")) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with a decimal that is not a literal", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(eligibility, \"KES\")) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with a currency code that is not a literal", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"1\", payment.code)) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with a scale that is not a literal", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"1\", \"KES\", payment.scale)) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with more fraction digits than its scale", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"2850.505\", \"KES\", 2u)) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with a scale above 19", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"1\", \"KES\", 20u)) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with a lower-case code", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"1\", \"kes\")) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds above the Funds range", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"9223372036854775808\", \"KES\")) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with 20 fraction digits", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"0.12345678901234567890\", \"KES\")) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.rate with literal arguments", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.rate(\"EUR\", \"XOF\", \"655.957\").den == 1000 ? \"MET\" : \"NOT_MET\"}", "valid": True},
    {"description": "amma.rate with the same base and quote", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.rate(\"KES\", \"KES\", \"1\").den == 1 ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.rate with a zero rate", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.rate(\"KES\", \"USD\", \"0\").den == 1 ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.rate with a negative rate", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.rate(\"KES\", \"USD\", \"-1\").den == 1 ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.rate with 19 fraction digits", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.rate(\"KES\", \"USD\", \"0.0000000000000000001\").den > 0 ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.rate with a base that is not a literal", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.rate(payment.code, \"USD\", \"1\").den == 1 ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with an exponent", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"1e3\", \"KES\")) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with a plus sign", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"+5\", \"KES\")) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with '5.'", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"5.\", \"KES\")) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with '.5'", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\".5\", \"KES\")) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with a leading zero", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"05\", \"KES\")) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with negative zero", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"-0\", \"KES\")) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with negative zero with decimals", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"-0.00\", \"KES\")) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with digit grouping", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"1,000.00\", \"KES\")) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with a decimal comma", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"2850,50\", \"KES\")) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with a leading space", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\" 5\", \"KES\")) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with an underscore", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"1_000\", \"KES\")) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with U+2212 MINUS SIGN", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"\u22125\", \"KES\")) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with a full-width digit", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"\uff15\", \"KES\")) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with an Arabic-Indic digit", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"\u0665\", \"KES\")) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "amma.funds with the empty string", "environment": "method", "inputs": METHOD_VARS,
     "expression": "Result{verdict: amma.gt(payment, amma.funds(\"\", \"KES\")) ? \"MET\" : \"NOT_MET\"}", "valid": False, "rule": "funds-literal"},
    {"description": "Comprehensions nested two deep", "environment": "method", "inputs": {"tags": "list(string)", "codes": "list(string)"},
     "expression": "Result{verdict: tags.exists(t, codes.exists(c, c == t)) ? \"MET\" : \"NOT_MET\"}", "valid": True},
    {"description": "Comprehensions nested three deep", "environment": "method", "inputs": {"tags": "list(string)", "codes": "list(string)"},
     "expression": "Result{verdict: tags.exists(t, codes.exists(c, tags.all(u, u != c || u == t))) ? \"MET\" : \"NOT_MET\"}",
     "valid": False, "rule": "comprehension-depth"},
    {"description": "A comprehension inside a map macro inside exists is three deep", "environment": "method",
     "inputs": {"tags": "list(string)", "codes": "list(string)"},
     "expression": "Result{verdict: tags.exists(t, codes.map(c, tags.filter(u, u == c).size()).size() > 0) ? \"MET\" : \"NOT_MET\"}",
     "valid": False, "rule": "comprehension-depth"},
    {"description": "cel.bind does not count toward comprehension depth", "environment": "method",
     "inputs": {"tags": "list(string)", "codes": "list(string)"},
     "expression": "cel.bind(hit, cel.bind(n, tags.size(), tags.exists(t, codes.exists(c, c == t))), Result{verdict: hit ? \"MET\" : \"NOT_MET\"})",
     "valid": True},
    {"description": "Two comprehensions side by side are each one deep", "environment": "method",
     "inputs": {"tags": "list(string)", "codes": "list(string)"},
     "expression": "Result{verdict: tags.all(t, t != \"\") && codes.exists(c, c == \"x\") ? \"MET\" : \"NOT_MET\"}", "valid": True},
]
assert len(next(v for v in profileVectors if v["description"] == "Source of exactly 16384 bytes")["expression"].encode()) == 16384

# ---------- binding vectors: the canonical JSON form of each valueType (re-checked in cel-go) ----------
def GEN(repeat, count, then=None, kind="stringOf"):
    """A large vector value, written compactly. {"$generate": {"stringOf": S, "count": N, "then": T}} stands for the
    string S repeated N times followed by T; {"$generate": {"listOf": X, "count": N, "then": [..]}} for a list of N
    copies of X followed by the items of the then list. Consumers expand it before use."""
    g = {kind: repeat, "count": count}
    if then is not None: g["then"] = then
    return {"$generate": g}

def LIST(item, count, then=None): return GEN(item, count, then, "listOf")

def expand(v):
    if isinstance(v, dict) and set(v) == {"$generate"}:
        g = v["$generate"]
        if "stringOf" in g: return g["stringOf"] * g["count"] + g.get("then", "")
        return [g["listOf"]] * g["count"] + g.get("then", [])
    if isinstance(v, dict): return {k: expand(x) for k, x in v.items()}
    if isinstance(v, list): return [expand(x) for x in v]
    return v

def B(t, v, ok, d, limit=None):
    """A binding vector. An invalid value is input-invalid when it is not in canonical form, and limit-exceeded,
    with the limit's errorKind, when it is well formed but beyond a structural limit."""
    out = {"description": d, "valueType": t, "value": v, "valid": ok}
    if not ok: out["reasonCode"] = "limit-exceeded" if limit else "input-invalid"
    if limit: out["errorKind"] = limit
    return out
bindingVectors = [
    B("int", "0", True, "int zero"), B("int", "-9223372036854775808", True, "int minimum"),
    B("int", 0, False, "int as a JSON number"), B("int", "-0", False, "int negative zero"),
    B("int", "9223372036854775808", False, "int above the int64 range", "int-range"),
    B("uint", "18446744073709551615", True, "uint maximum"), B("uint", "-1", False, "uint negative"),
    B("uint", "18446744073709551616", False, "uint above the uint64 range", "int-range"),
    B("bool", True, True, "bool"), B("bool", "true", False, "bool as a string"),
    B("string", "eligible", True, "string"), B("string", 1, False, "string as a number"),
    B("bytes", "aGk=", True, "bytes, standard base64 with padding"), B("bytes", "aGk", False, "bytes without padding"),
    B("timestamp", "2026-10-12T14:00:00Z", True, "timestamp in UTC"), B("timestamp", "2026-10-12T14:00:00.500Z", True, "timestamp with milliseconds"),
    B("timestamp", "2026-10-12T14:00:00+00:00", False, "timestamp with an offset instead of Z"), B("timestamp", "2026-10-12T14:00:00.5Z", False, "timestamp with one fractional digit"),
    B("duration", "3600s", True, "duration in seconds"), B("duration", "1.500s", True, "duration with milliseconds"),
    B("duration", "1h", False, "duration in hours"), B("duration", "1.5s", False, "duration with one fractional digit"),
    B("Funds", {"amount": "1", "code": "KES"}, True, "Funds"), B("Funds", {"code": "KES"}, True, "Funds zero"),
    B("Funds", {"amount": "1", "fraction": "0", "scale": 2, "code": "KES"}, False, "Funds with a default member present"),
    B("Funds", {"amount": "1", "fraction": "100", "scale": 2, "code": "KES"}, False, "Funds with fraction not below 10^scale"),
    B("Funds", {"amount": "9223372036854775807", "fraction": "9999999999999999999", "scale": 19, "code": "KES"}, True, "Funds at the top of its range"),
    B("Funds", {"amount": "9223372036854775808", "code": "KES"}, False, "Funds amount above the int64 range", "funds-range"),
    B("Funds", {"amount": "1", "fraction": "1", "scale": 20, "code": "KES"}, False, "Funds with 20 decimal places", "scale-range"),
    B("Funds", {"amount": "1", "code": "kes"}, False, "Funds with a lower-case code"),
    B("Funds", {"amount": "01", "code": "KES"}, False, "Funds amount with a leading zero"),
    B("list(int)", ["1", "2"], True, "list of int"), B("list(int)", [1], False, "list of int as JSON numbers"),
    B("list(string)", [], True, "empty list of string"), B("list(Funds)", [{"code": "KES"}], True, "list of Funds"),
    B("TransactionDescriptor", transaction, True, "the example transaction descriptor"),
    B("TransactionDescriptor", {**transaction, "extensions": {"x": 1}}, False, "transaction descriptor with an unknown member"),
    B("DelegationChain", {"principal": "urn:amma:party:a", "agent": "urn:amma:agent:b", "delegationDepth": 1}, True, "delegation chain"),
    B("MandateReference", {"mandateType": "ap2:IntentMandate", "digest": D(b"example intent mandate")}, True, "mandate reference"),
    B("Rate", rate_wire(RATE_USD_KES), True, "rate"),
    B("Rate", {"base": "USD", "quote": "KES", "num": 12945, "den": "100"}, False, "rate with num as a JSON number"),
    B("Rate", {"base": "USD", "quote": "KES", "num": "12945", "den": "0"}, False, "rate with a zero denominator"),
    B("Rate", {"base": "KES", "quote": "KES", "num": "1", "den": "1"}, False, "rate with the same base and quote"),
    B("Actor", REQUEST_FIELDS["initiator"], True, "actor"),
    B("Actor", {"id": "urn:amma:actor:x"}, False, "actor without actorType"),
    B("list(string)", LIST("", MAX_LIST_ITEMS), True, "list of exactly 10,000 items"),
    B("list(string)", LIST("", MAX_LIST_ITEMS + 1), False, "list of 10,001 items", "size-range"),
    B("list(string)", LIST("", MAX_LIST_ITEMS, [1]), False, "list of 10,001 items, one not a string: the form is checked first"),
    B("string", GEN("a", MAX_STRING_BYTES), True, "string of exactly 65,536 bytes"),
    B("string", GEN("\u00e9", MAX_STRING_BYTES // 2, "a"), False, "string of 65,537 UTF-8 bytes (32,769 characters)", "size-range"),
    B("bytes", GEN("AAAA", (MAX_STRING_BYTES + 1) // 3, "AAA="), False, "bytes value of 65,537 bytes", "size-range"),
    B("TransactionDescriptor", {**transaction, "memo": GEN("x", MAX_STRING_BYTES + 1)}, False,
      "transaction descriptor whose memo is beyond the size limit", "size-range"),
]
for v in bindingVectors:
    if "size" in v["description"] or "10,0" in v["description"] or "65,53" in v["description"]:
        w = expand(v["value"])
        try:
            if v["valueType"] == "bytes": assert len(base64.b64decode(w, validate=True)) == MAX_STRING_BYTES + 1
            elif v["valueType"] == "list(string)" and not all(isinstance(x, str) for x in w): pass
            else:
                check_sizes(w)
                assert v["valid"], v["description"]
        except FundsError as e: assert e.kind == v["errorKind"] == "size-range"

# ---------- example obligation nodes outside the main decision ----------
def example_obligation(d, inputs_wire, tag):
    """One obligation evaluated for other inputs, as IND1 would record it: its evaluation, nodes and node hash."""
    py = {i["inputName"]: from_wire(i["valueType"], inputs_wire[i["inputName"]]) for i in d["inputs"]}
    reason = kind = None
    try:
        res = ORACLES[d["id"]](py)
        assert not method_error(d, res)
        public, withheld = split_caveats(d, d["obligationType"], res)
        verdict = "NOT_MET" if res["verdict"] == "NOT_MET" else ("MET_WITH_CAVEATS" if public else "MET")
    except FundsError as e:  # an evaluation error: UNDETERMINED, with its reason code and errorKind
        res, public, withheld = None, [], {k: [] for k in WITHHELD_CLASSES}
        verdict, reason, kind = "UNDETERMINED", reason_for(e.kind), e.kind
    ex_nodes = []
    def add_leaf(t, c, cls):
        h = leaf_hash(t, c); ex_nodes.append({"nodeHash": h, "leafType": t, "content": c, "disclosureClass": cls}); return h
    def add_node(t, label, ch):
        ch = sorted(ch, key=digest_dec); h = node_hash(t, label, ch)
        ex_nodes.append({"nodeHash": h, "nodeType": t, "label": label, "childHashes": ch}); return h
    on, content = obligation_subtree(IND1, d, verdict, public, withheld, add_leaf, add_node, tag, reason, kind)
    e = {"obligationType": d["obligationType"], "obligationVersion": d["version"], "definitionDigest": def_digest(d),
         "obligationVerdict": verdict, "nodeHash": on}
    if "jurisdiction" in d: e["jurisdiction"] = d["jurisdiction"]
    if public: e["caveats"] = public
    if verdict == "NOT_MET": e["reasonCodes"] = ["obligation-not-met"]
    if verdict == "UNDETERMINED": e["reasonCodes"] = [reason]
    if kind: e["errorKind"] = kind
    out = {"definitionId": d["id"], "inputs": inputs_wire, "obligationEvaluation": e, "evaluationLeafContent": content, "nodes": ex_nodes}
    if res is not None: out["methodResult"] = res
    return out

# The cap obligation for KES 3,000.01: NOT_MET with a public caveat that says why.
notMetExample = {"description": "The program-cap obligation for a transfer of KES 3,000.01: NOT_MET, with a public caveat saying why",
                 **example_obligation(DEF_CAP, {"payment": funds_wire(KES(3000, 1, 2)), "cap": funds_wire(KES(3000))}, "not-met")}
assert notMetExample["obligationEvaluation"]["caveats"][0]["code"] == "fail:exceeds-program-cap"
# The proof-of-life obligation when the beneficiary was not verified: the reason is confidential, so the public record shows
# NOT_MET with fail:unspecified, and the reason is in the confidential withheld-caveats leaf.
withheldCaveatExample = {"description": "The proof-of-life obligation when the beneficiary was not verified: NOT_MET publicly with "
                                        "fail:unspecified; the reason fail:proof-of-life-not-verified is in the confidential withheld-caveats leaf",
                         **example_obligation(DEF_LIFE, {"lifeStatus": "not-verified", "lifeStatusAsOf": "2026-09-22T09:15:00Z",
                                                        "requestedAt": "2026-10-12T14:00:00Z"}, "withheld")}
wce = withheldCaveatExample["obligationEvaluation"]
assert wce["obligationVerdict"] == "NOT_MET" and [c["code"] for c in wce["caveats"]] == ["fail:unspecified"]
assert next(n for n in withheldCaveatExample["nodes"] if n.get("disclosureClass") == "confidential")["content"]["caveats"][0]["caveat"]["code"] == "fail:proof-of-life-not-verified"

# The personal typo guard when 100 times the usual amount is beyond the Funds range: no finding can be made.
# Every operator meets the same limit, so each records UNDETERMINED with limit-exceeded and errorKind funds-range.
limitExceededObligationExample = {
    "description": "The personal typo guard when 100 times the usual amount overflows the Funds range: UNDETERMINED with "
                   "limit-exceeded and errorKind funds-range, recorded in the obligation-evaluation leaf",
    **example_obligation(DEF_TYPO, {"payment": funds_wire(KES(1, 0, 2)), "usual": funds_wire(KES(INT64_MAX // 10, 0, 2))}, "limit")}
lee = limitExceededObligationExample["obligationEvaluation"]
assert lee["obligationVerdict"] == "UNDETERMINED" and lee["reasonCodes"] == ["limit-exceeded"] and lee["errorKind"] == "funds-range"
# The typo guard for one extra zero: MET_WITH_CAVEATS with a public review: caveat. Its provenance leaf names
# the payer's own opaque identifier, since a personal rule's authority is the payer.
personalRuleExample = {
    "description": "The personal typo guard for KES 28,500.00 where KES 285.00 is usual: MET_WITH_CAVEATS with review:over-10x-usual",
    **example_obligation(DEF_TYPO, {"payment": funds_wire(KES(28500, 0, 2)), "usual": funds_wire(KES(285, 0, 2))}, "typo")}
assert personalRuleExample["obligationEvaluation"]["obligationVerdict"] == "MET_WITH_CAVEATS"

# ---------- reference data vectors: datasets and jurisdiction groups bound from the network configuration ----------
def ref_vector(desc, d, requested_at, datasets, groups, expect):
    return {"description": desc, "definitionId": d["id"], "requestedAt": requested_at,
            "datasets": datasets, "jurisdictionGroups": groups, "expect": expect}
dataset_next = {**dataset_caps, "asOf": "2026-11-01T00:00:00Z", "validUntil": "2026-11-30T23:59:59Z", "value": funds_wire(KES(2500))}
REF_NEXT = {"datasetKey": "ke-g2p-program-cap", "digest": D(jcs(dataset_next))}
DATASETS.append(dataset_next)
referenceDataVectors = [
    ref_vector("Dataset named and valid at requestedAt", DEF_CAP, T0, DATASET_REFS, JURISDICTION_GROUPS, {"bound": True}),
    ref_vector("Dataset not named by the configuration", DEF_CAP, T0, [], JURISDICTION_GROUPS,
               {"obligationVerdict": "NOT_MET", "reasonCode": "reference-data-missing"}),
    ref_vector("Dataset expired at requestedAt", DEF_CAP, "2026-11-01T09:00:00Z", DATASET_REFS, JURISDICTION_GROUPS,
               {"obligationVerdict": "NOT_MET", "reasonCode": "evidence-expired"}),
    ref_vector("Dataset not yet valid at requestedAt", DEF_CAP, T0, [REF_NEXT], JURISDICTION_GROUPS,
               {"obligationVerdict": "NOT_MET", "reasonCode": "evidence-expired"}),
    ref_vector("The next edition, valid at its requestedAt", DEF_CAP, "2026-11-01T09:00:00Z", [REF_NEXT], JURISDICTION_GROUPS, {"bound": True}),
    ref_vector("Dataset digest that no retrievable dataset matches", DEF_CAP, T0,
               [{"datasetKey": "ke-g2p-program-cap", "digest": D(b"no such dataset")}], JURISDICTION_GROUPS,
               {"obligationVerdict": "UNDETERMINED", "reasonCode": "dataset-unavailable"}),
    ref_vector("Jurisdiction group defined", DEF_LIFE, T0, DATASET_REFS, JURISDICTION_GROUPS, {"bound": True}),
    ref_vector("Jurisdiction group not defined by the configuration", DEF_LIFE, T0, DATASET_REFS, [],
               {"obligationVerdict": "NOT_MET", "reasonCode": "reference-data-missing"}),
]

# ---------- code lists ----------
for d in (transaction, request, da_ind1, da_malformed, da_limit_ind1, party_data, party_data_reusable, quorum, *DEFS): check_codes(d)
for g in JURISDICTION_GROUPS:
    assert all(m in ISO3166_ALPHA2 for m in g["members"]) and g["name"].upper() not in ISO3166_ALPHA2
action_hash_input_with_code_lists = {"nonce": NONCE, "requestedAt": REQUESTED_AT, **REQUEST_FIELDS, "transactionDescriptor": transaction,
    "codeLists": [{"listType": "currency", "digest": DEFAULT_CODE_LISTS[1]["digest"],
                   "listUri": "https://registry.example/amma/code-lists/iso4217-2026-10-01.json"}]}

# ---------- verify everything ----------
for a in (da_ind1, da_ind2, da_mobile, da_presenting, party_data, party_data_reusable, da_malformed, da_limit_ind1, da_limit_ind2): di_verify(a, VM)
# Provenance: every definition carries the members its authority requires, and every commitment recomputes.
for d in DEFS + VECTOR_DEFS:
    for k in PROVENANCE_REQUIRED[d["authority"]]: assert k in d, (d["id"], k)
    if "interpretation" in d: assert d["interpretation"]["digest"] in INTERPRETATIONS
for rr in REVIEW_RECORDS:
    d = next(x for x in DEFS + VECTOR_DEFS if x["id"] == rr["definitionId"])
    salt = base64.urlsafe_b64decode(rr["salt"] + "=" * (-len(rr["salt"]) % 4))
    rec = base64.urlsafe_b64decode(rr["record"] + "=" * (-len(rr["record"]) % 4))
    assert any(r.get("reviewRecordDigest") == commitment(salt, rec) for r in d["reviews"])
for m in (request, response, network_config, conflict, history_sth, rcpt["signedTreeHead"]): msg_verify(m, VM)
for d in DEFS + VECTOR_DEFS: assert D(METHOD_SOURCES[d["method"]["methodDigest"]].encode("utf-8")) == d["method"]["methodDigest"]

# ---------- long-running operators: configuration selection and replay (re-checked in Go) ----------
def select_configuration(configs, requested_at):
    """The configuration in force for a request: the one with the latest effectiveFrom at or before requestedAt.
    effectiveFrom must increase strictly with configurationVersion. None: configuration-unavailable."""
    ordered = sorted(configs, key=lambda c: c["configurationVersion"])
    for a, b in zip(ordered, ordered[1:]):
        if not a["effectiveFrom"] < b["effectiveFrom"]: raise ValueError("effectiveFrom must increase with configurationVersion")
    in_force = [c for c in ordered if c["effectiveFrom"] <= requested_at]
    return in_force[-1]["configurationVersion"] if in_force else None

SELECTION_CONFIGS = [{"configurationVersion": 11, "effectiveFrom": "2026-10-01T00:00:00Z"},
                     {"configurationVersion": 12, "effectiveFrom": "2026-10-12T06:00:00Z"},
                     {"configurationVersion": 13, "effectiveFrom": "2026-10-12T15:00:00Z"}]
configurationSelectionVectors = []
for desc, configs, at in [
        ("the example request: version 12 is in force", SELECTION_CONFIGS, REQUESTED_AT),
        ("version 13 is held but not yet in force", SELECTION_CONFIGS, "2026-10-12T14:59:59Z"),
        ("exactly at effectiveFrom, the new version applies", SELECTION_CONFIGS, "2026-10-12T15:00:00Z"),
        ("a request just before a switch still uses the old version", SELECTION_CONFIGS, "2026-10-12T05:59:59.999Z"),
        ("before every held configuration: configuration-unavailable", SELECTION_CONFIGS, "2026-09-30T23:59:59Z"),
        ("only a scheduled configuration is held: configuration-unavailable", SELECTION_CONFIGS[2:], REQUESTED_AT)]:
    v = select_configuration(configs, at)
    configurationSelectionVectors.append({"description": desc, "configurations": configs, "requestedAt": at,
        "expect": {"configurationVersion": v} if v is not None else {"obligationVerdict": "UNDETERMINED", "reasonCode": "configuration-unavailable"}})
assert configurationSelectionVectors[0]["expect"] == {"configurationVersion": config_core["configurationVersion"]}
assert config_core["effectiveFrom"] == SELECTION_CONFIGS[1]["effectiveFrom"]
for bad in ([{"configurationVersion": 1, "effectiveFrom": "2026-10-02T00:00:00Z"}, {"configurationVersion": 2, "effectiveFrom": "2026-10-01T00:00:00Z"}],):
    try: select_configuration(bad, REQUESTED_AT); raise AssertionError("out-of-order effectiveFrom accepted")
    except ValueError: pass
configurationSelectionVectors.append({"description": "effectiveFrom not increasing with configurationVersion: the set is invalid",
    "configurations": [{"configurationVersion": 1, "effectiveFrom": "2026-10-02T00:00:00Z"}, {"configurationVersion": 2, "effectiveFrom": "2026-10-01T00:00:00Z"}],
    "requestedAt": REQUESTED_AT, "expect": {"invalid": True}})

def iso_add(t, seconds):
    return (datetime.datetime.fromisoformat(t.replace("Z", "+00:00")) + datetime.timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")

class ReplayGuard:
    """The replay rule. An operator keeps each (requesterId, nonce) it accepted, with the requestId and actionHash,
    until its requestedAt is more than the clock tolerance in the past. A request whose requestedAt is outside the
    tolerance of the operator's clock is request-time-out-of-range; a resend with the same requestId and actionHash
    is a retry, answered with the earlier response; any other reuse of a nonce is malformed-request. After losing
    its record, an operator refuses requests whose requestedAt is at most the tolerance after it resumed
    (replay-check-unavailable): it cannot know whether it has seen their nonces."""
    def __init__(self, tolerance, resumed_at=None):
        self.tol, self.resumed_at, self.seen = tolerance, resumed_at, {}
    def check(self, now, requester, nonce, request_id, action_hash, requested_at):
        t = lambda x: datetime.datetime.fromisoformat(x.replace("Z", "+00:00"))
        if abs((t(requested_at) - t(now)).total_seconds()) > self.tol: return "request-time-out-of-range"
        self.seen = {k: v for k, v in self.seen.items() if (t(now) - t(v[2])).total_seconds() <= self.tol}
        if self.resumed_at is not None and (t(requested_at) - t(self.resumed_at)).total_seconds() <= self.tol:
            return "replay-check-unavailable"
        prior = self.seen.get((requester, nonce))
        if prior is not None:
            return "retry" if prior[:2] == (request_id, action_hash) else "malformed-request"
        self.seen[(requester, nonce)] = (request_id, action_hash, requested_at)
        return "accepted"

TOL = 120
R1, R2 = "urn:amma:requester:alpha", "urn:amma:requester:beta"
replay_events = [
    # (description, operator clock, requester, nonce, requestId, actionHash, requestedAt)
    ("first request", "2026-10-12T14:00:01Z", R1, "n1", "urn:uuid:r1", "h1", "2026-10-12T14:00:00Z"),
    ("the same request again: a retry, answered with the earlier response", "2026-10-12T14:00:05Z", R1, "n1", "urn:uuid:r1", "h1", "2026-10-12T14:00:00Z"),
    ("the nonce reused for a different action", "2026-10-12T14:00:06Z", R1, "n1", "urn:uuid:r2", "h2", "2026-10-12T14:00:06Z"),
    ("the same nonce from another requester is not a reuse", "2026-10-12T14:00:07Z", R2, "n1", "urn:uuid:r3", "h3", "2026-10-12T14:00:07Z"),
    ("the first request replayed after the tolerance has passed", "2026-10-12T14:02:01Z", R1, "n1", "urn:uuid:r1", "h1", "2026-10-12T14:00:00Z"),
    ("a new nonce", "2026-10-12T14:02:02Z", R1, "n2", "urn:uuid:r4", "h4", "2026-10-12T14:02:00Z"),
]
guard = ReplayGuard(TOL)
replayVectors = {"clockToleranceSeconds": TOL, "sequences": []}
seq = []
for desc, now, req, nonce, rid, ah, at in replay_events:
    seq.append({"description": desc, "operatorTime": now, "requesterId": req, "nonce": nonce, "requestId": rid,
                "actionHash": ah, "requestedAt": at, "expect": guard.check(now, req, nonce, rid, ah, at)})
assert [e["expect"] for e in seq] == ["accepted", "retry", "malformed-request", "accepted", "request-time-out-of-range", "accepted"]
replayVectors["sequences"].append({"description": "An operator with its full record of nonces", "events": seq})
RESUMED = "2026-10-12T14:10:00Z"
guard = ReplayGuard(TOL, RESUMED)
seq = []
for desc, now, req, nonce, rid, ah, at in [
        ("sent before the restart, arriving just after it", "2026-10-12T14:10:01Z", R1, "n7", "urn:uuid:r7", "h7", "2026-10-12T14:09:30Z"),
        ("requestedAt exactly the tolerance after resuming", "2026-10-12T14:12:00Z", R1, "n8", "urn:uuid:r8", "h8", "2026-10-12T14:12:00Z"),
        ("requestedAt more than the tolerance after resuming", "2026-10-12T14:12:01Z", R1, "n9", "urn:uuid:r9", "h9", "2026-10-12T14:12:01Z"),
        ("a request seen before the restart cannot pass both checks", "2026-10-12T14:12:02Z", R1, "n7", "urn:uuid:r7", "h7", "2026-10-12T14:09:30Z")]:
    seq.append({"description": desc, "operatorTime": now, "requesterId": req, "nonce": nonce, "requestId": rid,
                "actionHash": ah, "requestedAt": at, "expect": guard.check(now, req, nonce, rid, ah, at)})
assert [e["expect"] for e in seq] == ["replay-check-unavailable", "replay-check-unavailable", "accepted", "request-time-out-of-range"]
replayVectors["sequences"].append({"description": "An operator that lost its record of nonces and resumed at " + RESUMED,
                                   "resumedAt": RESUMED, "events": seq})

INTERPRETATION_DOCS = [{"digest": k, "mediaType": "text/markdown", "document": b64u(v)} for k, v in INTERPRETATIONS.items()]

# ---------- two more complete decisions: a simple MET and a NOT_MET with a public fail: reason ----------
# Each is another transfer in the same batch, to a different beneficiary, under the same network configuration
# and definitions. The functions above read the action from module globals, so each example swaps them in,
# builds and signs, and restores them.
def decision_example(description, amount, receiver_id, requested_at, nonce_seed, request_id, artifact_id,
                     reusable_id, bound_id, life_seed, verified_at):
    g = globals()
    keep = ("transaction", "ACTION_HASH", "REQUESTED_AT", "PARTY_DATA_ATTESTATIONS", "NONCE", "RESULTS", "VERDICT")
    saved = {k: g[k] for k in keep}
    try:
        tx = json.loads(json.dumps(saved["transaction"]))
        tx["amount"] = funds_wire(amount)
        tx["receiver"] = {**tx["receiver"], "id": receiver_id}
        assert transaction_amount_valid(amount)
        nonce = "u" + b64u(sha(nonce_seed.encode())[:16])
        ahi = {"nonce": nonce, "requestedAt": requested_at, **REQUEST_FIELDS, "transactionDescriptor": tx}
        ah = D(jcs(ahi))
        raw = ('{"lifeStatus":"verified","verifiedAt":"%s"}' % verified_at).encode()
        salt = sha(life_seed.encode())[:16]
        reusable = di_sign({
            "@context": CTX, "id": reusable_id, "type": ["VerifiableCredential", "PartyDataAttestation"], "issuer": MOBILE.id,
            "validFrom": "2026-10-12T13:58:31Z", "validUntil": "2026-10-12T14:30:00Z",
            "credentialSubject": {"id": receiver_id,
                "partyData": [{"key": "eligibility", "valueType": "string", "value": "eligible", "asOf": "2026-10-01T00:00:00Z"},
                              {"key": "proof-of-life", "valueType": "string", "value": "verified", "asOf": verified_at,
                               "evidenceDigest": commitment(salt, raw), "evidenceSource": "example:proof-of-life"}],
                "historyTreeHead": history_sth_early}}, MOBILE, "2026-10-12T13:58:31Z")
        bound = di_sign({
            "@context": CTX, "id": bound_id, "type": ["VerifiableCredential", "PartyDataAttestation"], "issuer": MOBILE.id,
            "validFrom": iso_add(requested_at, -1), "validUntil": iso_add(requested_at, 900),
            "credentialSubject": {"id": receiver_id, "actionHash": ah,
                "partyData": [{"key": "payments-this-cycle", "valueType": "int", "value": "0", "aggregation": "customer"}],
                "historyTreeHead": history_sth}}, MOBILE, iso_add(requested_at, -1))
        g.update(transaction=tx, ACTION_HASH=ah, REQUESTED_AT=requested_at, PARTY_DATA_ATTESTATIONS=[bound, reusable], NONCE=nonce)
        g["RESULTS"] = evaluate_all()
        g["VERDICT"] = aggregate([v for d, v, p, w in g["RESULTS"]], [c for d, v, p, w in g["RESULTS"] for c in p])
        tree = build_tree(IND1)
        req = msg_sign({
            "type": "EvaluationRequest", "requestId": request_id, "correlationId": CORR, "nonce": nonce,
            "requestedAt": requested_at, **REQUEST_FIELDS, "transactionDescriptor": tx, "references": references,
            "presentingOperator": TREASURY.id, "requesterId": tx["sender"]["id"], "configurationDigest": CONFIG_DIGEST},
            TREASURY, requested_at)
        ts = iso_add(requested_at, 1)
        artifact = di_sign({
            "@context": CTX, "id": artifact_id, "type": ["VerifiableCredential", "DecisionArtifact"],
            "issuer": IND1.id, "validFrom": ts, "validUntil": iso_add(requested_at, 900),
            "credentialSchema": {"id": SCHEMA_ID, "type": "JsonSchema"},
            "credentialSubject": {
                "verdict": g["VERDICT"], **({"caveats": tree["caveats"]} if tree["caveats"] else {}),
                **({"reasonCodes": ["obligation-not-met"]} if g["VERDICT"] == "NOT_MET" else {}),
                "actionHash": ah, "rootHash": tree["root"], "inputsHash": tree["inputs"],
                "obligationsHash": tree["obligations"], "nonce": nonce, "correlationId": CORR, "requestedAt": requested_at,
                "evaluationTimestamp": ts, "timeSource": "operator-log", "conformanceLevel": "networked", **REQUEST_FIELDS,
                "operatorRole": "independent", "presentingOperator": TREASURY.id, "jurisdictions": ["KE"],
                "transactionDescriptor": tx, "obligationsEvaluated": tree["evaluations"], "references": references,
                "configurationDigest": CONFIG_DIGEST}}, IND1, ts)
        return {"description": description, "evaluationRequest": req, "actionHashInput": ahi,
                "partyDataAttestations": [bound, reusable],
                "partyDataEvidence": [{"attestationId": reusable_id, "key": "proof-of-life", "salt": b64u(salt),
                                       "evidenceMediaType": "application/json", "evidence": b64u(raw)}],
                "evidenceTree": tree["nodes"], "decisionArtifact": artifact}
    finally:
        g.update(saved)

metDecisionExample = decision_example(
    "A simple MET decision: a transfer of KES 2,500.00, below 90% of the program cap, to an eligible beneficiary "
    "whose proof of life is current and who has not been paid this cycle. Every obligation is met with no public caveat.",
    KES(2500, 0, 2), "urn:amma:party:2b9e0c74a1", "2026-10-12T14:20:00Z", "example-nonce-met",
    "urn:uuid:21212121-3434-4545-8656-676767676767", "urn:uuid:4f5e6d7c-8b9a-4c0d-9e1f-203142536475",
    "urn:uuid:6a7b8c9d-0e1f-4a2b-8c3d-4e5f60718293", "urn:uuid:7b8c9d0e-1f2a-4b3c-9d4e-5f6071829304",
    "example-proof-of-life-salt-met", "2026-09-25T10:00:00Z")
notMetDecisionExample = decision_example(
    "A NOT_MET decision with a public reason: a transfer of KES 3,000.01, above the program cap of KES 3,000. The cap "
    "obligation is NOT_MET with the public caveat fail:exceeds-program-cap; every other obligation is met.",
    KES(3000, 1, 2), "urn:amma:party:91d4f6a0c3", "2026-10-12T14:25:00Z", "example-nonce-not-met",
    "urn:uuid:31313131-4545-4656-8767-787878787878", "urn:uuid:5a6b7c8d-9e0f-4a1b-8c2d-3e4f50617283",
    "urn:uuid:8c9d0e1f-2a3b-4c4d-8e5f-607182930415", "urn:uuid:9d0e1f2a-3b4c-4d5e-9f60-718293041526",
    "example-proof-of-life-salt-not-met", "2026-09-28T11:30:00Z")
_met = metDecisionExample["decisionArtifact"]["credentialSubject"]
assert _met["verdict"] == "MET" and "caveats" not in _met and "reasonCodes" not in _met
_nm = notMetDecisionExample["decisionArtifact"]["credentialSubject"]
assert _nm["verdict"] == "NOT_MET" and _nm["reasonCodes"] == ["obligation-not-met"]
assert [c["code"] for c in _nm["caveats"]] == ["fail:exceeds-program-cap"]
for _e in (metDecisionExample, notMetDecisionExample):
    di_verify(_e["decisionArtifact"], VM)
    for _a in _e["partyDataAttestations"]: di_verify(_a, VM)
    msg_verify(_e["evaluationRequest"], VM)

examples = {
    "_comment": "© 2026 SettleVIA Inc. SPDX-License-Identifier: W3C-20150513. AMMA v0.7 test vectors, produced by ammaBuildExamples-v0.7.py. TEST KEYS ONLY: every key derives from sha256 of a published seed (AMMA-TEST-ONLY-NOT-FOR-USE-<operator>), so its private key is public; never use or reuse these keys outside these vectors. "
                "A value written {\"$generate\": {...}} stands for a large string or list (see GEN in the build script) "
                "and is expanded before use. "
                "All proofs use eddsa-jcs-2022 and verify. Every CEL method, library vector and profile vector is "
                "re-checked in cel-go, and every interchange vector, provenance leaf and commitment in Go, by ammaCelCheck-v0.7.go.",
    "keys": {o.id: o.jwk for o in ALL},
    "networkConfiguration": network_config,
    "datasets": DATASETS,
    "obligationDefinitions": DEFS,
    "methodSources": [{"methodDigest": k, "expression": v} for k, v in METHOD_SOURCES.items()],
    "vectorOnlyDefinitions": VECTOR_DEFS,
    "defaultCodeLists": DEFAULT_CODE_LISTS,
    "actionHashInputWithCodeLists": action_hash_input_with_code_lists,
    "partyDataAttestations": PARTY_DATA_ATTESTATIONS,
    "partyDataEvidence": party_data_evidence,
    "evaluationRequest": request,
    "actionHashInput": action_hash_input,
    "evidenceTree": nodes,
    "decisionArtifact": da_ind1,
    "metDecisionExample": metDecisionExample,
    "notMetDecisionExample": notMetDecisionExample,
    "evaluationResponse": response,
    "quorumPresentation": quorum,
    "presentingOperatorArtifact": da_presenting,
    "malformedRequestArtifact": da_malformed,
    "malformedRequestEvidenceTree": malformed_tree,
    "operatorProfile": profile,
    "verdictConflictReport": conflict,
    "notMetObligationExample": notMetExample,
    "withheldCaveatExample": withheldCaveatExample,
    "personalRuleExample": personalRuleExample,
    "limitExceededObligationExample": limitExceededObligationExample,
    "limitExceededRequest": {"description": "A batch whose total is beyond the Funds range: two independent operators' "
                                            "UNDETERMINED limit-exceeded artifacts and the Quorum Presentation that carries the code",
                             "rawRequest": raw_limit.decode("utf-8"), "decisionArtifacts": [da_limit_ind1, da_limit_ind2],
                             "evidenceTree": limit_tree, "quorumPresentation": limit_quorum},
    "interpretations": INTERPRETATION_DOCS,
    "reviewRecords": REVIEW_RECORDS,
    "interchangeVectors": interchangeVectors,
    "referenceDataVectors": referenceDataVectors,
    "fundsLibraryVectors": fundsLibraryVectors,
    "methodVectors": methodVectors,
    "appliesWhenVectors": appliesWhenVectors,
    "profileVectors": profileVectors,
    "bindingVectors": bindingVectors,
    "configurationSelectionVectors": configurationSelectionVectors,
    "replayVectors": replayVectors,
    "keyValidityVectors": keyValidityVectors,
    "jcsVectors": jcsVectors,
    "limits": {"maxListItems": MAX_LIST_ITEMS, "maxStringBytes": MAX_STRING_BYTES, "maxComprehensionDepth": MAX_COMPREHENSION_DEPTH,
               "maxSourceBytes": 16384, "maxScale": MAX_SCALE},
}

if SCHEMA_PATH:
    try:
        import jsonschema
        from referencing import Registry, Resource
        schema = json.load(open(SCHEMA_PATH))
        reg = Registry().with_resource(schema["$id"], Resource.from_contents(schema))
        def validate(instance, ref):
            jsonschema.Draft202012Validator({"$ref": schema["$id"] + "#/$defs/" + ref}, registry=reg).validate(instance)
        for a in (da_ind1, da_ind2, da_mobile, da_presenting, da_malformed, da_limit_ind1, da_limit_ind2): validate(a, "DecisionArtifact")
        validate(quorum, "QuorumPresentation")
        validate(limit_quorum, "QuorumPresentation")
        for n in limit_tree: validate(n, "EvidenceTreeNode")
        for ex in (personalRuleExample, limitExceededObligationExample):
            validate(ex["obligationEvaluation"], "ObligationEvaluation")
            for n in ex["nodes"]: validate(n, "EvidenceTreeNode")
        for rr in REVIEW_RECORDS: validate(rr, "ReviewRecord")
        for idoc in INTERPRETATION_DOCS: validate(idoc, "InterpretationDocument")
        for a in PARTY_DATA_ATTESTATIONS: validate(a, "PartyDataAttestation")
        for e in (metDecisionExample, notMetDecisionExample):
            validate(e["decisionArtifact"], "DecisionArtifact")
            validate(e["actionHashInput"], "ActionHashInput")
            for a in e["partyDataAttestations"]: validate(a, "PartyDataAttestation")
            for pe in e["partyDataEvidence"]: validate(pe, "PartyDataEvidence")
            for n in e["evidenceTree"]: validate(n, "EvidenceTreeNode")
        for pe in party_data_evidence: validate(pe, "PartyDataEvidence")
        for n in malformed_tree: validate(n, "EvidenceTreeNode")
        # the root validates every document type
        rootv = jsonschema.Draft202012Validator(schema, registry=reg)
        for doc in (da_ind1, da_malformed, quorum, party_data, party_data_reusable, *DEFS, network_config, *DATASETS, *CODE_LISTS):
            rootv.validate(doc)
        def must_fail(instance, ref, why):
            try:
                validate(instance, ref)
            except jsonschema.ValidationError:
                return
            raise AssertionError("schema accepted: " + why)
        # provenance requirements by authority
        must_fail({k: v for k, v in DEF_ELIG.items() if k != "interpretation"}, "ObligationDefinition", "a regulation without interpretation")
        must_fail({k: v for k, v in DEF_ELIG.items() if k != "reviews"}, "ObligationDefinition", "a regulation without reviews")
        must_fail({k: v for k, v in DEF_ELIG.items() if k != "sourceProvisions"}, "ObligationDefinition", "a regulation without sourceProvisions")
        must_fail({k: v for k, v in DEF_CAP.items() if k != "sourceProvisions"}, "ObligationDefinition", "a budget rule without sourceProvisions")
        validate({k: v for k, v in DEF_CAP.items() if k not in ("interpretation", "reviews")}, "ObligationDefinition")
        must_fail({**DEF_ELIG, "sourceProvisions": []}, "ObligationDefinition", "an empty sourceProvisions")
        must_fail({**DEF_ELIG, "reviews": [{"reviewedBy": "urn:amma:authority:x"}]}, "ObligationDefinition", "a review without reviewedAt")
        must_fail({**DEF_ELIG, "interpretation": {"uri": "https://registry.example/x"}}, "ObligationDefinition", "an interpretation without digest")
        validate({**DEF_TYPO}, "ObligationDefinition")
        # errorKind only with method-error or limit-exceeded
        must_fail({**notMetExample["obligationEvaluation"], "errorKind": "funds-range"}, "ObligationEvaluation", "errorKind on NOT_MET")
        must_fail({k: v for k, v in lee.items() if k != "errorKind"}, "ObligationEvaluation", "limit-exceeded without errorKind")
        must_fail({**lee, "errorKind": "currency-mismatch"}, "ObligationEvaluation", "limit-exceeded with a non-limit errorKind")
        must_fail({**lee, "reasonCodes": ["method-error"]}, "ObligationEvaluation", "method-error with a limit errorKind")
        must_fail({**da_limit_ind1["credentialSubject"], "verdict": "NOT_MET"}, "DecisionSubject", "limit-exceeded with NOT_MET")
        no_until = {k: v for k, v in party_data_reusable.items() if k != "validUntil"}
        must_fail(no_until, "PartyDataAttestation", "a reusable attestation without validUntil")
        life_in = DEF_LIFE["inputs"][0]
        must_fail({k: v for k, v in life_in.items() if k != "party"}, "ObligationInput", "a party-data input without party")
        must_fail({**DEF_LIFE["inputs"][1], "valueType": "string"}, "ObligationInput", "field asOf with a non-timestamp valueType")
        must_fail({**DEF_LIFE["inputs"][2], "party": "sender"}, "ObligationInput", "party on a non-party-data input")
        must_fail({**DEF_LIFE["inputs"][2], "valueType": "string"}, "ObligationInput", "request input that is not a timestamp")
        must_fail({k: v for k, v in DEF_LIFE.items() if k != "@context"}, "ObligationDefinition", "a definition without @context")
        must_fail({**da_ind1["credentialSubject"], "conformanceLevel": 3}, "DecisionSubject", "a numeric conformance level")
        bad_item = dict(party_data_reusable["credentialSubject"]["partyData"][1]); bad_item.pop("evidenceSource")
        must_fail(bad_item, "PartyDataItem", "evidenceDigest without evidenceSource")
        validate(network_config, "NetworkConfiguration")
        for ds in DATASETS: validate(ds, "Dataset")
        for n in notMetExample["nodes"] + withheldCaveatExample["nodes"]: validate(n, "EvidenceTreeNode")
        validate(wce, "ObligationEvaluation")
        must_fail({**DEF_CAP, "caveatCodes": [{"code": "exceeds-program-cap"}]}, "ObligationDefinition", "a caveat code without a prefix")
        must_fail({**DEF_CAP, "caveatCodes": [{"code": "fail:unspecified"}]}, "ObligationDefinition", "a definition declaring fail:unspecified")
        must_fail({**DEF_CAP, "caveatCodes": [{"code": "fail:x", "disclosureClass": "restricted"}]}, "ObligationDefinition", "restricted without recipients")
        must_fail({**DEF_CAP, "caveatCodes": [{"code": "fail:x", "recipients": ["urn:amma:authority:ke-frc"]}]}, "ObligationDefinition", "recipients on a non-restricted caveat")
        validate({**DEF_CAP, "caveatCodes": [{"code": "review:x", "disclosureClass": "restricted", "recipients": ["urn:amma:authority:ke-frc"]}]}, "ObligationDefinition")
        must_fail({"inputName": "approval", "source": "request", "key": "approval", "valueType": "timestamp"}, "ObligationInput", "a request key with the wrong valueType")
        must_fail({"inputName": "x", "source": "transaction", "key": "amount", "valueType": "Funds", "aggregation": "customer"}, "ObligationInput", "aggregation on a non-party-data input")
        must_fail({k: v for k, v in da_ind1["credentialSubject"].items() if k != "configurationDigest"} | {"conformanceLevel": "standalone"},
                  "DecisionSubject", "a standalone artifact without configurationDigest")
        must_fail({k: v for k, v in wce.items() if k != "caveats"}, "ObligationEvaluation", "a NOT_MET obligation without public caveats")
        validate(action_hash_input, "ActionHashInput")
        validate(action_hash_input_with_code_lists, "ActionHashInput")
        for l in CODE_LISTS: validate(l, "CodeList")
        assert schema["$defs"]["DefaultCodeLists"]["const"] == DEFAULT_CODE_LISTS, "schema DefaultCodeLists out of date"
        assert schema["$defs"]["DefaultCurrencyCodes"]["enum"] == sorted(ISO4217_MINOR_UNITS), "schema DefaultCurrencyCodes out of date"
        assert schema["$defs"]["DefaultCountryCodes"]["enum"] == sorted(ISO3166_ALPHA2), "schema DefaultCountryCodes out of date"
        for d in VECTOR_DEFS: validate(d, "ObligationDefinition")
        # caveats: required with MET_WITH_CAVEATS and NOT_MET, absent with MET and UNDETERMINED
        nm = notMetExample["obligationEvaluation"]
        validate(nm, "ObligationEvaluation")
        for bad in ({**nm, "obligationVerdict": "MET"}, {**nm, "obligationVerdict": "UNDETERMINED"},
                    {k: v for k, v in nm.items() if k not in ("caveats", "reasonCodes")} | {"obligationVerdict": "MET_WITH_CAVEATS"}):
            try:
                validate(bad, "ObligationEvaluation")
            except jsonschema.ValidationError:
                continue
            raise AssertionError("schema accepted an invalid caveat placement: " + bad["obligationVerdict"])
        validate({k: v for k, v in nm.items() if k != "reasonCodes"} | {"obligationVerdict": "MET_WITH_CAVEATS"}, "ObligationEvaluation")
        for b in bindingVectors:
            if b["valid"]: validate({"key": "k", "valueType": b["valueType"], "value": expand(b["value"])}, "PartyDataItem")
        validate(rcpt, "LogReceipt")
        for d in DEFS: validate(d, "ObligationDefinition")
        for ms in examples["methodSources"]: validate(ms, "MethodSource")
        validate(transaction["amount"], "Funds")
        for n in nodes: validate(n, "EvidenceTreeNode")
        for v in fundsLibraryVectors:
            if "funds" in v["expect"]: validate(v["expect"]["funds"], "Funds")
        import os
        fpath = os.path.join(os.path.dirname(os.path.abspath(SCHEMA_PATH)), "ammaFunctions-v0.7.json")
        if os.path.exists(fpath):
            fschema = json.load(open(fpath))
            freg = reg.with_resource(fschema["$id"], Resource.from_contents(fschema))
            def fvalidate(instance, ref):
                jsonschema.Draft202012Validator({"$ref": fschema["$id"] + "#/$defs/" + ref}, registry=freg).validate(instance)
            fvalidate(request, "EvaluationRequest")
            for e in (metDecisionExample, notMetDecisionExample): fvalidate(e["evaluationRequest"], "EvaluationRequest")
            fvalidate(response, "EvaluationResponse")
            fvalidate(profile, "OperatorProfile")
            fvalidate(conflict, "VerdictConflictReport")
            fvalidate(msg_sign({"type": "PartyDataResponse", "requestId": "urn:uuid:33333333-4444-4555-8666-777777777777",
                                "status": "supplied", "attestations": PARTY_DATA_ATTESTATIONS}, MOBILE, "2026-10-12T13:59:59Z"),
                      "PartyDataResponse")
            fvalidate(msg_sign({"type": "EvidenceLookupResponse", "requestId": "urn:uuid:22222222-3333-4444-8555-666666666666",
                                "status": "found", "decisionArtifacts": [da_ind1], "nodes": nodes, "obligationDefinitions": DEFS,
                                "methodSources": examples["methodSources"], "partyDataAttestations": PARTY_DATA_ATTESTATIONS,
                                "partyDataEvidence": party_data_evidence, "datasets": DATASETS[:1],
                                "interpretations": INTERPRETATION_DOCS, "reviewRecords": REVIEW_RECORDS,
                                "logReceipts": [rcpt]}, IND1, "2026-10-12T14:10:00Z"), "EvidenceLookupResponse")
            print("functions schema ok")
        print("schema ok")
    except ImportError:
        print("jsonschema not installed; schema validation skipped")

json.dump(examples, open(OUT, "w"), indent=2, ensure_ascii=False)

# ---------- ammaverify test data: taken from the examples, plus deliberately tampered copies ----------
# Written next to the examples file, in ammaverify/testdata, so that the verifier's test artifacts are rebuilt
# with every build and can never drift from the examples. The reference files are exact copies of objects in
# the examples; ammaverify's tests check that they still are.
def write_testdata(base_dir):
    td = os.path.join(base_dir, "ammaverify", "testdata")
    def put(rel, obj):
        path = os.path.join(td, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(obj, f, indent=2, ensure_ascii=False)
            f.write("\n")
    def copy(o): return json.loads(json.dumps(o))

    keys = {}
    for o in ALL:
        keys[o.id] = [o.jwk] + ([IND1_RETIRED_JWK] if o is IND1 else [])
    put("keys.json", keys)

    ex = examples
    lim = ex["limitExceededRequest"]
    put("reference/met-with-caveats.json", ex["decisionArtifact"])
    put("reference/met-with-caveats.evidence-tree.json", ex["evidenceTree"])
    put("reference/not-met-malformed-request.json", ex["malformedRequestArtifact"])
    put("reference/not-met-malformed-request.evidence-tree.json", ex["malformedRequestEvidenceTree"])
    put("reference/undetermined-limit-exceeded.json", lim["decisionArtifacts"][0])
    put("reference/undetermined-limit-exceeded.evidence-tree.json", lim["evidenceTree"])
    put("reference/met.json", ex["metDecisionExample"]["decisionArtifact"])
    put("reference/met.evidence-tree.json", ex["metDecisionExample"]["evidenceTree"])
    put("reference/not-met-public-reason.json", ex["notMetDecisionExample"]["decisionArtifact"])
    put("reference/not-met-public-reason.evidence-tree.json", ex["notMetDecisionExample"]["evidenceTree"])
    put("reference/quorum-presentation.json", ex["quorumPresentation"])
    put("reference/quorum-presentation-limit-exceeded.json", lim["quorumPresentation"])

    # Tampered Decision Artifacts: each changes one thing after signing, so each must fail verification.
    ref = ex["decisionArtifact"]
    def tamper(name, change):
        a = copy(ref); change(a); assert a != ref, name; put("tampered/" + name + ".json", a)
    def set_cap(a): a["credentialSubject"]["caveats"][0]["parameters"]["capAmount"] = "30000"
    def flip(a): a["credentialSubject"]["verdict"] = "MET"
    def drop(a): a["credentialSubject"]["caveats"] = []
    def swap(a): a["credentialSubject"]["actionHash"] = ex["malformedRequestArtifact"]["credentialSubject"]["actionHash"]
    def reissue(a): a["issuer"] = IND2.id
    def predate(a): a["proof"]["created"] = "2025-06-01T00:00:00Z"
    def badsig(a):
        pv = a["proof"]["proofValue"]; a["proof"]["proofValue"] = pv[:-4] + ("2222" if pv[-4:] != "2222" else "3333")
    for name, change in [("altered-caveat-amount", set_cap), ("flipped-verdict", flip), ("removed-caveat", drop),
                         ("swapped-action-hash", swap), ("wrong-issuer", reissue), ("signed-before-key-valid", predate),
                         ("bad-signature", badsig)]:
        tamper(name, change)
    tree = copy(ex["evidenceTree"]); tree[0]["content"]["_tampered"] = True
    put("tampered/met-with-caveats.altered-evidence-tree.json", tree)

    # Tampered Quorum Presentations.
    qp = ex["quorumPresentation"]
    q = copy(qp); q["overallVerdict"] = "MET"; put("tampered/quorum-presentation-wrong-overall-verdict.json", q)
    q = copy(qp); q["coverage"][0]["operators"][1] = MOBILE.id
    put("tampered/quorum-presentation-home-operator-in-coverage.json", q)
    q = copy(qp); q["verifiableCredential"][0]["credentialSubject"]["verdict"] = "MET"
    put("tampered/quorum-presentation-altered-artifact.json", q)

write_testdata(os.path.dirname(os.path.abspath(OUT)))
print("action", ACTION_HASH); print("root", TREES[IND1.id]["root"]); print("verdict", VERDICT); print("ok")
