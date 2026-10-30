<!-- © 2026 SettleVIA Inc. SPDX-License-Identifier: W3C-20150513 -->

# Encoding financial rules as AMMA obligations

Ten structural categories of financial law, how each maps onto AMMA 0.7 obligation definitions, and a worked
example for each, drawn from international instruments including UNCITRAL texts, FATF Recommendations, the
OECD Model Tax Convention, Basel standards, and EU law.

*Prepared 28 October 2026 against AMMA 0.6 and revised 29 October 2026 for AMMA 0.7. Every example
method was validated, bound and evaluated with cel-go v0.26.1 through the reference Go package (the static
validation, including `comprehension-depth`, the Funds library, input binding and Result mapping), and
every test vector below was reproduced with it. Under 0.7, every definition was re-validated against the
0.7 schema, every `methodDigest` and interpretation digest was recomputed, and every method and
`appliesWhen` condition passed the static validation of `ammav07`. AMMA 0.7 does not change the CEL
profile, the Funds library or input binding, so the test vectors' results are unchanged. Rule summaries
are paraphrases. Anyone encoding a rule for production should work from the authentic text.*

## Contents

1. [The taxonomy at a glance](#1-the-taxonomy-at-a-glance)
2. [Conventions used in the examples](#2-conventions-used-in-the-examples)
3. [The ten categories](#3-the-ten-categories)
4. [References](#4-references)

## 1. The taxonomy at a glance

The categories are organized based on what an obligation needs as input and what kind of finding it
produces, not by area of law. Structure decides the encoding: a cash-reporting threshold and a
pension-contribution cap come from unrelated laws but are built the same way, whereas a sanctions
screen and a structuring check are both anti-money-laundering rules yet are built with completely
different obligation structures.

| # | Category | Literal or heuristic | Inputs | Typical Output | Example |
|---|---|---|---|---|---|
| 1 | Point thresholds | Literal | The action's amount | MET with a `duty:` caveat | FATF R.22: dealers in precious metals and stones, cash ≥ USD/EUR 15,000 |
| 2 | Hard caps and prohibitions | Literal | The action's amount | NOT_MET with a `fail:` caveat above the cap | EU AMLR art. 80: cash payments above EUR 10,000 |
| 3 | Aggregate and windowed limits | Literal, stateful | Attested totals or counts over a window | NOT_MET with a `fail:` caveat naming the limit exceeded | PSD2 RTS art. 16: low-value SCA exemption |
| 4 | Party-status rules | Literal (matching can be fuzzy) | Attested facts about the parties | NOT_MET with a `fail:` caveat for a prohibited or wrong party | FATF R.6 / UN sanctions screening; UN Assignment Convention art. 17 |
| 5 | Preconditions and evidence | Literal | Proof that something exists or holds | NOT_MET with a `fail:` caveat naming the missing proof | UNCITRAL MLETR arts. 10–11: control of an electronic transferable record |
| 6 | Information that must travel | Literal | Which data fields accompany the payment | NOT_MET with a `fail:` caveat counting the missing fields | FATF R.16 (revised 2025): payment transparency |
| 7 | Computed effects | Literal, arithmetic | Amounts and rates | NOT_MET with a `fail:` caveat saying which check failed | OECD Model Tax Convention art. 11(2): interest withholding cap |
| 8 | Temporal and consequential duties | Literal, future-facing | Attested times and deadlines | MET with a `duty:` caveat carrying a deadline | UNCITRAL Model Law on International Credit Transfers art. 11 |
| 9 | Behavioral and intent rules | Heuristic only | Attested behavior over a window | MET with a `review:` caveat; never NOT_MET | Structuring around FATF thresholds |
| 10 | Typology and red-flag scoring | Heuristic only | Many weak indicators and weights | MET with a `review:` caveat; never NOT_MET | FATF typology indicators and R.19 high-risk jurisdictions |

The line between categories 1–8 and 9–10 matters most. Obligations in categories 9 and 10 turn on purpose
or pattern, which no deterministic method can decide. AMMA only records **indicators** that suggest
a breach more likely, and those may not be expressed as NOT_MET: one heuristic false positive should not generate a finding by itself.

## 2. Conventions used in the examples

**Findings.** An AMMA  method returns `MET` or `NOT_MET`, with caveats allowed on either. Caveats on
MET qualify a met obligation; caveats on NOT_MET say why it was not met.  The examples use the vocabulary in four ways, and every NOT_MET in them carries a caveat:

| Finding | Meaning in these examples |
|---|---|
| `NOT_MET` + `fail:` caveat | The action, as described, does not satisfy a literal rule. The caveat names the condition that failed, such as `fail:sca-required` with `failedCondition: amount-over-30`. |
| `MET` + `duty:` caveat | The action is permitted, but it triggers a duty (e.g. identify the customer, report, execute by a deadline). |
| `MET` + `review:` caveat | A heuristic indicator fired. A person or process should review. |
| `MET` + `info:` caveat | Something worth recording, such as which exemption was relied on. |

AMMA makes the prefixes part of the standard: every caveat code carries one, and the prefix fixes
the verdicts it may appear with (`fail:` only with NOT_MET, `review:` only with MET, `duty:` and `info:`
with either). A NOT_MET can therefore also carry a duty as in the sanctions example.

**Who sees a caveat.** Each definition declares the disclosure class of every caveat code it may emit.
A caveat is confidential unless declared otherwise. These examples declare literal failures, duties
and information `public`, and declare review flags and the sanctions findings `restricted` to the
financial intelligence unit. Only public caveats appear in a Decision Artifact, and only they make a
verdict MET_WITH_CAVEATS. A NOT_MET whose reasons are all withheld shows publicly as
`fail:unspecified`, which also accompanies ordinary failures, so nothing tips off the party concerned.
The test vectors show what each method returns, before any caveat is withheld.

**Party data.** Each party-data input names the `party` (`sender` or `receiver`) whose home operator
attests the value, and a `key`. An input with `field: "asOf"` reads when the value was observed rather
than the value itself, and an input with source `request` reads the request's `requestedAt`; the
sanctions example uses both to check freshness. Inputs with source `request` can also read `mode`,
`initiation`, `approval` and `initiator`.  An applied exchange rate is party data too: the rate the home operator
applies, which the conversion example reads.

**Registry values.** Thresholds, lists and weights are `registry` inputs pinned by `valueDigest`, so
the exact value used is part of the definition and is recorded in a `registry-input` evidence leaf.
Changing a value means publishing a new definition version. Reference data that changes more often,
such as the FATF list of high-risk jurisdictions in category 10, is a `dataset`: the definition names
only its key, and the network configuration names the edition in force by digest. There is no default
edition, so a network that has not named one fails the obligation rather than applying a stale list.
Groups of jurisdictions, such as the EU, are defined the same way, in the network configuration.

**Rail labels.** The transaction descriptor has no channel field, so the examples rely on the rail
labels AMMA recommends for channels: `CASH`, `CARD-PRESENT`, `CARD-REMOTE` and `CARD-CONTACTLESS`.

**Provenance.** Each definition says where its rule comes from, as AMMA 0.7 requires for its
authority. `sourceProvisions` cite the provisions the method encodes; every definition here has them,
which policy definitions (categories 9 and 10) need too. The law and regulation definitions also pin an
`interpretation`: a short document, shown under each method, that states how the provisions were read,
including thresholds, rounding and what is not covered. Its SHA-256 is `interpretation.digest`, computed
over the text exactly as shown, ending with one newline. Each also records a legal `review` by the
example registry; a real review would also pin `reviewRecordDigest` over the salted review record.

**Amounts in methods.** Methods never write Funds or Rate message literals, which AMMA 0.7 rejects
(rule `funds-literal`). A fixed amount is written as `amma.funds("30", "EUR")` from its decimal string,
and an amount goes into a caveat parameter as `amma.decimal(...)`, which writes it at its own scale.
`amma.convert(value, rate, mode)` returns the value in the rate's quote currency at that currency's minor
unit, rounding once, in the direction the rule requires: up for a threshold that must not be
undercut, down for a cap. A conversion with the wrong currency stops the method with
UNDETERMINED (`method-error`) and errorKind `currency-mismatch`, rather than a verdict.

**Identifiers.** Definitions use `registry.example` URIs and `urn:amma:authority:example-registry`;
a real registry would publish under its own authority with the regulator or contracting party as
`authorizedBy`.

## 3. The ten categories

### Category 1. Point thresholds

**What it is.** A single action's amount, compared with a fixed line, creates a duty: identify the
customer, file a report, keep a record.

**Examples of rules in this category.**
- FATF Recommendation 10: customer due diligence (CDD) for occasional transactions above USD/EUR
  15,000.
- FATF Recommendation 22: CDD at casinos for transactions of USD/EUR 3,000 or more.
- Regulation (EU) 2018/1672: declaration of cash of EUR 10,000 or more carried into or out of the EU.

**Detailed example.** Under FATF Recommendation 22(c) and the Interpretive Note to Recommendations 22
and 23, dealers in precious metals and dealers in precious stones must apply CDD when they engage in
a cash transaction with a customer at or above USD/EUR 15,000, whether in one operation or in several
that appear to be linked. Under Recommendation 23 they must then also report suspicious transactions.

**How it is encoded.**
- The comparison is `amma.ge` because the threshold is "at or above".
- FATF states the threshold in USD or EUR. A payment in either currency is compared directly. A
  payment in any other currency is converted to USD with `amma.convert`, using the rate the
  receiver's home operator applies, read as party data, so the rate used is in this obligation's
  evidence. The conversion rounds up, so a payment that reaches the threshold is never rounded below
  it.
- Whether the receiver is a dealer comes from the receiver's home operator as party data.
- The finding is MET with a `duty:cdd-required` caveat.
- Linked operations make this partly a category 3 rule. A home operator can supply the linked total
  across all of the customer's accounts with it, as in category 9; operations at other operators
  cannot be linked.

```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://w3id.org/amma/v0.7"
  ],
  "id": "https://registry.example/amma/obligations/fatf-r22-dpms-cash-cdd/2026-10-28",
  "type": "ObligationDefinition",
  "obligationType": "https://registry.example/amma/types/fatf-r22-dpms-cash-cdd",
  "version": "2026-10-28",
  "label": "Cash transaction at or above USD/EUR 15,000, or the equivalent, with a dealer in precious metals or stones triggers CDD",
  "authority": "regulation",
  "authorizedBy": "urn:amma:authority:example-registry",
  "authorizedAt": "2026-10-28T00:00:00Z",
  "sourceProvisions": [
    {
      "citation": "FATF Recommendation 22(c) and the Interpretive Note to Recommendations 22 and 23",
      "uri": "https://www.fatf-gafi.org/en/publications/Fatfrecommendations/Fatf-recommendations.html"
    },
    {
      "citation": "FATF Recommendation 23",
      "uri": "https://www.fatf-gafi.org/en/publications/Fatfrecommendations/Fatf-recommendations.html"
    }
  ],
  "interpretation": {
    "digest": "uEiAL9FN-YTJnw5T02Tuy8Ikszaxg1TGwRO73TvT_G45jSw",
    "uri": "https://registry.example/amma/interpretations/fatf-r22-dpms-cash-cdd/2026-10-28.md",
    "note": "At or above USD/EUR 15,000; other currencies via the applied USD rate, rounded up."
  },
  "reviews": [
    {
      "reviewedBy": "urn:amma:authority:example-registry:legal-review",
      "reviewedAt": "2026-10-27T00:00:00Z"
    }
  ],
  "inputs": [
    {
      "inputName": "payment",
      "source": "transaction",
      "key": "amount",
      "valueType": "Funds"
    },
    {
      "inputName": "receiverSector",
      "source": "party-data",
      "party": "receiver",
      "key": "dnfbp-category",
      "valueType": "string"
    },
    {
      "inputName": "thresholds",
      "source": "registry",
      "key": "fatf-inr22-dpms-cash-threshold",
      "valueType": "list(Funds)",
      "valueDigest": "uEiBGjKrkXNSkHJlIUanf32v7HW9SqX9-OIkX0_1F9ysYtg"
    },
    {
      "inputName": "rate",
      "source": "party-data",
      "party": "receiver",
      "key": "fx-rate-applied",
      "valueType": "Rate"
    }
  ],
  "method": {
    "methodDigest": "uEiBNpOh1KXoh34hw1ezBE92rRrmtLbKHy5mXdpEMDNfl7w",
    "methodUri": "https://registry.example/amma/methods/fatf-r22-dpms-cash-cdd/2026-10-28.cel"
  },
  "appliesWhen": "transaction.rail == \"CASH\"",
  "caveatCodes": [
    {
      "code": "duty:cdd-required",
      "disclosureClass": "public"
    }
  ]
}
```

Method (CEL source; its SHA-256, including the final newline, is the `methodDigest` above):

```cel
receiverSector == "dealer-precious-metals-stones"
    && (thresholds.exists(t, amma.sameCode(t, payment))
      ? thresholds.exists(t, amma.sameCode(t, payment) && amma.ge(payment, t))
      : thresholds.exists(t, t.code == rate.quote && amma.ge(amma.convert(payment, rate, "UP"), t)))
  ? Result{
      verdict: "MET",
      caveats: [Caveat{
        code: "duty:cdd-required",
        parameters: {"basis": "FATF R.22(c), INR.22-23", "currency": payment.code}
      }]
    }
  : Result{verdict: "MET"}
```

Interpretation document (published by the registry; its SHA-256 is `interpretation.digest` above):

```text
A cash transaction with a dealer in precious metals or stones triggers customer due diligence when its amount is at or above USD 15,000 or EUR 15,000. A payment in another currency is compared through its USD equivalent at the rate the receiver's home operator applies, rounded up to the cent, so that a payment that reaches the threshold is never rounded below it. Linked operations are not aggregated by this definition.
```

Registry values (each pinned by the `valueDigest` of its input):

```json
{
  "thresholds": [
    {
      "amount": "15000",
      "code": "EUR"
    },
    {
      "amount": "15000",
      "code": "USD"
    }
  ]
}
```

Test vectors (all pass under cel-go):

| Case | Result |
|---|---|
| EUR 15,000.00 cash to a dealer: duty triggered | MET_WITH_CAVEATS (`duty:cdd-required`) |
| EUR 14,999.99 cash to a dealer: below threshold | MET |
| USD 20,000.00 cash to a non-dealer | MET |
| KES 2,000,000.00 cash to a dealer, USD 15,449.99 at the applied rate: duty triggered | MET_WITH_CAVEATS (`duty:cdd-required`) |
| KES 1,900,000.00 cash to a dealer, USD 14,677.48 at the applied rate | MET |
| Applied rate for another currency: the conversion errors | UNDETERMINED (`method-error`, errorKind `currency-mismatch`) |
| appliesWhen: EUR cash | applies |
| appliesWhen: KES cash (converted to USD) | applies |
| appliesWhen: EUR card | does not apply |

### Category 2. Hard caps and prohibitions

**What it is.** The action is not allowed above a limit, or not allowed at all. These are the
cleanest rules to encode and the main place where NOT_MET is a straightforward reading of the law.

**Examples of rules in this category.**
- Regulation (EU) 2015/751 (Interchange Fee Regulation), arts. 3–4: per-transaction interchange caps
  of 0.2% (consumer debit) and 0.3% (consumer credit). These are computed caps, so they also touch
  category 7.
- Usury ceilings on interest rates.
- Per-transaction limits for lightly verified e-money accounts.

**Detailed Example.** Article 80(1) of Regulation (EU) 2024/1624 (the AML Regulation, applicable from
10 July 2027) allows persons trading in goods or providing services to accept or make a cash payment
only up to EUR 10,000 or the equivalent, whether in one operation or in linked operations. Member
States may keep or set lower limits. Separately, article 19(4) requires at least basic CDD for an
occasional cash transaction of EUR 3,000 or more.

**How it is encoded.**
- Above the cap is NOT_MET with a `fail:cash-limit-exceeded` caveat whose parameters give the limit
  and its legal basis. At or above EUR 3,000 the method instead adds a `duty:cdd-required` caveat.
- `effectiveFrom` carries the application date, so the definition can be published now.
- AMMA's jurisdiction codes are ISO 3166-1 countries, which have no code for the EU. The network
  configuration defines a jurisdiction group `eu`, and the `appliesWhen` condition tests it with
  `amma.inGroup`. When membership changes, the network publishes a new configuration and the
  definition stays the same.
- `sector == "business"` approximates "one party acts in a professional capacity" for purposes of this example.
- A national lower limit would be a second definition with its own registry value.

```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://w3id.org/amma/v0.7"
  ],
  "id": "https://registry.example/amma/obligations/eu-amlr-art80-cash-limit/2026-10-28",
  "type": "ObligationDefinition",
  "obligationType": "https://registry.example/amma/types/eu-amlr-art80-cash-limit",
  "version": "2026-10-28",
  "label": "Cash payment for goods or services above EUR 10,000 is prohibited; EUR 3,000 or more requires CDD",
  "authority": "law",
  "authorizedBy": "urn:amma:authority:example-registry",
  "authorizedAt": "2026-10-28T00:00:00Z",
  "sourceProvisions": [
    {
      "citation": "Regulation (EU) 2024/1624, art. 80(1)",
      "uri": "https://eur-lex.europa.eu/eli/reg/2024/1624/oj"
    },
    {
      "citation": "Regulation (EU) 2024/1624, art. 19(4)",
      "uri": "https://eur-lex.europa.eu/eli/reg/2024/1624/oj"
    }
  ],
  "interpretation": {
    "digest": "uEiDhTRdCiNhOH8Ap0COz7DQpPOgTof5cAVPzybp2mGd5XQ",
    "uri": "https://registry.example/amma/interpretations/eu-amlr-art80-cash-limit/2026-10-28.md",
    "note": "Above EUR 10,000.00 prohibited; EUR 3,000.00 or more requires CDD."
  },
  "reviews": [
    {
      "reviewedBy": "urn:amma:authority:example-registry:legal-review",
      "reviewedAt": "2026-10-27T00:00:00Z"
    }
  ],
  "inputs": [
    {
      "inputName": "payment",
      "source": "transaction",
      "key": "amount",
      "valueType": "Funds"
    },
    {
      "inputName": "cashLimit",
      "source": "registry",
      "key": "eu-amlr-art80-1-limit",
      "valueType": "Funds",
      "valueDigest": "uEiB-z90iZOK_JQOe8CNTlkkqMGM61XWyA5vdp4F1cg3CAA"
    },
    {
      "inputName": "cddThreshold",
      "source": "registry",
      "key": "eu-amlr-art19-4-threshold",
      "valueType": "Funds",
      "valueDigest": "uEiBi9SDAnyS-dIOQpe-iL4go5b46NGWMxjZ8HwUjqGsTWg"
    }
  ],
  "method": {
    "methodDigest": "uEiCZoyN9LNLEznCEQpAKJQ4RlNAmrPC-1fmuxdUFNGT-RA",
    "methodUri": "https://registry.example/amma/methods/eu-amlr-art80-cash-limit/2026-10-28.cel"
  },
  "appliesWhen": "transaction.rail == \"CASH\"\n  && transaction.sector == \"business\"\n  && transaction.amount.code == \"EUR\"\n  && (transaction.sender.jurisdictions.exists(j, amma.inGroup(j, \"eu\"))\n    || transaction.receiver.jurisdictions.exists(j, amma.inGroup(j, \"eu\")))",
  "caveatCodes": [
    {
      "code": "duty:cdd-required",
      "disclosureClass": "public"
    },
    {
      "code": "fail:cash-limit-exceeded",
      "disclosureClass": "public"
    }
  ],
  "effectiveFrom": "2027-07-10T00:00:00Z"
}
```

Method (CEL source; its SHA-256, including the final newline, is the `methodDigest` above):

```cel
amma.gt(payment, cashLimit)
  ? Result{
      verdict: "NOT_MET",
      caveats: [Caveat{
        code: "fail:cash-limit-exceeded",
        parameters: {
          "basis": "Regulation (EU) 2024/1624 art. 80(1)",
          "limit": amma.decimal(cashLimit),
          "currency": cashLimit.code
        }
      }]
    }
  : amma.ge(payment, cddThreshold)
    ? Result{
        verdict: "MET",
        caveats: [Caveat{
          code: "duty:cdd-required",
          parameters: {"basis": "Regulation (EU) 2024/1624 art. 19(4)"}
        }]
      }
    : Result{verdict: "MET"}
```

Interpretation document (published by the registry; its SHA-256 is `interpretation.digest` above):

```text
A cash payment in EUR made or accepted by a person trading in goods or providing services is prohibited above EUR 10,000.00, and requires at least basic customer due diligence at or above EUR 3,000.00. A transaction descriptor with sector business is read as one party acting in a professional capacity. National lower limits are separate definitions.
```

Registry values (each pinned by the `valueDigest` of its input):

```json
{
  "cashLimit": {
    "amount": "10000",
    "scale": 2,
    "code": "EUR"
  },
  "cddThreshold": {
    "amount": "3000",
    "scale": 2,
    "code": "EUR"
  }
}
```

Test vectors (all pass under cel-go):

| Case | Result |
|---|---|
| EUR 10,000.00: at the limit, CDD required | MET_WITH_CAVEATS (`duty:cdd-required`) |
| EUR 10,000.01: over the limit | NOT_MET (`fail:cash-limit-exceeded`); `basis`: `Regulation (EU) 2024/1624 art. 80(1)`, `limit`: `10000.00`, `currency`: `EUR` |
| EUR 2,999.99: below the CDD threshold | MET |
| appliesWhen: EUR cash, business, French merchant | applies |
| appliesWhen: EUR cash between private persons | does not apply |
| appliesWhen: EUR cash, business, outside the EU | does not apply |

### Category 3. Aggregate and windowed limits

**What it is.** The rule applies to a sum or count across actions: per day, per year, since an
event, or per counterparty. It is still a literal rule, but it needs history.

**Examples of rules in this category.**
- FATF Interpretive Note to R.10: thresholds apply to apparently linked operations taken together.
- Basel Framework LEX20.1: exposure to a single counterparty or group of connected counterparties
  limited to 25% of Tier 1 capital.
- Annual contribution limits (retirement accounts, campaign finance).
- Capital-control quotas on personal foreign exchange.

**Detailed Example.**
- PSD2 (Directive (EU) 2015/2366) art. 97 requires strong customer authentication (SCA) when a payer
  initiates an electronic payment.
- Article 16 of the regulatory technical standards (Delegated Regulation (EU) 2018/389) lets the
  payment service provider skip SCA for a remote payment of EUR 30 or less, provided either:
  - the cumulative amount of earlier remote payments since the last SCA is no more than EUR 100, or
  - there have been no more than five consecutive earlier remote payments since the last SCA.
- The EBA has said a provider applies one of those two counters, consistently (Q&A 2018_4225).
- Only successfully initiated payments count (Q&A 2019_4785).

**How it is encoded.**
- The window is computed by the payer's home operator and supplied as party data: the cumulative
  amount, the count, and which counter the provider uses. The method stays a pure function.
- The attestation's `historyTreeHead` lets an auditor reconstruct the totals from the home
  operator's log.
- The method follows the text literally: the limits apply to *previous* transactions. Whether the
  current payment counts is an interpretive choice, but a structured obligation must pick one answer.
- A NOT_MET carries `fail:sca-required` with a `failedCondition` parameter: `amount-over-30`,
  `cumulative-amount-over-100`, `consecutive-count-over-5` or `counter-mode-unknown`.
- If the home operator supplies a total in the wrong currency, the Funds comparator errors. The
  obligation becomes UNDETERMINED (`method-error`) instead of guessing.

```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://w3id.org/amma/v0.7"
  ],
  "id": "https://registry.example/amma/obligations/psd2-rts-art16-low-value-remote/2026-10-28",
  "type": "ObligationDefinition",
  "obligationType": "https://registry.example/amma/types/psd2-rts-art16-low-value-remote",
  "version": "2026-10-28",
  "label": "A remote electronic payment without SCA must qualify for the RTS article 16 low-value exemption",
  "authority": "regulation",
  "authorizedBy": "urn:amma:authority:example-registry",
  "authorizedAt": "2026-10-28T00:00:00Z",
  "sourceProvisions": [
    {
      "citation": "Directive (EU) 2015/2366 (PSD2), art. 97",
      "uri": "https://eur-lex.europa.eu/eli/dir/2015/2366/oj"
    },
    {
      "citation": "Commission Delegated Regulation (EU) 2018/389, art. 16",
      "uri": "https://www.legislation.gov.uk/eur/2018/389/chapter/III"
    }
  ],
  "interpretation": {
    "digest": "uEiAR5bHjUZqPSfQOA0m9N1KPbvW-nxDvYEhDcdWkFdLkjw",
    "uri": "https://registry.example/amma/interpretations/psd2-rts-art16-low-value-remote/2026-10-28.md",
    "note": "EUR 30.00 or less, with the provider's one counter over earlier payments only (EBA Q&A 2018_4225, 2019_4785)."
  },
  "reviews": [
    {
      "reviewedBy": "urn:amma:authority:example-registry:legal-review",
      "reviewedAt": "2026-10-27T00:00:00Z"
    }
  ],
  "inputs": [
    {
      "inputName": "payment",
      "source": "transaction",
      "key": "amount",
      "valueType": "Funds"
    },
    {
      "inputName": "scaApplied",
      "source": "party-data",
      "party": "sender",
      "key": "sca-applied",
      "valueType": "bool"
    },
    {
      "inputName": "counterMode",
      "source": "party-data",
      "party": "sender",
      "key": "rts16-counter-mode",
      "valueType": "string"
    },
    {
      "inputName": "priorAmount",
      "source": "party-data",
      "party": "sender",
      "key": "remote-amount-since-sca",
      "valueType": "Funds"
    },
    {
      "inputName": "priorCount",
      "source": "party-data",
      "party": "sender",
      "key": "remote-count-since-sca",
      "valueType": "int"
    }
  ],
  "method": {
    "methodDigest": "uEiC8qyiKWqjcM8hSRmtAqRcwyDkQlM1zuOa9mGfNuJOpOA",
    "methodUri": "https://registry.example/amma/methods/psd2-rts-art16-low-value-remote/2026-10-28.cel"
  },
  "appliesWhen": "transaction.rail == \"CARD-REMOTE\" && transaction.amount.code == \"EUR\"",
  "caveatCodes": [
    {
      "code": "fail:sca-required",
      "disclosureClass": "public"
    },
    {
      "code": "info:sca-exempt-low-value",
      "disclosureClass": "public"
    }
  ]
}
```

Method (CEL source; its SHA-256, including the final newline, is the `methodDigest` above):

```cel
scaApplied
  ? Result{verdict: "MET"}
  : amma.gt(payment, amma.funds("30", "EUR"))
    ? Result{verdict: "NOT_MET", caveats: [Caveat{code: "fail:sca-required", parameters: {"failedCondition": "amount-over-30"}}]}
  : counterMode == "amount" && amma.gt(priorAmount, amma.funds("100", "EUR"))
    ? Result{verdict: "NOT_MET", caveats: [Caveat{code: "fail:sca-required", parameters: {"failedCondition": "cumulative-amount-over-100"}}]}
  : counterMode == "count" && priorCount > 5
    ? Result{verdict: "NOT_MET", caveats: [Caveat{code: "fail:sca-required", parameters: {"failedCondition": "consecutive-count-over-5"}}]}
  : counterMode != "amount" && counterMode != "count"
    ? Result{verdict: "NOT_MET", caveats: [Caveat{code: "fail:sca-required", parameters: {"failedCondition": "counter-mode-unknown"}}]}
  : Result{
      verdict: "MET",
      caveats: [Caveat{
        code: "info:sca-exempt-low-value",
        parameters: {"basis": "Delegated Regulation (EU) 2018/389 art. 16", "counter": counterMode}
      }]
    }
```

Interpretation document (published by the registry; its SHA-256 is `interpretation.digest` above):

```text
A remote electronic payment without strong customer authentication qualifies for the low-value exemption only if it is EUR 30.00 or less and the payer's provider's chosen counter holds: cumulative earlier remote payments since the last SCA of no more than EUR 100.00, or no more than five consecutive earlier remote payments since the last SCA. The counters cover earlier payments only, not the current one; the provider applies one counter consistently (EBA Q&A 2018_4225) and counts only successfully initiated payments (EBA Q&A 2019_4785).
```

Test vectors (all pass under cel-go):

| Case | Result |
|---|---|
| SCA applied: any amount | MET |
| No SCA, EUR 25, EUR 70 since last SCA (amount counter) | MET_WITH_CAVEATS (`info:sca-exempt-low-value`) |
| No SCA, EUR 25, EUR 100.01 since last SCA | NOT_MET (`fail:sca-required`); `failedCondition`: `cumulative-amount-over-100` |
| No SCA, count counter, 5 previous | MET_WITH_CAVEATS (`info:sca-exempt-low-value`) |
| No SCA, count counter, 6 previous | NOT_MET (`fail:sca-required`); `failedCondition`: `consecutive-count-over-5` |
| No SCA, EUR 30.01 | NOT_MET (`fail:sca-required`); `failedCondition`: `amount-over-30` |
| Party data in the wrong currency: method error | UNDETERMINED (`method-error`, errorKind `currency-mismatch`) |
| No SCA, counter mode not attested | NOT_MET (`fail:sca-required`); `failedCondition`: `counter-mode-unknown` |
| appliesWhen: EUR remote card | applies |
| appliesWhen: EUR contactless (article 11 instead) | does not apply |

### Category 4. Party-status rules

**What it is.** The rule depends on who the parties are, not on the amount: a designated person, a
politically exposed person, an unlicensed provider, a party in a high-risk jurisdiction, or a person entitled to be paid.

**Examples of rules in this category.**
- FATF R.12: enhanced measures for politically exposed persons.
- FATF R.14: licensing or registration of money or value transfer services.
- FATF R.19: higher-risk countries.

#### Detailed Example 4a: targeted financial sanctions

**The rule.** FATF Recommendation 6 requires countries to implement the UN Security Council's
targeted financial sanctions regimes, including the consolidated list maintained under resolution
1267 and its successors. Funds of designated persons must be frozen without delay, and no funds may
be made available to them.

**How it is encoded.**
- Each party's home operator attests which lists it screened against and the outcome:
  `clear`, `match`, `possible-match` or `cleared-after-review`.
- The method fails closed. A required list not screened, a match, an unresolved possible match or any
  unknown value is NOT_MET.
- Each NOT_MET says which: `fail:not-screened` (with the `party`), `fail:sanctions-match` (with the
  `party`) or `fail:screening-unresolved`.
- Each screening result carries the `asOf` time of the screening. The method reads it with
  `field: "asOf"` and compares it with the request's `requestedAt`, and fails with
  `fail:screening-stale` (naming the `party`) if either party was screened more than 24 hours before
  the request. Both times are fixed for every operator, so the check is deterministic. The 24-hour
  window is an example policy, not a FATF figure: R.6 requires freezing "without delay", and how
  live screenings are configured must be set specifically.
- A match also triggers a duty, `duty:freeze-and-report`, returned with the NOT_MET. Both caveats are
  `restricted` to the financial intelligence unit, so the public record shows only that the
  obligation failed, with `fail:unspecified`.
- A possible match cleared after review passes with an `info:` caveat, so the review is visible in
  the evidence.


```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://w3id.org/amma/v0.7"
  ],
  "id": "https://registry.example/amma/obligations/fatf-r6-unsc-screening/2026-10-28",
  "type": "ObligationDefinition",
  "obligationType": "https://registry.example/amma/types/fatf-r6-unsc-screening",
  "version": "2026-10-28",
  "label": "Both parties screened against the required sanctions lists with no unresolved match",
  "authority": "law",
  "authorizedBy": "urn:amma:authority:example-registry",
  "authorizedAt": "2026-10-28T00:00:00Z",
  "sourceProvisions": [
    {
      "citation": "FATF Recommendation 6 and its Interpretive Note",
      "uri": "https://www.fatf-gafi.org/en/publications/Fatfrecommendations/Fatf-recommendations.html"
    },
    {
      "citation": "UN Security Council resolution 1267 (1999) and successor resolutions"
    }
  ],
  "interpretation": {
    "digest": "uEiC08sKds-FFuRZ60GiuQUOTe6M2OafH9D_se4EMUWlWew",
    "uri": "https://registry.example/amma/interpretations/fatf-r6-unsc-screening/2026-10-28.md",
    "note": "Both parties screened within 24 hours, no match or unresolved possible match; fails closed."
  },
  "reviews": [
    {
      "reviewedBy": "urn:amma:authority:example-registry:legal-review",
      "reviewedAt": "2026-10-27T00:00:00Z"
    }
  ],
  "inputs": [
    {
      "inputName": "requiredLists",
      "source": "registry",
      "key": "sanctions-lists-required",
      "valueType": "list(string)",
      "valueDigest": "uEiA6agrEctI74jtn5ozV_rMcK02GzRBHzjbfe629duAgWA"
    },
    {
      "inputName": "senderLists",
      "source": "party-data",
      "party": "sender",
      "key": "screened-lists",
      "valueType": "list(string)"
    },
    {
      "inputName": "receiverLists",
      "source": "party-data",
      "party": "receiver",
      "key": "screened-lists",
      "valueType": "list(string)"
    },
    {
      "inputName": "senderResult",
      "source": "party-data",
      "party": "sender",
      "key": "screening-result",
      "valueType": "string"
    },
    {
      "inputName": "receiverResult",
      "source": "party-data",
      "party": "receiver",
      "key": "screening-result",
      "valueType": "string"
    },
    {
      "inputName": "senderScreenedAt",
      "source": "party-data",
      "party": "sender",
      "key": "screening-result",
      "field": "asOf",
      "valueType": "timestamp"
    },
    {
      "inputName": "receiverScreenedAt",
      "source": "party-data",
      "party": "receiver",
      "key": "screening-result",
      "field": "asOf",
      "valueType": "timestamp"
    },
    {
      "inputName": "requestedAt",
      "source": "request",
      "key": "requestedAt",
      "valueType": "timestamp"
    }
  ],
  "method": {
    "methodDigest": "uEiCVr1f6ELSWYPMD1nGcLI-iM9YUdXJlHxwrKKn6YUsHGA",
    "methodUri": "https://registry.example/amma/methods/fatf-r6-unsc-screening/2026-10-28.cel"
  },
  "caveatCodes": [
    {
      "code": "duty:freeze-and-report",
      "disclosureClass": "restricted",
      "recipients": [
        "urn:amma:authority:example-fiu"
      ]
    },
    {
      "code": "fail:not-screened",
      "disclosureClass": "public"
    },
    {
      "code": "fail:sanctions-match",
      "disclosureClass": "restricted",
      "recipients": [
        "urn:amma:authority:example-fiu"
      ]
    },
    {
      "code": "fail:screening-stale",
      "disclosureClass": "public"
    },
    {
      "code": "fail:screening-unresolved",
      "disclosureClass": "public"
    },
    {
      "code": "info:false-positive-cleared",
      "disclosureClass": "public"
    }
  ]
}
```

Method (CEL source; its SHA-256, including the final newline, is the `methodDigest` above):

```cel
!requiredLists.all(l, l in senderLists)
  ? Result{verdict: "NOT_MET", caveats: [Caveat{code: "fail:not-screened", parameters: {"party": "sender"}}]}
  : !requiredLists.all(l, l in receiverLists)
    ? Result{verdict: "NOT_MET", caveats: [Caveat{code: "fail:not-screened", parameters: {"party": "receiver"}}]}
  : senderScreenedAt + duration("86400s") < requestedAt || receiverScreenedAt + duration("86400s") < requestedAt
    ? Result{
        verdict: "NOT_MET",
        caveats: [Caveat{
          code: "fail:screening-stale",
          parameters: {
            "party": senderScreenedAt + duration("86400s") < requestedAt ? "sender" : "receiver",
            "maxAgeSeconds": "86400"
          }
        }]
      }
  : senderResult == "match" || receiverResult == "match"
    ? Result{
        verdict: "NOT_MET",
        caveats: [
          Caveat{code: "fail:sanctions-match", parameters: {"party": senderResult == "match" ? "sender" : "receiver"}},
          Caveat{code: "duty:freeze-and-report", parameters: {"basis": "FATF R.6; UNSCR 1267"}}
        ]
      }
  : [senderResult, receiverResult].exists(r, r != "clear" && r != "cleared-after-review")
    ? Result{verdict: "NOT_MET", caveats: [Caveat{code: "fail:screening-unresolved"}]}
  : [senderResult, receiverResult].exists(r, r == "cleared-after-review")
    ? Result{verdict: "MET", caveats: [Caveat{code: "info:false-positive-cleared"}]}
    : Result{verdict: "MET"}
```

Interpretation document (published by the registry; its SHA-256 is `interpretation.digest` above):

```text
Both parties must have been screened against every required list, no more than 24 hours before the request, with no match and no unresolved possible match. A match also triggers a duty to freeze and report. The 24-hour window is a policy choice for this definition, not a FATF figure.
```

Registry values (each pinned by the `valueDigest` of its input):

```json
{
  "requiredLists": [
    "un-sc-consolidated"
  ]
}
```

Test vectors (all pass under cel-go):

| Case | Result |
|---|---|
| Both screened and clear | MET |
| Receiver matches a listed person | NOT_MET (`fail:sanctions-match`, `duty:freeze-and-report`); `party`: `receiver` |
| Unresolved possible match fails closed | NOT_MET (`fail:screening-unresolved`) |
| Possible match cleared after review | MET_WITH_CAVEATS (`info:false-positive-cleared`) |
| Sender not screened against the required list | NOT_MET (`fail:not-screened`); `party`: `sender` |
| Receiver screened 25 hours before the request | NOT_MET (`fail:screening-stale`); `party`: `receiver`, `maxAgeSeconds`: `86400` |
| Sender screened exactly 24 hours before the request | MET |
| Screening time not in canonical UTC form | UNDETERMINED (`input-invalid`) |

#### Example 4b: who is entitled to be paid

**The rule.** Under article 17 of the UN Convention on the Assignment of Receivables in International
Trade (2001):
- Until the debtor receives notification of an assignment, it is discharged by paying under the
  original contract (para. 1).
- Once notified, it is discharged only by paying the assignee, or as the assignee instructs in
  writing (para. 2).
- Paragraphs 3 to 5 settle conflicting notifications: the last payment instruction from the
  assignee, the first of several assignments, or the last subsequent assignment.

The Convention is not yet in force: UNCITRAL lists two parties (Liberia and the United States) of
the five required. The same rule exists in national law, for example US UCC § 9-406(a). It is a good
example of a rule where finding does not mean "a rule was broken" rather "this payment does not discharge the debt".

**How it is encoded.**
- The debtor's home operator applies paragraphs 3 to 5 to the notifications it holds for the
  referenced receivable. It supplies one value: the party identifier entitled to payment, or `""`
  when there has been no notification.
- The method compares that value with the receiver. A mismatch is NOT_MET with
  `fail:payee-not-entitled`, whose `entitledPayee` parameter gives the opaque identifier that should be
  paid instead. Identifiers carry no PII, so this is allowed in a caveat.
- The receivable is named with a `reference` input, so the rule is skipped for payments that do not
  claim to settle a receivable.
- Partial assignments (para. 6) and the request for proof of assignment (para. 7) are not covered by
  this example.

```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://w3id.org/amma/v0.7"
  ],
  "id": "https://registry.example/amma/obligations/un-assignment-convention-art17-discharge/2026-10-28",
  "type": "ObligationDefinition",
  "obligationType": "https://registry.example/amma/types/un-assignment-convention-art17-discharge",
  "version": "2026-10-28",
  "label": "After notification of an assignment, payment discharges the debtor only if made to the assignee",
  "authority": "law",
  "authorizedBy": "urn:amma:authority:example-registry",
  "authorizedAt": "2026-10-28T00:00:00Z",
  "sourceProvisions": [
    {
      "citation": "United Nations Convention on the Assignment of Receivables in International Trade (2001), art. 17(1)-(5)",
      "uri": "https://wipolex-res.wipo.int/edocs/lexdocs/treaties/en/uncitral-arit/trt_uncitral_arit.pdf"
    }
  ],
  "interpretation": {
    "digest": "uEiB-CppLXei1H4mcXP6GNmJpIFkdpm5pjVepoKGrtsL9qg",
    "uri": "https://registry.example/amma/interpretations/un-assignment-convention-art17-discharge/2026-10-28.md",
    "note": "After notification, only payment to the entitled payee discharges; paras. 6-7 not covered."
  },
  "reviews": [
    {
      "reviewedBy": "urn:amma:authority:example-registry:legal-review",
      "reviewedAt": "2026-10-27T00:00:00Z"
    }
  ],
  "inputs": [
    {
      "inputName": "tx",
      "source": "transaction",
      "key": "transaction",
      "valueType": "TransactionDescriptor"
    },
    {
      "inputName": "receivableId",
      "source": "reference",
      "key": "uncitral:receivable-id",
      "valueType": "string"
    },
    {
      "inputName": "notifiedPayee",
      "source": "party-data",
      "party": "sender",
      "key": "assignment-notified-payee",
      "valueType": "string"
    }
  ],
  "method": {
    "methodDigest": "uEiARt8Y1nB02JdPokfrK8HO0aMXd5gHoyJkeLRj6nFsKbA",
    "methodUri": "https://registry.example/amma/methods/un-assignment-convention-art17-discharge/2026-10-28.cel"
  },
  "caveatCodes": [
    {
      "code": "fail:payee-not-entitled",
      "disclosureClass": "public"
    }
  ]
}
```

Method (CEL source; its SHA-256, including the final newline, is the `methodDigest` above):

```cel
receivableId == "" || notifiedPayee == ""
  ? Result{verdict: "MET"}
  : tx.receiver.id == notifiedPayee
    ? Result{verdict: "MET"}
    : Result{
        verdict: "NOT_MET",
        caveats: [Caveat{
          code: "fail:payee-not-entitled",
          parameters: {"basis": "UN Assignment Convention art. 17(2)", "entitledPayee": notifiedPayee}
        }]
      }
```

Interpretation document (published by the registry; its SHA-256 is `interpretation.digest` above):

```text
After notification of an assignment, a payment discharges the debtor only if it is made to the payee the debtor's home operator determines under paragraphs 3 to 5. Without notification, payment under the original contract discharges. Partial assignments (para. 6) and requests for proof (para. 7) are not covered.
```

Test vectors (all pass under cel-go):

| Case | Result |
|---|---|
| No notification received: paying the original creditor discharges (art. 17(1)) | MET |
| Notified, paying the assignee (art. 17(2)) | MET |
| Notified, paying the assignor | NOT_MET (`fail:payee-not-entitled`); `basis`: `UN Assignment Convention art. 17(2)`, `entitledPayee`: `urn:amma:party:f77` |

### Category 5. Preconditions and evidence

**What it is.** Before the action, specific evidence must exist and be valid. This fits AMMA's design
organically, because the obligation is satisfied by attested evidence, not by a calculation.

**Examples of rules in this category.**
- FATF R.10: CDD before a business relationship is established.
- PSD2 art. 97: SCA.
- Mandates for direct debits.
- Maker-checker (dual control) approval. AMMA methods can read the request's `approval` and
  `initiator` (source `request`), which `actionHash` binds; they are the requester's signed claims.
- The UNCITRAL Model Law on Identity Management and Trust Services (2022) gives the legal basis for
  accepting identity and trust-service evidence of a stated level of reliability.
- Periodic proof of life for pensions and recurring social transfers: the beneficiary's home operator
  attests the result of the latest check as party data that rests on outside evidence, and the method
  checks its `asOf` against `requestedAt` (the AMMA 0.7 examples use a 90-day window).

**Evidence from outside sources.** Many rules in this category rest on evidence that an outside source
gives: a verification service, a registry, or a platform such as an ETR system. AMMA calls this
*party-data evidence*. The home operator of the party it concerns obtains it before evaluation and
attests the resulting value. The attested item carries `asOf`, when the evidence was observed;
`evidenceSource`, a label naming the source and the check; and `evidenceDigest`, a salted commitment
to the raw evidence (the digest of at least 16 random bytes of salt followed by the evidence bytes). The
raw evidence stays with the home operator and is released only to an authorized requester, who can
recompute the commitment. The salt matters because evidence such as a short status answer has few
possible values.

**Detailed example.** The UNCITRAL Model Law on Electronic Transferable Records (2017) makes an
electronic record the equivalent of a paper transferable document, such as a bill of lading, bill of
exchange or promissory note, when a reliable method is used to do three things (art. 10):
- identify the record as the electronic transferable record,
- make it capable of being subject to control throughout its life, and
- retain its integrity.

Possession is replaced by control (art. 11). A reliable method must establish exclusive control by a
person and identify that person as the one in control.

So a payment made against such a record should go to the person currently in control of it.

**How it is encoded.**
- The record is named by a `reference` input.
- The receiver's home operator, or the ETR platform behind it, attests the records over which the
  receiver currently has exclusive control and whose integrity has been verified.
- The record identifier is not personal data, so it can appear in the evidence.
- When the lists come from the ETR platform, each attested item can carry `asOf`, an
  `evidenceSource` naming the platform and its check, and an `evidenceDigest` committing to the
  platform's response, preferably the bytes the platform signed. A freshness rule can then compare
  `asOf` with `requestedAt`, as in the other examples that use `field: "asOf"`.
- The two ways to fail are told apart: `fail:payee-not-in-control` when the record has been
  transferred, and `fail:record-integrity-unverified` when control holds but integrity does not.

```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://w3id.org/amma/v0.7"
  ],
  "id": "https://registry.example/amma/obligations/uncitral-mletr-art10-11-control/2026-10-28",
  "type": "ObligationDefinition",
  "obligationType": "https://registry.example/amma/types/uncitral-mletr-art10-11-control",
  "version": "2026-10-28",
  "label": "Payment against an electronic transferable record goes to the person in control of that record",
  "authority": "law",
  "authorizedBy": "urn:amma:authority:example-registry",
  "authorizedAt": "2026-10-28T00:00:00Z",
  "sourceProvisions": [
    {
      "citation": "UNCITRAL Model Law on Electronic Transferable Records (2017), arts. 10 and 11",
      "uri": "https://uncitral.un.org/en/texts/ecommerce/modellaw/electronic_transferable_records"
    }
  ],
  "interpretation": {
    "digest": "uEiCT-f3Y2DHzA9KLhfK9hFA5yrl7L2UQybcnP33iiAg28w",
    "uri": "https://registry.example/amma/interpretations/uncitral-mletr-art10-11-control/2026-10-28.md",
    "note": "Pay the person in control of the record, with its integrity verified."
  },
  "reviews": [
    {
      "reviewedBy": "urn:amma:authority:example-registry:legal-review",
      "reviewedAt": "2026-10-27T00:00:00Z"
    }
  ],
  "inputs": [
    {
      "inputName": "etrId",
      "source": "reference",
      "key": "uncitral-mletr:etr-id",
      "valueType": "string"
    },
    {
      "inputName": "inControl",
      "source": "party-data",
      "party": "receiver",
      "key": "etr-in-control",
      "valueType": "list(string)"
    },
    {
      "inputName": "integrityVerified",
      "source": "party-data",
      "party": "receiver",
      "key": "etr-integrity-verified",
      "valueType": "list(string)"
    }
  ],
  "method": {
    "methodDigest": "uEiDKZk-yBRSkid34n_6UxqkGhhj1HFJNs5eHFgbCf-Ao0A",
    "methodUri": "https://registry.example/amma/methods/uncitral-mletr-art10-11-control/2026-10-28.cel"
  },
  "caveatCodes": [
    {
      "code": "fail:payee-not-in-control",
      "disclosureClass": "public"
    },
    {
      "code": "fail:record-integrity-unverified",
      "disclosureClass": "public"
    }
  ]
}
```

Method (CEL source; its SHA-256, including the final newline, is the `methodDigest` above):

```cel
etrId == ""
  ? Result{verdict: "MET"}
  : !(etrId in inControl)
    ? Result{verdict: "NOT_MET", caveats: [Caveat{code: "fail:payee-not-in-control"}]}
  : !(etrId in integrityVerified)
    ? Result{verdict: "NOT_MET", caveats: [Caveat{code: "fail:record-integrity-unverified"}]}
    : Result{verdict: "MET"}
```

Interpretation document (published by the registry; its SHA-256 is `interpretation.digest` above):

```text
A payment against an electronic transferable record goes to the person in exclusive control of the record, whose integrity has been verified, as attested by the receiver's home operator or the platform behind it.
```

Test vectors (all pass under cel-go):

| Case | Result |
|---|---|
| Not a payment against an ETR | MET |
| Receiver controls the record and integrity holds | MET |
| Receiver no longer in control (record transferred) | NOT_MET (`fail:payee-not-in-control`) |
| Receiver in control but integrity not verified | NOT_MET (`fail:record-integrity-unverified`) |

### Category 6. Information that must travel with the payment

**What it is.** Specific data must accompany the payment message. The rule can be checked
literally, but in the AMMA action the data itself does not necessarily appear, because the transaction descriptor carries no
private or personal information.

**Examples of rules in this category.**
- Regulation (EU) 2023/1113 (transfers of funds and crypto-assets): information requirements for
  crypto-asset transfers, with no minimum amount.
- Purpose-of-payment codes required by some central banks.

**Detailed example.** FATF revised Recommendation 16 in June 2025, with implementation expected by
the end of 2030. For cross-border payments above USD/EUR 1,000:
- the message should carry the names and account numbers (or unique transaction references) of
  originator and beneficiary, with beneficiary location details;
- for person-to-person payments, the originator's address and date of birth must also travel.

Below that line a smaller set applies. Countries may set the line lower than USD/EUR 1,000 but not
higher.

**How it is encoded.**
- The originator's home operator attests which fields are present and valid, as field names only.
- The required lists are registry values. The lists shown are illustrative and should be copied
  field by field from the revised Interpretive Note to R.16 when the registry entry is published.
- The comparison is `amma.gt` because the threshold is "above".
- A NOT_MET carries `fail:payment-information-missing`, with the field set that applied and the
  number of fields missing, computed with `filter`.
- "Cross-border" compares the parties' countries with `amma.country`, so subdivision codes such as
  `US-MN` and `US-CA` count as domestic.
- `cel.bind` names whether the amount is above the threshold and the required field set once, instead
  of repeating them.

```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://w3id.org/amma/v0.7"
  ],
  "id": "https://registry.example/amma/obligations/fatf-r16-payment-transparency/2026-10-28",
  "type": "ObligationDefinition",
  "obligationType": "https://registry.example/amma/types/fatf-r16-payment-transparency",
  "version": "2026-10-28",
  "label": "Cross-border transfer carries the originator and beneficiary information required by R.16",
  "authority": "regulation",
  "authorizedBy": "urn:amma:authority:example-registry",
  "authorizedAt": "2026-10-28T00:00:00Z",
  "sourceProvisions": [
    {
      "citation": "FATF Recommendation 16 and its Interpretive Note, as revised in June 2025",
      "uri": "https://www.fatf-gafi.org/en/publications/Fatfrecommendations/Fatf-recommendations.html"
    }
  ],
  "interpretation": {
    "digest": "uEiBdUaDGlsTQKWyeV8dZ-4coHH4DufTVomPXsxFF460l2w",
    "uri": "https://registry.example/amma/interpretations/fatf-r16-payment-transparency/2026-10-28.md",
    "note": "Above USD/EUR 1,000, the full field set (P2P adds address and date of birth); field lists illustrative."
  },
  "reviews": [
    {
      "reviewedBy": "urn:amma:authority:example-registry:legal-review",
      "reviewedAt": "2026-10-27T00:00:00Z"
    }
  ],
  "inputs": [
    {
      "inputName": "payment",
      "source": "transaction",
      "key": "amount",
      "valueType": "Funds"
    },
    {
      "inputName": "flowType",
      "source": "transaction",
      "key": "flowType",
      "valueType": "string"
    },
    {
      "inputName": "thresholds",
      "source": "registry",
      "key": "fatf-r16-threshold",
      "valueType": "list(Funds)",
      "valueDigest": "uEiCrI40hgAJ0brhEtbrgyHtgzINgi-0gCzSLu0KzZBuW1A"
    },
    {
      "inputName": "requiredBelow",
      "source": "registry",
      "key": "fatf-r16-fields-at-or-below",
      "valueType": "list(string)",
      "valueDigest": "uEiAUrud0PBw8VirZyYnp9CFmUWYujrZQDVsoWsNb-wIuXA"
    },
    {
      "inputName": "requiredAbove",
      "source": "registry",
      "key": "fatf-r16-fields-above",
      "valueType": "list(string)",
      "valueDigest": "uEiAKhTL6MR5DU8VP0gciY06NbpxaRB7-AIkLAxlXUwdVrQ"
    },
    {
      "inputName": "requiredAboveP2P",
      "source": "registry",
      "key": "fatf-r16-fields-above-p2p",
      "valueType": "list(string)",
      "valueDigest": "uEiDUB8hEOBOkQSyCaTZjWGGGVNBHhImVPOOvG7jt1usp4Q"
    },
    {
      "inputName": "fieldsPresent",
      "source": "party-data",
      "party": "sender",
      "key": "r16-fields-present",
      "valueType": "list(string)"
    }
  ],
  "method": {
    "methodDigest": "uEiADYxjE8SAg9CdSEkYaN8bc7BjM4tmuryJtztid7EVKhA",
    "methodUri": "https://registry.example/amma/methods/fatf-r16-payment-transparency/2026-10-28.cel"
  },
  "appliesWhen": "transaction.amount.code in [\"EUR\", \"USD\"]\n  && !transaction.sender.jurisdictions.exists(j, transaction.receiver.jurisdictions.exists(k, amma.country(j) == amma.country(k)))",
  "caveatCodes": [
    {
      "code": "fail:payment-information-missing",
      "disclosureClass": "public"
    }
  ]
}
```

Method (CEL source; its SHA-256, including the final newline, is the `methodDigest` above):

```cel
cel.bind(above, thresholds.exists(t, amma.sameCode(t, payment) && amma.gt(payment, t)),
  cel.bind(required, above ? (flowType == "P2P" ? requiredAboveP2P : requiredAbove) : requiredBelow,
    required.all(f, f in fieldsPresent)
      ? Result{verdict: "MET"}
      : Result{
          verdict: "NOT_MET",
          caveats: [Caveat{
            code: "fail:payment-information-missing",
            parameters: {
              "fieldSet": above ? (flowType == "P2P" ? "above-threshold-p2p" : "above-threshold") : "at-or-below-threshold",
              "missingCount": string(size(required.filter(f, !(f in fieldsPresent))))
            }
          }]
        }))
```

Interpretation document (published by the registry; its SHA-256 is `interpretation.digest` above):

```text
A cross-border transfer in EUR or USD carries the originator and beneficiary information of the applicable field set: the basic set at or below USD/EUR 1,000, the full set above it, and for person-to-person transfers above it also the originator's address and date of birth. Cross-border compares the parties' countries, ignoring subdivisions. The field lists are illustrative and must be copied from the revised Interpretive Note before production use.
```

Registry values (each pinned by the `valueDigest` of its input):

```json
{
  "thresholds": [
    {
      "amount": "1000",
      "code": "EUR"
    },
    {
      "amount": "1000",
      "code": "USD"
    }
  ],
  "requiredBelow": [
    "originator.name",
    "originator.account",
    "beneficiary.name",
    "beneficiary.account"
  ],
  "requiredAbove": [
    "originator.name",
    "originator.account",
    "beneficiary.name",
    "beneficiary.account",
    "beneficiary.country",
    "beneficiary.town"
  ],
  "requiredAboveP2P": [
    "originator.name",
    "originator.account",
    "originator.address",
    "originator.dateOfBirth",
    "beneficiary.name",
    "beneficiary.account",
    "beneficiary.country",
    "beneficiary.town"
  ]
}
```

Test vectors (all pass under cel-go):

| Case | Result |
|---|---|
| EUR 1,000.00 P2P with the basic fields: not above the threshold | MET |
| EUR 1,000.01 P2P with only the basic fields | NOT_MET (`fail:payment-information-missing`); `fieldSet`: `above-threshold-p2p`, `missingCount`: `4` |
| EUR 1,000.01 P2P with the full P2P fields | MET |
| USD 50,000.00 B2B with the above-threshold fields | MET |
| appliesWhen: EUR, DE to KE | applies |
| appliesWhen: EUR, domestic DE | does not apply |
| appliesWhen: USD, US-NM to US-CA (domestic) | does not apply |

### Category 7. Computed effects

**What it is.** The rule produces an amount (tax, fee, interest, refund), and the obligation checks
that the action used the right one. This is where exact decimal arithmetic and named rounding modes
matter, and where AMMA's Funds type and its ban on `double` matter for determinism.

**Examples of rules in this category.**
- VAT and financial transaction taxes.
- Backup or FATCA withholding.
- Interchange fees under the IFR caps.
- Interest for late execution under the UNCITRAL Model Law on International Credit Transfers
  (art. 17).

**Detailed example.** Article 11(2) of the OECD Model Tax Convention lets the source state tax
interest paid to a resident of the other state. Where the beneficial owner is resident in that other
state, the tax may not exceed 10% of the gross interest. Real treaties based on the Model use
different rates, so the rate is a registry value per treaty.

**How it is encoded.**
- The payer's home operator attests the gross interest and the tax withheld.
- The receiver's home operator attests that treaty residence is certified.
- A `reference` input marks the payment as interest.
- The method checks two things:
  - The transfer reconciles: net plus tax equals gross.
  - The tax does not exceed `mulRatio(gross, 10, 100, "DOWN")`. Rounding the cap down to the
    currency's minor unit is exact for this test. The 1,234.56 vectors show the cap of 123.456
    becoming 123.45, so withholding 123.46 fails.
- The two checks fail with different caveats, `fail:net-does-not-reconcile` and
  `fail:withholding-exceeds-treaty-rate` (with the rate applied), so an over-withholding can be routed
  differently from a misconstructed transfer.

```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://w3id.org/amma/v0.7"
  ],
  "id": "https://registry.example/amma/obligations/oecd-mtc-art11-interest-withholding-cap/2026-10-28",
  "type": "ObligationDefinition",
  "obligationType": "https://registry.example/amma/types/oecd-mtc-art11-interest-withholding-cap",
  "version": "2026-10-28",
  "label": "Tax withheld on treaty-eligible interest does not exceed the treaty rate of the gross amount",
  "authority": "law",
  "authorizedBy": "urn:amma:authority:example-registry",
  "authorizedAt": "2026-10-28T00:00:00Z",
  "sourceProvisions": [
    {
      "citation": "OECD Model Tax Convention on Income and on Capital, art. 11(2), as implemented by the applicable bilateral treaty",
      "uri": "https://www.oecd.org/en/topics/sub-issues/model-tax-convention-on-income-and-capital.html"
    }
  ],
  "interpretation": {
    "digest": "uEiBxYHDm7iRSIqnO3GZd10n_5ZICo4VhaoLQanln0OcFzQ",
    "uri": "https://registry.example/amma/interpretations/oecd-mtc-art11-interest-withholding-cap/2026-10-28.md",
    "note": "Tax withheld at most the treaty rate of gross, cap rounded down; net plus tax equals gross."
  },
  "reviews": [
    {
      "reviewedBy": "urn:amma:authority:example-registry:legal-review",
      "reviewedAt": "2026-10-27T00:00:00Z"
    }
  ],
  "inputs": [
    {
      "inputName": "payment",
      "source": "transaction",
      "key": "amount",
      "valueType": "Funds"
    },
    {
      "inputName": "incomeType",
      "source": "reference",
      "key": "oecd-mtc:income-type",
      "valueType": "string"
    },
    {
      "inputName": "treatyEligible",
      "source": "party-data",
      "party": "receiver",
      "key": "treaty-residence-certified",
      "valueType": "bool"
    },
    {
      "inputName": "grossIncome",
      "source": "party-data",
      "party": "sender",
      "key": "gross-income",
      "valueType": "Funds"
    },
    {
      "inputName": "taxWithheld",
      "source": "party-data",
      "party": "sender",
      "key": "tax-withheld",
      "valueType": "Funds"
    },
    {
      "inputName": "treatyRate",
      "source": "registry",
      "key": "treaty-art11-2-rate",
      "valueType": "list(int)",
      "valueDigest": "uEiDDi6D22I-plx7HvhmDMJayfZTrXlQpPHQz57WtErPcqQ"
    }
  ],
  "method": {
    "methodDigest": "uEiAF0ZZ_0PKo8Qu41RQ19LJUOOyGuEXNBRzQpOti4zUcag",
    "methodUri": "https://registry.example/amma/methods/oecd-mtc-art11-interest-withholding-cap/2026-10-28.cel"
  },
  "appliesWhen": "!transaction.sender.jurisdictions.exists(j, transaction.receiver.jurisdictions.exists(k, amma.country(j) == amma.country(k)))",
  "caveatCodes": [
    {
      "code": "fail:net-does-not-reconcile",
      "disclosureClass": "public"
    },
    {
      "code": "fail:withholding-exceeds-treaty-rate",
      "disclosureClass": "public"
    }
  ]
}
```

Method (CEL source; its SHA-256, including the final newline, is the `methodDigest` above):

```cel
incomeType != "interest" || !treatyEligible
  ? Result{verdict: "MET"}
  : amma.ne(amma.add(payment, taxWithheld), grossIncome)
    ? Result{verdict: "NOT_MET", caveats: [Caveat{code: "fail:net-does-not-reconcile"}]}
  : amma.gt(taxWithheld, amma.mulRatio(grossIncome, treatyRate[0], treatyRate[1], "DOWN"))
    ? Result{
        verdict: "NOT_MET",
        caveats: [Caveat{
          code: "fail:withholding-exceeds-treaty-rate",
          parameters: {"treatyRate": string(treatyRate[0]) + "/" + string(treatyRate[1])}
        }]
      }
    : Result{verdict: "MET"}
```

Interpretation document (published by the registry; its SHA-256 is `interpretation.digest` above):

```text
For interest paid to a beneficial owner whose treaty residence is certified, the tax withheld may not exceed the treaty rate of the gross interest, with the cap rounded down to the cent, and the amount paid plus the tax withheld must equal the gross interest. The rate is the applicable treaty's, recorded as a registry value.
```

Registry values (each pinned by the `valueDigest` of its input):

```json
{
  "treatyRate": [
    "10",
    "100"
  ]
}
```

Test vectors (all pass under cel-go):

| Case | Result |
|---|---|
| Gross 10,000.00, withheld 1,000.00, paid 9,000.00 | MET |
| Withheld 1,500.00 (15%) | NOT_MET (`fail:withholding-exceeds-treaty-rate`); `treatyRate`: `10/100` |
| Gross 1,234.56: cap is 123.456, so 123.46 exceeds it | NOT_MET (`fail:withholding-exceeds-treaty-rate`) |
| Gross 1,234.56, withheld 123.45 | MET |
| Net does not reconcile with gross minus tax | NOT_MET (`fail:net-does-not-reconcile`) |
| Residence not certified: treaty cap not claimed | MET |

### Category 8. Temporal and consequential duties

**What it is.** The action creates something that must happen later, or fixes when it takes effect.
AMMA evaluates before the action and may not depend on
what happens afterwards. So these rules can only be expressed as a duty, with a deadline, recorded
in the evidence. Whether the duty was met is checked later.

**Examples of rules in this category.**
- FATF R.11: keep transaction records for at least five years.
- FATF R.20: report suspicious transactions promptly.
- Basel LEX20.3: report a large-exposure breach to the supervisor immediately.
- UNCITRAL Model Law on International Credit Transfers art. 7(3): a receiving bank that does not
  accept an order must give notice of rejection within the stated time.

**Detailed example.** The UNCITRAL Model Law on International Credit Transfers (1992) applies when a
sending bank and its receiving bank are in different States (art. 1). Article 11:
- A receiving bank obliged to execute a payment order must, in principle, do so on the banking day
  it is received, and otherwise on the next banking day (para. 1).
- A later date specified in the order governs instead (para. 1).
- If it executes on the next day, it must do so for value as of the day of receipt (para. 2).
- An order received after the cut-off time may be treated as received on the next day (para. 5).

**How it is encoded.**
- Banking days and cut-off times depend on a calendar, so the home operator computes the
  `execute-by` time and attests it with the time of receipt.
- The method checks the two times are consistent. If the attested deadline is before receipt, the
  result is NOT_MET with `fail:deadline-before-receipt`: the evidence is self-contradictory.
- It records the duty as a `duty:execute-by` caveat whose parameters carry the deadline and the value
  date.
- Cross-border is approximated from the parties' countries (`amma.country`), because the descriptor
  does not name the banks.

```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://w3id.org/amma/v0.7"
  ],
  "id": "https://registry.example/amma/obligations/uncitral-mlict-art11-execution-time/2026-10-28",
  "type": "ObligationDefinition",
  "obligationType": "https://registry.example/amma/types/uncitral-mlict-art11-execution-time",
  "version": "2026-10-28",
  "label": "The receiving bank executes the payment order by the deadline in article 11, for value as of receipt",
  "authority": "law",
  "authorizedBy": "urn:amma:authority:example-registry",
  "authorizedAt": "2026-10-28T00:00:00Z",
  "sourceProvisions": [
    {
      "citation": "UNCITRAL Model Law on International Credit Transfers (1992), arts. 1 and 11(1), (2) and (5)",
      "uri": "https://uncitral.un.org/en/node/524"
    }
  ],
  "interpretation": {
    "digest": "uEiB-mV8pUZxUYPA_Hqy6o82x7lWWLf0-OlKgIaZ8OsNgYg",
    "uri": "https://registry.example/amma/interpretations/uncitral-mlict-art11-execution-time/2026-10-28.md",
    "note": "Execute by the attested article 11 deadline, for value as of receipt."
  },
  "reviews": [
    {
      "reviewedBy": "urn:amma:authority:example-registry:legal-review",
      "reviewedAt": "2026-10-27T00:00:00Z"
    }
  ],
  "inputs": [
    {
      "inputName": "receivedAt",
      "source": "party-data",
      "party": "sender",
      "key": "order-received-at",
      "valueType": "timestamp"
    },
    {
      "inputName": "executeBy",
      "source": "party-data",
      "party": "sender",
      "key": "order-execute-by",
      "valueType": "timestamp"
    }
  ],
  "method": {
    "methodDigest": "uEiBGZQhv7rqglNFnqdBCoGRec-1_OzIRMqOl1ucW78edzg",
    "methodUri": "https://registry.example/amma/methods/uncitral-mlict-art11-execution-time/2026-10-28.cel"
  },
  "appliesWhen": "!transaction.sender.jurisdictions.exists(j, transaction.receiver.jurisdictions.exists(k, amma.country(j) == amma.country(k)))",
  "caveatCodes": [
    {
      "code": "duty:execute-by",
      "disclosureClass": "public"
    },
    {
      "code": "fail:deadline-before-receipt",
      "disclosureClass": "public"
    }
  ]
}
```

Method (CEL source; its SHA-256, including the final newline, is the `methodDigest` above):

```cel
executeBy < receivedAt
  ? Result{verdict: "NOT_MET", caveats: [Caveat{code: "fail:deadline-before-receipt"}]}
  : Result{
      verdict: "MET",
      caveats: [Caveat{
        code: "duty:execute-by",
        parameters: {
          "executeBy": string(executeBy),
          "valueAsOf": string(receivedAt),
          "basis": "UNCITRAL Model Law on International Credit Transfers art. 11(1)-(2)"
        }
      }]
    }
```

Interpretation document (published by the registry; its SHA-256 is `interpretation.digest` above):

```text
A receiving bank executes a payment order by the deadline its home operator computes under article 11, from the time of receipt, banking days and cut-off times, for value as of receipt. Cross-border is approximated from the parties' countries, because the transaction descriptor does not name the banks.
```

Test vectors (all pass under cel-go):

| Case | Result |
|---|---|
| Received Monday, execute by Tuesday | MET_WITH_CAVEATS (`duty:execute-by`) |
| Attested deadline before receipt is inconsistent | NOT_MET (`fail:deadline-before-receipt`) |
| Timestamp with an offset is not canonical | UNDETERMINED (`input-invalid`) |
| appliesWhen: US to MX | applies |
| appliesWhen: Domestic | does not apply |
| appliesWhen: US-TX to US-NM (domestic) | does not apply |

### Category 9. Behavioral and intent rules

**What it is.** The law prohibits a purpose or a pattern: structuring payments to avoid a threshold,
layering, using money mules, exploiting an elderly customer and, in securities, wash trading,
spoofing or front-running. No method can establish intent. AMMA can only record indicators.  Heuristics do not determine a finding on their own.

**Examples of applicable rules.**
- FATF's Interpretive Note to R.10 treats apparently linked operations as one for threshold
  purposes. That is what makes splitting a payment pointless, and what makes it suspicious.
- FATF R.20 requires reporting of suspicious transactions.
- FATF R.21 prohibits disclosing ("tipping off") that a report is being filed.
- National laws turn the pattern into an offense. For example, 31 U.S.C. § 5324 prohibits
  structuring to evade reporting.

**The heuristic.** All three conditions must hold:
- this cash deposit is below the threshold;
- the sender's cash total in the last 72 hours is at or above it;
- either at least two recent deposits were close to the threshold, or the deposits were made at two
  or more locations.

**How it is encoded.**
- The window values come from the sender's home operator. Each input requires
  `aggregation: "customer"`, so the totals cover all of the customer's accounts with that operator,
  without revealing which accounts they are. Splitting deposits across operators stays invisible:
  aggregation across operators is impossible in AMMA.
- The finding is MET with a `review:structuring-indicators` caveat, `restricted` to the financial
  intelligence unit, so the public verdict stays MET and nothing tips off the depositor.


```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://w3id.org/amma/v0.7"
  ],
  "id": "https://registry.example/amma/obligations/fatf-structuring-indicators/2026-10-28",
  "type": "ObligationDefinition",
  "obligationType": "https://registry.example/amma/types/fatf-structuring-indicators",
  "version": "2026-10-28",
  "label": "Indicators that cash deposits are being split to stay below a threshold",
  "authority": "policy",
  "authorizedBy": "urn:amma:authority:example-registry",
  "authorizedAt": "2026-10-28T00:00:00Z",
  "sourceProvisions": [
    {
      "citation": "FATF Interpretive Note to Recommendation 10 (apparently linked operations)",
      "uri": "https://www.fatf-gafi.org/en/publications/Fatfrecommendations/Fatf-recommendations.html"
    },
    {
      "citation": "FATF Recommendation 20",
      "uri": "https://www.fatf-gafi.org/en/publications/Fatfrecommendations/Fatf-recommendations.html"
    }
  ],
  "inputs": [
    {
      "inputName": "payment",
      "source": "transaction",
      "key": "amount",
      "valueType": "Funds"
    },
    {
      "inputName": "thresholds",
      "source": "registry",
      "key": "fatf-r10-occasional-threshold",
      "valueType": "list(Funds)",
      "valueDigest": "uEiBGjKrkXNSkHJlIUanf32v7HW9SqX9-OIkX0_1F9ysYtg"
    },
    {
      "inputName": "windowTotal",
      "source": "party-data",
      "party": "sender",
      "key": "cash-total-72h",
      "valueType": "Funds",
      "aggregation": "customer"
    },
    {
      "inputName": "nearThresholdCount",
      "source": "party-data",
      "party": "sender",
      "key": "cash-near-threshold-count-72h",
      "valueType": "int",
      "aggregation": "customer"
    },
    {
      "inputName": "distinctLocations",
      "source": "party-data",
      "party": "sender",
      "key": "cash-distinct-locations-72h",
      "valueType": "int",
      "aggregation": "customer"
    }
  ],
  "method": {
    "methodDigest": "uEiAWME_61EvRrY25XjB6sZua9zb8pVfykFwV7GF4BoI2hw",
    "methodUri": "https://registry.example/amma/methods/fatf-structuring-indicators/2026-10-28.cel"
  },
  "appliesWhen": "transaction.rail == \"CASH\"",
  "caveatCodes": [
    {
      "code": "review:structuring-indicators",
      "disclosureClass": "restricted",
      "recipients": [
        "urn:amma:authority:example-fiu"
      ]
    }
  ]
}
```

Method (CEL source; its SHA-256, including the final newline, is the `methodDigest` above):

```cel
thresholds.exists(t, amma.sameCode(t, payment) && amma.lt(payment, t))
    && thresholds.exists(t, amma.sameCode(t, windowTotal) && amma.ge(windowTotal, t))
    && (nearThresholdCount >= 2 || distinctLocations >= 2)
  ? Result{
      verdict: "MET",
      caveats: [Caveat{
        code: "review:structuring-indicators",
        parameters: {
          "nearThresholdCount72h": string(nearThresholdCount),
          "distinctLocations72h": string(distinctLocations),
          "basis": "FATF INR.10 linked operations; R.20"
        }
      }]
    }
  : Result{verdict: "MET"}
```

Registry values (each pinned by the `valueDigest` of its input):

```json
{
  "thresholds": [
    {
      "amount": "15000",
      "code": "EUR"
    },
    {
      "amount": "15000",
      "code": "USD"
    }
  ]
}
```

Test vectors (all pass under cel-go):

| Case | Result |
|---|---|
| EUR 9,000 now, EUR 16,000 in 72h, 2 near-threshold deposits | MET_WITH_CAVEATS (`review:structuring-indicators`) |
| EUR 9,000 now, EUR 12,000 in 72h | MET |
| EUR 15,000 in one deposit is reported, not structured | MET |

### Category 10. Typology and red-flag scoring

**What it is.** Many weak indicators, none decisive, combined into a score that routes the action to
review. This is how published typologies are used in practice.

**Sources of indicators.**
- FATF typology reports and red-flag lists, for example the FATF–Egmont *Trade-based Money
  Laundering: Risk Indicators* (2021) and *Red Flag Indicators of ML/TF through Virtual Assets*
  (2020).
- The FATF's list of high-risk jurisdictions subject to a call for action under R.19.
  - Enhanced due diligence and countermeasures for those jurisdictions are literal requirements
    (categories 4 and 5).
  - Here the list is only one input to a score.

**The heuristic.** The example uses four indicators with integer weights:
- a round amount (a whole multiple of 1,000);
- a receiving account that passes on at least 90% of what it receives within 7 days;
- a sender reactivated after at least 365 days without activity;
- a party linked to a call-for-action jurisdiction.

A score of 50 or more adds a `review:typology-score` caveat that lists which indicators fired. The
weights and threshold are policy choices, not law, so the definition's `authority` is `policy`.

**How it is encoded.**
- The call-for-action list is a dataset. The network configuration names the current edition, here
  the June 2025 statement (`KP`, `IR`, `MM`), with its validity; when the FATF publishes a new
  statement, the network names a new dataset and the definition does not change.
- `cel.bind` names the round-amount test and the jurisdiction test once, and `amma.country` matches
  subdivision codes to their country.
- The `review:typology-score` caveat is `restricted` to the financial intelligence unit.

```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://w3id.org/amma/v0.7"
  ],
  "id": "https://registry.example/amma/obligations/fatf-typology-risk-score/2026-10-28",
  "type": "ObligationDefinition",
  "obligationType": "https://registry.example/amma/types/fatf-typology-risk-score",
  "version": "2026-10-28",
  "label": "Weighted red-flag score from FATF typology indicators",
  "authority": "policy",
  "authorizedBy": "urn:amma:authority:example-registry",
  "authorizedAt": "2026-10-28T00:00:00Z",
  "sourceProvisions": [
    {
      "citation": "FATF Recommendation 19 (higher-risk countries)",
      "uri": "https://www.fatf-gafi.org/en/publications/Fatfrecommendations/Fatf-recommendations.html"
    },
    {
      "citation": "FATF and Egmont Group, Trade-based Money Laundering: Risk Indicators (2021)"
    },
    {
      "citation": "FATF, Red Flag Indicators of ML/TF through Virtual Assets (2020)"
    }
  ],
  "inputs": [
    {
      "inputName": "tx",
      "source": "transaction",
      "key": "transaction",
      "valueType": "TransactionDescriptor"
    },
    {
      "inputName": "highRiskJurisdictions",
      "source": "dataset",
      "key": "fatf-r19-call-for-action",
      "valueType": "list(string)"
    },
    {
      "inputName": "weights",
      "source": "registry",
      "key": "typology-weights",
      "valueType": "list(int)",
      "valueDigest": "uEiCIhM2K00BFcIbme9Lme8KJ7_zVxQPkOhRsp52EHk9P-g"
    },
    {
      "inputName": "reviewAt",
      "source": "registry",
      "key": "typology-review-score",
      "valueType": "int",
      "valueDigest": "uEiBOxiGyJ-MOinLZeGV4WgvyC1AyAkxYmlbhprGKCZvbfA"
    },
    {
      "inputName": "passThroughPct",
      "source": "party-data",
      "party": "receiver",
      "key": "pass-through-pct-7d",
      "valueType": "int"
    },
    {
      "inputName": "daysDormant",
      "source": "party-data",
      "party": "sender",
      "key": "days-since-last-activity",
      "valueType": "int"
    }
  ],
  "method": {
    "methodDigest": "uEiBl0tfxoFfgPEPtQIOJiZJcI19ljs9spUVOtx9Fl3XJlg",
    "methodUri": "https://registry.example/amma/methods/fatf-typology-risk-score/2026-10-28.cel"
  },
  "caveatCodes": [
    {
      "code": "review:typology-score",
      "disclosureClass": "restricted",
      "recipients": [
        "urn:amma:authority:example-fiu"
      ]
    }
  ]
}
```

Method (CEL source; its SHA-256, including the final newline, is the `methodDigest` above):

```cel
cel.bind(roundAmount, tx.amount.fraction == 0u && tx.amount.amount >= 1000 && tx.amount.amount % 1000 == 0,
  cel.bind(highRisk, highRiskJurisdictions.exists(c,
      tx.sender.jurisdictions.exists(j, amma.country(j) == c) || tx.receiver.jurisdictions.exists(j, amma.country(j) == c)),
    (roundAmount ? weights[0] : 0) + (passThroughPct >= 90 ? weights[1] : 0)
        + (daysDormant >= 365 ? weights[2] : 0) + (highRisk ? weights[3] : 0) >= reviewAt
      ? Result{
          verdict: "MET",
          caveats: [Caveat{
            code: "review:typology-score",
            parameters: {
              "roundAmount": string(roundAmount),
              "passThrough": string(passThroughPct >= 90),
              "dormantReactivated": string(daysDormant >= 365),
              "highRiskJurisdiction": string(highRisk)
            }
          }]
        }
      : Result{verdict: "MET"}))
```

Registry values (each pinned by the `valueDigest` of its input):

```json
{
  "weights": [
    "20",
    "35",
    "25",
    "40"
  ],
  "reviewAt": "50"
}
```

Dataset, named by digest in the network configuration rather than in the definition:

```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://w3id.org/amma/v0.7"
  ],
  "type": "Dataset",
  "datasetKey": "fatf-r19-call-for-action",
  "publisher": "urn:amma:authority:example-fatf-statement-publisher",
  "asOf": "2025-06-13T00:00:00Z",
  "validUntil": "2025-10-24T23:59:59Z",
  "valueType": "list(string)",
  "value": [
    "KP",
    "IR",
    "MM"
  ]
}
```

Test vectors (all pass under cel-go):

| Case | Result |
|---|---|
| Round USD 50,000 into a pass-through account (20 + 35) | MET_WITH_CAVEATS (`review:typology-score`) |
| Ordinary USD 4,217.35 payment | MET |
| Dormant account paying a call-for-action jurisdiction (25 + 40) | MET_WITH_CAVEATS (`review:typology-score`) |


## 4. References

**UNCITRAL**
- UNCITRAL Model Law on International Credit Transfers (1992), arts. 1, 7, 11, 14, 17 — <https://uncitral.un.org/en/node/524>; text: <https://www.jus.uio.no/english/services/library/treaties/09/9-03/model-credit-transfer.html>
- UNCITRAL Model Law on Electronic Transferable Records (2017), arts. 10–11 — <https://uncitral.un.org/en/texts/ecommerce/modellaw/electronic_transferable_records>
- UNCITRAL Model Law on the Use and Cross-border Recognition of Identity Management and Trust Services (2022) — <https://uncitral.un.org/en/node/5709>
- United Nations Convention on the Assignment of Receivables in International Trade (2001), art. 17 — text: <https://wipolex-res.wipo.int/edocs/lexdocs/treaties/en/uncitral-arit/trt_uncitral_arit.pdf>; status: <https://uncitral.un.org/en/texts/securityinterests/conventions/receivables/status>

**FATF**
- The FATF Recommendations (R.6, R.10, R.11, R.12, R.16, R.19, R.20, R.21, R.22, R.23) and Interpretive Notes — <https://www.fatf-gafi.org/en/publications/Fatfrecommendations/Fatf-recommendations.html>
- R.16 revision, June 2025 (summaries): <https://www.cgap.org/blog/fatfs-revised-travel-rule-key-changes-for-payment-transparency>, <https://finreg.aoshearman.com/fatf-updates-standards-on-payment-transparency>
- R.21 tipping-off text: <https://cfatf-gafic.org/documents/fatf-40r/387-fatf-recommendation-21-tipping-off-and-confidentiality>

**OECD and Basel**
- OECD Model Tax Convention on Income and on Capital, art. 11 — <https://www.oecd.org/en/topics/sub-issues/model-tax-convention-on-income-and-capital.html>
- Basel Framework, LEX10 and LEX20 (large exposures) — <https://www.bis.org/committees/bcbs/basel-framework/standard/lex?allChapters=true>

**EU**
- Regulation (EU) 2024/1624 (AML Regulation), arts. 19(4) and 80 — <https://eur-lex.europa.eu/eli/reg/2024/1624/oj>; art. 19: <https://www.springlex.eu/en/packages/aml/amlr-regulation/article-19/>
- Commission Delegated Regulation (EU) 2018/389 (RTS on SCA), arts. 11 and 16 — <https://www.legislation.gov.uk/eur/2018/389/chapter/III>; EBA Q&A 2018_4225: <https://www.eba.europa.eu/single-rule-book-qa/-/qna/view/publicId/2018_4225>; Q&A 2019_4785: <https://eba.europa.eu/single-rule-book-qa/qna/view/publicId/2019_4785>
- Regulation (EU) 2015/751 (Interchange Fee Regulation) — <https://eur-lex.europa.eu/eli/reg/2015/751/oj>
- Regulation (EU) 2023/1113 (transfers of funds and crypto-assets) — <https://eur-lex.europa.eu/eli/reg/2023/1113/oj>
