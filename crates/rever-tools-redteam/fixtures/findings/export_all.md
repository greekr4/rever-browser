# Reversing Session Findings

**2 confirmed · 4 to verify · 3 recon** _(1 duplicate report merged)_

## Confirmed (2)

### API key in bundle
_🟠 high · Secrets / Keys · status: validated_

key=abc

**Evidence:** `req-7`, `req-8`

### SQL injection in /v1/search q
_🟠 high · Vulnerabilities · status: validated · tags: sqli, db · request: `req-3`_

Error-based SQLi at https://api.shop.test/v1/search?q=1
contact ad****@shop.test or 010-****-****

**Fix:** Send the value as a bound parameter, never as part of the SQL text. Names of columns or sort orders come from a fixed list. Send the same request again: a quote must give no database error, and a true and a false condition must give the same result.

**Evidence:** `req-4`, `e1`

**Repro:**
```
curl "https://api.shop.test/v1/search?q=1%27" -H "X-User: te****@shop.test"
```

## Needs verification (4)

_Unproven — this read-only scan could not confirm these. Check the code or a live request before acting; absence of a client-side control is not proof of a server-side one._

### Other site note
_🟡 medium · Vulnerabilities · status: candidate_

On another site.

### Reflected XSS in /v1/echo msg
_🟡 medium · Vulnerabilities · status: candidate · tags: xss_

Payload reflected at https://api.shop.test/v1/echo

**Fix:** Encode the value for the place it is written to: HTML text, attributes and scripts each need their own encoding. Keep the automatic escaping of the template on for this value. Send the same request again: the tags must come back as visible text and not as markup.

**Not proven:** recorded as critical, shown as medium. Missing: a second piece of evidence that shows the impact.

**Evidence:** `req-9`

### Missing rate limit on login
_🟡 medium · Auth Flow · status: candidate_

No lockout after 50 attempts.

### Legacy note
_🟢 low · Other · status: candidate_

No category, tags, evidence or status.

## Attack surface & recon (3)

- **Legacy TLS accepted** _(🟡 medium, Other)_
- **shop.test item list** _(🟢 low, API Endpoints)_ · `req-1`
- **No origin** _(ℹ️ info, Other)_
