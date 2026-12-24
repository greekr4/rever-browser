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
