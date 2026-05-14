---
name: web2-recon
description: Web2 recon pipeline — subdomain enumeration (subfinder, Chaos API, assetfinder, BBOT, alterx permutations, dnsgen, gotator, puredns, shuffledns), live host discovery (dnsx, httpx, tlsx, cdncheck), URL crawling (katana, waybackurls, gau), directory fuzzing (ffuf, kiterunner), JS analysis (LinkFinder, SecretFinder, source-map extraction with shuji/unwebpack-sourcemap, WASM reverse-engineering with wasm2wat), continuous monitoring (new subdomain alerts, JS change detection, GitHub commit watch, GraphQL schema drift, OpenAPI spec diff, favicon-hash drift, Discord/Slack alerting), `.well-known/` harvest (OIDC discovery, JWKS, SAML SP metadata, assetlinks.json, apple-app-site-association), GraphQL/OpenAPI/gRPC recon (graphw00f, clairvoyance, graphql-cop, grpcurl reflection), AI/LLM asset surface (LangServe, MCP servers, ChromaDB/Weaviate/Qdrant, open LLM proxies), mobile→web bridge (deep-link extraction, APK/IPA endpoint mining), Next.js `_next/data` JSON route mining, favicon-hash recon, ASN/CIDR pivots (amass intel, metabigor), Postman workspace search, Sourcegraph code search, GitHub dork catalog. Use when starting recon on any web2 target or when asked about asset discovery, subdomain enum, attack surface mapping, source map extraction, GraphQL fingerprinting, AI endpoint discovery, or continuous monitoring.
---

# WEB2 RECON PIPELINE

Full asset discovery from nothing to a prioritized URL list ready for hunting.

---

## SETUP (one-time)

```bash
# 1. Set your Chaos API key (get free key at chaos.projectdiscovery.io)
export CHAOS_API_KEY="your-key-here"
# Add to ~/.zshrc or ~/.bashrc for persistence:
echo 'export CHAOS_API_KEY="your-key-here"' >> ~/.zshrc

# 2. Update nuclei templates (run weekly)
nuclei -update-templates

# 3. Configure subfinder with API keys for more sources
mkdir -p ~/.config/subfinder
cat > ~/.config/subfinder/config.yaml << 'EOF'
# Get free keys at: virustotal.com, securitytrails.com, censys.io, shodan.io
virustotal: [YOUR_VT_KEY]
securitytrails: [YOUR_ST_KEY]
censys_apiid: YOUR_CENSYS_ID
censys_secret: YOUR_CENSYS_SECRET
shodan: [YOUR_SHODAN_KEY]
EOF

# 4. Verify all tools installed
which subfinder httpx dnsx nuclei katana waybackurls gau dalfox ffuf anew gf interactsh-client
```

---

## THE 5-MINUTE RULE

> If a target shows nothing interesting after 5 minutes of recon, move on. Don't burn hours on dead surface.

**5-minute kill signals:**
- All subdomains return 403 or static marketing pages
- No API endpoints visible in URLs
- No JavaScript bundles with interesting endpoint paths
- nuclei returns 0 medium/high findings
- No forms, no authentication, no user data

---

## STANDARD RECON PIPELINE

### Pre-Hunt: Always Run First

```bash
TARGET="target.com"

# Step 0: Passive — crt.sh certificate transparency (no API key needed)
curl -s "https://crt.sh/?q=%.${TARGET}&output=json" \
  | jq -r '.[].name_value' \
  | sed 's/\*\.//g' \
  | sort -u > /tmp/subs.txt
echo "[+] crt.sh: $(wc -l < /tmp/subs.txt) subdomains"

# Step 1: Chaos API (ProjectDiscovery — most comprehensive source)
curl -s "https://dns.projectdiscovery.io/dns/$TARGET/subdomains" \
  -H "Authorization: $CHAOS_API_KEY" \
  | jq -r '.[]' >> /tmp/subs.txt

echo "[+] Chaos returned $(wc -l < /tmp/subs.txt) subdomains"

# Step 2: subfinder (passive multi-source)
subfinder -d $TARGET -silent | anew /tmp/subs.txt
assetfinder --subs-only $TARGET | anew /tmp/subs.txt

echo "[+] Total subdomains after all sources: $(wc -l < /tmp/subs.txt)"

# Step 3: DNS resolution + live host check
cat /tmp/subs.txt | dnsx -silent | httpx -silent -status-code -title -tech-detect | tee /tmp/live.txt

echo "[+] Live hosts: $(wc -l < /tmp/live.txt)"

# Step 4: URL crawl
cat /tmp/live.txt | awk '{print $1}' | katana -d 3 -jc -kf all -silent | anew /tmp/urls.txt

# Step 5: Historical URLs
echo $TARGET | waybackurls | anew /tmp/urls.txt
gau $TARGET --subs | anew /tmp/urls.txt

echo "[+] Total URLs: $(wc -l < /tmp/urls.txt)"

# Step 6: Nuclei scan
nuclei -l /tmp/live.txt -t ~/nuclei-templates/ -severity critical,high,medium -o /tmp/nuclei.txt
```

### Output to Organized Directory

```bash
TARGET="target.com"
RECON_DIR="recon/$TARGET"
mkdir -p $RECON_DIR

# All outputs go here:
/tmp/subs.txt         → $RECON_DIR/subdomains.txt
/tmp/live.txt         → $RECON_DIR/live-hosts.txt
/tmp/urls.txt         → $RECON_DIR/urls.txt
/tmp/nuclei.txt       → $RECON_DIR/nuclei.txt
```

---

## ATTACK SURFACE TRIAGE

### Find Interesting Targets in URL List

```bash
# Parameters worth testing
cat /tmp/urls.txt | grep -E "[?&](id|user|file|path|url|redirect|next|src|token|key|api_key)=" | tee /tmp/interesting-params.txt

# API endpoints
cat /tmp/urls.txt | grep -E "/api/|/v1/|/v2/|/v3/|/graphql|/rest/|/gql" | tee /tmp/api-endpoints.txt

# File upload endpoints
cat /tmp/urls.txt | grep -E "upload|file|attachment|document|image|avatar|photo|media" | tee /tmp/uploads.txt

# Admin/internal paths
cat /tmp/urls.txt | grep -E "/admin|/internal|/debug|/test|/staging|/dev|/management|/console" | tee /tmp/admin-paths.txt

# Authentication endpoints
cat /tmp/urls.txt | grep -E "/oauth|/login|/auth|/sso|/saml|/oidc|/callback|/token" | tee /tmp/auth-paths.txt
```

### gf Patterns (Quick Classification)

```bash
# Install gf patterns: https://github.com/tomnomnom/gf
cat /tmp/urls.txt | gf xss | tee /tmp/xss-candidates.txt
cat /tmp/urls.txt | gf ssrf | tee /tmp/ssrf-candidates.txt
cat /tmp/urls.txt | gf idor | tee /tmp/idor-candidates.txt
cat /tmp/urls.txt | gf sqli | tee /tmp/sqli-candidates.txt
cat /tmp/urls.txt | gf redirect | tee /tmp/redirect-candidates.txt
cat /tmp/urls.txt | gf lfi | tee /tmp/lfi-candidates.txt
cat /tmp/urls.txt | gf rce | tee /tmp/rce-candidates.txt
```

---

## JS ANALYSIS

### SecretFinder (API keys, tokens in JS bundles)

```bash
# Activate venv
source ~/tools/SecretFinder/.venv/bin/activate

# Scan a single JS file
python3 ~/tools/SecretFinder/SecretFinder.py -i "https://target.com/static/js/main.js" -o cli

# Scan all JS URLs found in recon
cat /tmp/urls.txt | grep "\.js$" | head -50 | while read url; do
  echo "=== $url ==="
  python3 ~/tools/SecretFinder/SecretFinder.py -i "$url" -o cli 2>/dev/null
done

deactivate
```

### LinkFinder (Endpoints hidden in JS)

```bash
source ~/tools/LinkFinder/.venv/bin/activate

# Single JS file
python3 ~/tools/LinkFinder/linkfinder.py -i "https://target.com/app.js" -o cli

# All pages (crawls JS from HTML)
python3 ~/tools/LinkFinder/linkfinder.py -i "https://target.com" -d -o cli

deactivate
```

---

## DIRECTORY FUZZING

### ffuf — Standard Fuzzing

```bash
# Directory discovery on a live host
ffuf -u "https://target.com/FUZZ" \
     -w ~/wordlists/common.txt \
     -mc 200,201,204,301,302,307,401,403 \
     -ac \
     -t 40 \
     -o /tmp/ffuf-dirs.json

# API endpoint discovery
ffuf -u "https://target.com/api/FUZZ" \
     -w ~/wordlists/api-endpoints.txt \
     -mc 200,201,204,301,302 \
     -ac \
     -t 20

# IDOR fuzzing with authenticated request
# Create req.txt with Authorization: Bearer TOKEN
ffuf -request /tmp/req.txt \
     -request-proto https \
     -w <(seq 1 10000) \
     -fc 404 \
     -ac \
     -t 10
```

---

## TARGET SCORING — GO / NO-GO

Score before spending time. Skip if score < 4.

| Criterion | Points |
|---|---|
| Max bounty >= $5K | +2 |
| Large user base (>100K) or handles money | +2 |
| Program launched < 60 days ago | +2 |
| Complex features: API, OAuth, file upload, GraphQL | +1 |
| Recent code/feature changes (GitHub, changelog) | +1 |
| Private program (less competition) | +1 |
| Tech stack you know | +1 |
| Source code available | +1 |
| Prior disclosed reports to study | +1 |

**< 4:** Skip
**4-5:** Only if nothing better available
**6-8:** Good — spend 1-3 days
**>= 9:** Excellent — spend up to 1 week

### Pre-Dive Hard Kill Signals

1. Max bounty < $500 → not worth your time
2. All recent reports are N/A or duplicate → hunters saturated it
3. Scope is only a static marketing page → no attack surface
4. Company < 5 employees with no revenue → won't pay
5. Explicitly excludes your planned bug class in rules

---

## TECH STACK DETECTION (2 min)

```bash
# Response headers reveal backend
curl -sI https://target.com | grep -iE "server|x-powered-by|x-aspnet|x-runtime|x-generator"

# Common signals:
# Server: nginx + X-Powered-By: PHP/7.4 → PHP backend
# Server: gunicorn OR X-Powered-By: Express → Python/Node.js
# X-Powered-By: ASP.NET → .NET
# Server: Apache Tomcat → Java
# X-Runtime: Ruby → Ruby on Rails

# Framework from JS bundle paths:
# /_next/static/ → Next.js
# /static/js/main.chunk.js → CRA (React)
# /packs/ → Ruby on Rails + Webpacker
# /__nuxt/ → Nuxt.js (Vue)
```

### Stack → Primary Bug Class Map

| Stack | Hunt First | Hunt Second |
|---|---|---|
| Ruby on Rails | Mass assignment | IDOR (`:id` routes) |
| Django | IDOR (ModelViewSet, no object perms) | SSTI (mark_safe) |
| Flask | SSTI (render_template_string) | SSRF (requests lib) |
| Laravel | Mass assignment ($fillable) | IDOR (Eloquent, no ownership) |
| Express (Node.js) | Prototype pollution | Path traversal |
| Spring Boot | Actuator endpoints (/actuator/env) | SSTI (Thymeleaf) |
| ASP.NET | ViewState deserialization | Open redirect (ReturnUrl) |
| Next.js | SSRF via Server Actions | Open redirect via redirect() |
| GraphQL | Introspection → auth bypass on mutations | IDOR via node(id:) |
| WordPress | Plugin SQLi | REST API auth bypass |

---

## CONTINUOUS MONITORING SETUP

Set up once per target. Alerts you before other hunters.

### New Subdomain Alerts (daily cron)

```bash
#!/bin/bash
TARGET="target.com"
KNOWN="/tmp/$TARGET-subs-known.txt"

subfinder -d $TARGET -silent > /tmp/$TARGET-subs-fresh.txt
curl -s "https://dns.projectdiscovery.io/dns/$TARGET/subdomains" \
  -H "Authorization: $CHAOS_API_KEY" \
  | jq -r '.[]' >> /tmp/$TARGET-subs-fresh.txt

# Diff against known
NEW=$(comm -23 <(sort /tmp/$TARGET-subs-fresh.txt) <(sort $KNOWN 2>/dev/null))

if [ -n "$NEW" ]; then
  echo "NEW SUBDOMAINS: $NEW"
  echo "$NEW" >> $KNOWN
fi

# Schedule: crontab -e → 0 8 * * * /bin/bash ~/monitors/subs-watch.sh
```

### GitHub Commit Watch

```bash
#!/bin/bash
REPO="TargetOrg/target-app"
LAST_SHA="/tmp/$REPO-last-sha.txt"

CURRENT=$(curl -s "https://api.github.com/repos/$REPO/commits?per_page=1" | jq -r '.[0].sha')
KNOWN=$(cat $LAST_SHA 2>/dev/null)

if [ "$CURRENT" != "$KNOWN" ]; then
  echo "New commit on $REPO: $CURRENT"
  echo $CURRENT > $LAST_SHA
  # Get changed files
  curl -s "https://api.github.com/repos/$REPO/commits/$CURRENT" \
    | jq -r '.files[].filename' | grep -E "auth|middleware|route|permission|role|admin"
fi

# Schedule: */30 * * * * /bin/bash ~/monitors/github-watch.sh
```

---

## PORT SCANNING (often skipped — don't skip)

```bash
# naabu — fast port scanner from ProjectDiscovery
# Finds non-standard ports: 8080, 8443, 3000, 8888, 9000, etc.
cat /tmp/live.txt | awk '{print $1}' | naabu -port 80,443,8080,8443,3000,4000,5000,8000,8888,9000,9090,9200,6379 -silent | tee /tmp/open-ports.txt

# Why this matters: admin panels, debug services, internal APIs often run on alt ports
# Example wins: :8080/actuator/env (Spring Boot), :9200/_cat/indices (Elasticsearch), :6379 (Redis)
```

## SECRET SCANNING IN JS BUNDLES

```bash
# trufflehog — high-signal secret detection with entropy analysis
# Scans JS files and git repos
pip install trufflehog3 2>/dev/null || true
trufflehog filesystem --only-verified recon/$TARGET/ 2>/dev/null

# SecretFinder — manual JS bundle scan (already in tools/)
source ~/tools/SecretFinder/.venv/bin/activate
cat /tmp/urls.txt | grep "\.js$" | head -100 | while read url; do
  python3 ~/tools/SecretFinder/SecretFinder.py -i "$url" -o cli 2>/dev/null
done
deactivate

# Quick grep for common patterns in downloaded JS
wget -q -r -l 1 -A "*.js" -P /tmp/js-files/ "https://$TARGET" 2>/dev/null
grep -rn "api_key\|apiKey\|client_secret\|access_token\|private_key\|AWS_SECRET\|AKIA" /tmp/js-files/ 2>/dev/null
```

## GITHUB DORKING FOR TARGET

```bash
# Search GitHub for hardcoded secrets before hunting the app
TARGET_ORG="TargetOrgName"  # Check their GitHub org

# Useful dorks (search on github.com):
# org:TARGET_ORG password
# org:TARGET_ORG api_key
# org:TARGET_ORG "Authorization: Bearer"
# org:TARGET_ORG .env
# org:TARGET_ORG "BEGIN RSA PRIVATE KEY"

# CLI with gh (GitHub CLI):
gh search code "api_key" --owner "$TARGET_ORG" --json path,repository 2>/dev/null | jq '.'
gh search code "password" --owner "$TARGET_ORG" --json path,repository 2>/dev/null | head -20

# GitDorker (if installed):
python3 ~/tools/GitDorker/GitDorker.py -t GITHUB_TOKEN -d ~/tools/GitDorker/Dorks/alldorksv3 -q "$TARGET" -org
```

## 30-MINUTE RECON PROTOCOL

### Minutes 0-5: Read Program Page

```
Note:
- ALL in-scope assets (every domain listed)
- Out-of-scope list (read carefully — common trap)
- Safe harbor statement
- Impact types accepted (some exclude "low")
- Average bounty amount (signals program generosity)
```

### Minutes 5-15: Asset Discovery

Run the standard pipeline above. Focus on live.txt output.

### Minutes 15-25: Surface Map

Run gf patterns and the interesting-params grep above.

### Minutes 25-30: Manual Exploration

Open Burp Suite. Browse the app with proxy on:
1. Register an account
2. Perform main user actions (create/read/update/delete resources)
3. Note all API calls in Burp history
4. Look for endpoints not in your URL list

### After 30 min: Prioritize

```
Priority 1: API endpoints with ID parameters → IDOR candidates
Priority 2: File upload features → XSS/RCE candidates
Priority 3: OAuth/SSO flows → auth bypass candidates
Priority 4: Search/filter with user input → SQLi/SSRF/SSTI candidates
Priority 5: Admin/debug endpoints → auth bypass candidates
```

---

## BBOT — ALL-IN-ONE MODERN RECON ENGINE
> The 2024-2026 default. Replaces 80% of the standard pipeline with one command. Use BEFORE the manual pipeline to compare coverage.

### Install
```bash
pipx install bbot   # or: pip install bbot
bbot --check-deps   # validates installed external binaries
```

### Standard Modules
```bash
# Subdomain enum + cloud enum + web crawl + tech detect + JS analysis — one shot
bbot -t target.com -p subdomain-enum,cloud-enum,web-basic -o ./recon/$TARGET-bbot/

# Heavy: add active brute + screenshots + secrets
bbot -t target.com \
  -p subdomain-enum,cloud-enum,web-basic,web-thorough,subdomain-enum-heavy \
  -m gowitness,trufflehog,secretsdb \
  -o ./recon/$TARGET-bbot/

# Passive-only (when active scanning is out-of-scope)
bbot -t target.com -p subdomain-enum -rf passive -o ./recon/$TARGET-passive/
```

### What BBOT Finds That Subfinder Doesn't
- ASN-based asset discovery (related ranges + adjacent orgs)
- Cloud bucket enumeration during subdomain enum
- Apex domains via WHOIS pivot
- GitHub org → repo → secret scan in one chain
- Screenshot HTML report (`gowitness` module)
- DNS mutation generation (built-in alterx-like)

### BBOT → Standard Pipeline Bridge
```bash
# Feed BBOT's deduped subdomain list into the manual httpx pipeline
jq -r 'select(.type=="DNS_NAME") | .data' \
  ./recon/$TARGET-bbot/output.ndjson | sort -u > /tmp/subs.txt
# Continue with dnsx/httpx/katana from line 81
```

---

## PERMUTATION + MASS RESOLVE — FINDING SUBDOMAINS NO API HAS
> Wordlist + permutation generation finds dev/staging/prod variants that passive sources never see.

### alterx — Pattern-Based Permutations (ProjectDiscovery)
```bash
# Generate permutations from known subs
cat /tmp/subs.txt | alterx -enrich -silent > /tmp/perms.txt

# Custom patterns: prefix expansion
cat /tmp/subs.txt | alterx -p "{{word}}-{{sub}}.{{suffix}}" \
  -enrich -silent > /tmp/perms-custom.txt

echo "[+] Permutations generated: $(wc -l < /tmp/perms.txt)"
```

### dnsgen + gotator — Classic Permutation Generators
```bash
# dnsgen — Python-based, smaller but reliable patterns
dnsgen /tmp/subs.txt > /tmp/perms-dnsgen.txt

# gotator — Go-based, faster, more permutations
gotator -sub /tmp/subs.txt -perm ~/wordlists/perm-words.txt -depth 1 -numbers 3 -mindup -adv -md > /tmp/perms-gotator.txt
```

### puredns / shuffledns — Mass Resolve with Wildcard Filtering
```bash
# puredns (recommended) — handles wildcards, validates results
puredns resolve /tmp/perms.txt \
  -r ~/wordlists/resolvers.txt \
  --rate-limit 5000 \
  -w /tmp/perms-live.txt

# shuffledns — same family, ProjectDiscovery
shuffledns -d $TARGET -list /tmp/perms.txt \
  -r ~/wordlists/resolvers.txt \
  -mode resolve -silent | tee /tmp/perms-live.txt
```

### Get Fresh Resolvers
```bash
# Trickest's daily-updated resolver list
curl -s https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt \
  > ~/wordlists/resolvers.txt
```

---

## TLS / CDN / FAVICON / ASN RECON
> 4 passive techniques that find origin servers and related infrastructure that subdomain enum misses.

### tlsx — TLS Metadata Harvesting (ProjectDiscovery)
```bash
# Pull SAN/CN/Issuer from every live host — finds hidden hostnames
cat /tmp/live.txt | awk '{print $1}' | tlsx -san -cn -silent | tee /tmp/tls-sans.txt

# Pivot: any SAN that's a sibling domain = new attack surface
cat /tmp/tls-sans.txt | grep -E "\.${TARGET}|partner-of-${TARGET}" | sort -u

# JA3/JA4 fingerprint (identifies CDN/WAF/origin type)
cat /tmp/live.txt | awk '{print $1}' | tlsx -ja3 -ja4 -silent
```

### cdncheck — Separate CDN-Fronted from Origin
```bash
# Filter CDN IPs out of port-scan targets (don't scan Cloudflare ranges)
cat /tmp/live.txt | awk '{print $1}' | cdncheck -silent -resp \
  | grep -v "cloudflare\|akamai\|fastly\|cloudfront\|incapsula" > /tmp/origin-hosts.txt
```

### Favicon Hash Recon — Find Related Infra by Logo
```bash
# Compute favicon hash (MD5 or MMH3)
curl -s https://$TARGET/favicon.ico | md5sum
# Or MMH3 (Shodan-compatible)
python3 -c "import mmh3, base64, requests; print(mmh3.hash(base64.encodebytes(requests.get('https://$TARGET/favicon.ico').content)))"

# Pivot in Shodan / FOFA / Censys
# Shodan: http.favicon.hash:-2057558316
# FOFA:    icon_hash="-2057558316"
# Censys:  services.http.response.favicons.shodan_hash:-2057558316
```

### ASN / CIDR Pivots
```bash
# amass intel — get all domains under an ASN
amass intel -asn 12345 -o /tmp/asn-domains.txt

# metabigor — ASN/IP/CIDR pivots
metabigor net --asn 'AS12345' -v
metabigor net --org 'TargetOrgName' -v

# bgp.he.net web lookup → company name → all ASNs they own
# Then mass-resolve each CIDR with naabu/masscan
```

### Cert Transparency Beyond crt.sh
```bash
# certspotter — same data, different lens (sometimes catches what crt.sh misses)
curl -s "https://api.certspotter.com/v1/issuances?domain=$TARGET&include_subdomains=true&expand=dns_names" \
  | jq -r '.[].dns_names[]' | sort -u | anew /tmp/subs.txt

# Censys API (free tier — 250 queries/month)
curl -s "https://search.censys.io/api/v2/certificates/search?q=parsed.names:$TARGET" \
  -u "$CENSYS_API_ID:$CENSYS_SECRET" | jq -r '.result.hits[].parsed.names[]'
```

---

## SOURCE MAPS + WASM REVERSE ENGINEERING
> Minified production JS often ships `.map` files. Source maps give you original variable names, comments, file structure — gold for finding endpoints and secrets.

### Detect Source Maps
```bash
# Look at end of every JS bundle
cat /tmp/urls.txt | grep "\.js$" | head -20 | while read js; do
  TAIL=$(curl -s "$js" | tail -1)
  if echo "$TAIL" | grep -q "sourceMappingURL"; then
    echo "[+] $js has source map: $TAIL"
  fi
done

# Also try appending .map directly
curl -s -o /dev/null -w "%{http_code}\n" "https://$TARGET/static/js/main.js.map"
```

### Extract with shuji / unwebpack-sourcemap
```bash
# shuji — restores webpack source from .map file
npm install -g shuji
shuji https://target.com/static/js/main.js.map -o /tmp/restored-src/

# unwebpack-sourcemap (Python alt)
pip install unwebpack-sourcemap
python3 -m unwebpack_sourcemap --output-directory /tmp/restored-src/ https://target.com/static/js/main.js.map

# Now grep restored source like a normal codebase
grep -rn "api_key\|API_URL\|endpoint\|/admin\|secret" /tmp/restored-src/
```

### WASM Reverse Engineering
```bash
# Identify WASM in JS bundles
cat /tmp/urls.txt | grep "\.wasm$"
# Or grep HTML for: WebAssembly.instantiate, .wasm fetch

# Decompile WASM → WAT (text format) → readable
curl -s https://target.com/app.wasm -o /tmp/app.wasm
wasm2wat /tmp/app.wasm > /tmp/app.wat        # from wabt toolkit
wasm-decompile /tmp/app.wasm > /tmp/app.dec  # higher-level pseudo-C

# Look for exported function names, embedded strings (often endpoint URLs, keys)
strings /tmp/app.wasm | grep -E "http|api|key|secret|/v1|/api"
```

---

## `.well-known/` + SAML / OIDC / JWKS METADATA HARVEST
> Standardized auth metadata endpoints. Almost no recon doc covers these but they reveal the entire SSO/JWT attack surface in one fetch.

### Standard `.well-known/` Endpoints
```bash
# Hit every known well-known path on every live host
for path in openid-configuration oauth-authorization-server jwks.json \
            security.txt assetlinks.json apple-app-site-association \
            host-meta change-password dnt-policy.txt webfinger; do
  echo "=== /.well-known/$path ==="
  curl -s -o /dev/null -w "%{http_code}\n" "https://$TARGET/.well-known/$path"
done
```

### OIDC Discovery — Maps Full OAuth Surface
```bash
# Fetch full OIDC config
curl -s "https://$TARGET/.well-known/openid-configuration" | jq .

# Critical fields to extract:
# - authorization_endpoint    → OAuth start
# - token_endpoint            → code exchange
# - jwks_uri                  → JWT signing keys
# - registration_endpoint     → dynamic client registration (often RCE-able)
# - introspection_endpoint    → token introspection
# - revocation_endpoint       → token revocation
# - end_session_endpoint      → logout
# - request_uri_parameter_supported → SSRF candidate via request_uri
# - response_types_supported  → mix-up attack candidates
# - grant_types_supported     → look for implicit/password (deprecated, often broken)
# - id_token_signing_alg_values_supported → JWT confusion candidates (HS256 + RS256 both = JWK injection viable)
```

### JWKS — Public Keys for JWT Confusion Attacks
```bash
# Pull the JWKS — every key here is a target for alg-confusion / kid attacks
curl -s "https://$TARGET/.well-known/jwks.json" | jq .

# Extract each public key to PEM (use for HS256-with-RS256-key attacks)
curl -s "https://$TARGET/.well-known/jwks.json" \
  | jq -r '.keys[] | @base64' | while read k; do
    echo "$k" | base64 -d | jq -r '. | {kid, alg, kty, use, n, e}'
done
```

### SAML SP Metadata
```bash
# Try every standard SAML metadata path
for path in saml/metadata Shibboleth.sso/Metadata auth/saml2/sp-metadata \
            sso/saml/metadata simplesaml/saml2/idp/metadata.php; do
  echo "=== /$path ==="
  curl -s "https://$TARGET/$path" | head -50
done

# Key SAML metadata fields to extract:
# - AssertionConsumerService URLs    → XSW injection targets
# - SingleLogoutService              → SLO-based ATO candidates
# - KeyDescriptor                    → IdP signing cert (signature stripping target)
# - NameIDFormat                     → comment injection candidates
# - AttributeConsumingService        → field-level injection
```

### Android / iOS Deep-Link Manifests
```bash
# Android — every host with assetlinks.json shares cookies/auth with mobile app
curl -s "https://$TARGET/.well-known/assetlinks.json" | jq .
# Look for package_name + sha256_cert_fingerprints → maps mobile app to this domain
# Important: the same domain handles deep-link auth flows = test deep-link OAuth flows

# iOS — Apple App Site Association
curl -s "https://$TARGET/.well-known/apple-app-site-association" | jq .
curl -s "https://$TARGET/apple-app-site-association" | jq .
# Look for `applinks.details[].paths` → routes that mobile intercepts (often auth callback)
```

---

## GRAPHQL / OPENAPI / gRPC RECON
> APIs that expose introspection or reflection give you the entire schema for free.

### GraphQL Endpoint Discovery
```bash
# Sweep common paths
for path in graphql api/graphql v1/graphql v2/graphql gql query \
            graphiql playground altair voyager api graphql-api; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST \
    -H "Content-Type: application/json" \
    -d '{"query":"{__typename}"}' "https://$TARGET/$path")
  [ "$CODE" != "404" ] && echo "[+] GraphQL candidate: /$path → $CODE"
done
```

### graphw00f — Fingerprint the GraphQL Engine
```bash
# Identifies: Apollo, Hasura, Graphene, Sangria, AWS AppSync, Yoga, etc.
# Engine-specific bugs differ — Apollo's persisted-query bypass ≠ Hasura's auth bypass
pip install graphw00f
graphw00f -t https://target.com/graphql
```

### clairvoyance — Schema Recovery When Introspection Is Disabled
```bash
# Uses field-suggestions error messages to brute-force the schema
pip install clairvoyance
clairvoyance -o /tmp/schema.json -w ~/wordlists/graphql-fields.txt https://target.com/graphql

# Now you have full schema even without introspection — find auth-missing mutations
```

### graphql-cop — Misconfiguration Scanner
```bash
# Tests for: introspection, alias overloading, batch query, debug field, etc.
pip install graphql-cop
graphql-cop -t https://target.com/graphql
```

### OpenAPI / Swagger Harvest
```bash
# Sweep every standard spec path
for path in swagger.json openapi.json v3/api-docs api-docs.json \
            __swagger__ swagger/v1/swagger.json api/swagger.json \
            api/openapi.json apidocs swagger-ui.html \
            redoc swagger-ui/index.html; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" "https://$TARGET/$path")
  [ "$CODE" = "200" ] && echo "[+] OpenAPI: /$path"
done

# Convert spec → testable endpoint list
curl -s https://target.com/openapi.json | jq -r '.paths | keys[]' > /tmp/openapi-paths.txt
```

### kiterunner — API Endpoint Brute (assetnote)
```bash
# Massive wordlist of real API routes
kr scan https://target.com -w ~/wordlists/routes-large.kite -o /tmp/kr.txt
kr brute https://target.com -w ~/wordlists/routes-large.kite -o /tmp/kr-brute.txt
```

### gRPC Reflection Probe
```bash
# If reflection enabled → full schema for free
grpcurl -plaintext target.com:443 list
grpcurl -plaintext target.com:443 list package.ServiceName
grpcurl -plaintext target.com:443 describe package.ServiceName.MethodName

# gRPC-web (REST gateway) sniff
curl -s -X POST "https://target.com/api/grpc/package.ServiceName/MethodName" \
  -H "Content-Type: application/grpc-web+proto"
```

---

## POSTMAN / SOURCEGRAPH / GIST / PASTEBIN DORKS
> Public collections, public code searches, public secret pastes. Most hunters skip these.

### Postman Public Workspaces
```bash
# Web search: https://www.postman.com/search?q=ORG_NAME
# Often finds: leaked API collections with hardcoded tokens, internal endpoint maps

# CLI scrape (no official API)
curl -s "https://www.postman.com/_api/ws/proxy" \
  -X POST -H "Content-Type: application/json" \
  -d '{"service":"search","method":"POST","path":"/search-all","body":{"queryText":"target.com"}}'
```

### Sourcegraph Code Search (Public)
```bash
# Browser: https://sourcegraph.com/search?q=context:global+TARGET_ORG&patternType=regexp
# Sourcegraph indexes way more than GitHub search (forks, archives, mirrors)

# CLI via src-cli
src search 'context:global repo:^github\.com/TargetOrg/.* password' -json
```

### GitHub Gist + Pastebin Spreads
```bash
# GitHub Gists indexed in regular code search
# https://github.com/search?type=code&q=$TARGET+password
# Add specific extensions
gh search code "$TARGET password extension:env" --json path,repository
gh search code "$TARGET access_token extension:json" --json path,repository
gh search code "$TARGET filename:.aws/credentials" --json path,repository

# Pastebin scraping (third-party — psbdmp.ws, pastebin-scraper)
curl -s "https://psbdmp.ws/api/search/$TARGET" | jq -r '.data[].id' \
  | while read id; do curl -s "https://psbdmp.ws/api/dump/get/$id" | jq -r '.data'; done
```

### Expanded GitHub Dork Catalog
```bash
# Run each as: gh search code "$DORK org:$TARGET_ORG" --json path,repository
DORKS=(
  '"BEGIN RSA PRIVATE KEY"'
  '"BEGIN OPENSSH PRIVATE KEY"'
  'filename:.npmrc _authToken'
  'filename:.dockercfg auth'
  'filename:.travis.yml secret'
  'filename:.aws/credentials aws_secret_access_key'
  'filename:.env DB_PASSWORD'
  'filename:wp-config.php DB_PASSWORD'
  'filename:.htpasswd'
  'filename:.git-credentials'
  'filename:database.yml password'
  'filename:settings.py SECRET_KEY'
  'extension:pem private'
  'extension:ppk private'
  'extension:sql password'
  '"AKIA" extension:env'
  '"sk_live_" extension:js'   # Stripe live keys
  '"xoxb-" OR "xoxp-"'        # Slack tokens
  '"ghp_" OR "gho_"'          # GitHub PATs
  '"AIza" extension:js'       # Google API
)
for d in "${DORKS[@]}"; do
  echo "=== $d ==="
  gh search code "$d org:$TARGET_ORG" --json path,repository --limit 5 2>/dev/null
done
```

---

## AI / LLM ASSET SURFACE
> 2024-2026 surge: every company adds AI features. Most expose their orchestration layer directly.

### Discover AI Endpoints
```bash
# Path sweep — endpoints commonly added by AI features
for path in api/chat api/completion api/generate api/embeddings api/rag api/agent \
            api/v1/chat chat assistant copilot bot ai-search ask \
            llm prompts agents mcp tools function-call rag-query \
            v1/completions v1/embeddings v1/chat/completions; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" "https://$TARGET/$path")
  [ "$CODE" != "404" ] && echo "[+] AI candidate: /$path → $CODE"
done
```

### LangChain / LangServe Dev Servers (Often Exposed)
```bash
# LangServe default routes — many companies leave these in prod
for path in chat invoke stream playground batch input_schema output_schema config_schema; do
  curl -s -o /dev/null -w "/$path → %{http_code}\n" "https://$TARGET/$path"
done
# /playground = full chat UI exposed
# /input_schema = leaks tool schema (sometimes leaks API keys in descriptions)
```

### MCP (Model Context Protocol) Servers
```bash
# MCP servers exposed over HTTP — emerging 2025 surface
# Default ports: 3000, 8080, 8000 — look for SSE endpoints
for port in 3000 8000 8080 8888 9000; do
  curl -s "https://$TARGET:$port/sse" -H "Accept: text/event-stream" --max-time 3
  curl -s "https://$TARGET:$port/messages" --max-time 3
done

# MCP manifest discovery
curl -s "https://$TARGET/.well-known/mcp.json"
curl -s "https://$TARGET/mcp/manifest"
```

### Vector DB Exposure (RAG Pipelines)
```bash
# ChromaDB default port 8000 — no auth by default
curl -s "https://$TARGET:8000/api/v1/heartbeat"
curl -s "https://$TARGET:8000/api/v1/collections"

# Weaviate default port 8080
curl -s "https://$TARGET:8080/v1/schema"
curl -s "https://$TARGET:8080/v1/objects"

# Pinecone — usually api.pinecone.io but check for self-hosted
curl -s "https://$TARGET/v1/indexes"

# Qdrant default port 6333
curl -s "https://$TARGET:6333/collections"
```

### LLM Proxy Detection (OpenAI/Anthropic Compatible)
```bash
# Many orgs expose unauth'd LLM proxies — usable as free GPT-4 or to leak system prompts
curl -s -X POST "https://$TARGET/v1/chat/completions" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4","messages":[{"role":"user","content":"hi"}]}'

# If returns valid OpenAI response without an Authorization header = open LLM proxy
# Impact: bypass of paid API + system prompt extraction + tool execution
```

---

## MOBILE → WEB SURFACE BRIDGE
> Mobile apps + web auth share cookies/JWTs. assetlinks.json and AASA reveal mobile-only routes that the web team forgot about.

### Extract Deep-Link Routes from Manifest
```bash
# Already fetched above — parse routes
curl -s "https://$TARGET/.well-known/assetlinks.json" \
  | jq -r '.[].target.namespace + ": " + (.[].target.package_name // "n/a")'

curl -s "https://$TARGET/.well-known/apple-app-site-association" \
  | jq -r '.applinks.details[].paths[]'

# Each path is a route the mobile app handles via Universal Links
# Often: /reset-password, /verify, /oauth-callback, /magic-link
# Bug: web-facing version of these routes often lacks the auth that mobile assumes
```

### Pull APK + Extract Endpoints (when in scope)
```bash
# Download APK from APKPure or Google Play (via gplaycli)
apkpure download com.target.app -p ./

# Decompile
apktool d target.apk -o /tmp/target-apk/
jadx target.apk -d /tmp/target-apk-src/

# Extract endpoints from strings + decompiled Java
grep -rEo 'https?://[a-zA-Z0-9./_-]+' /tmp/target-apk-src/ | sort -u
grep -rEo '"/api/[a-zA-Z0-9./_-]+"' /tmp/target-apk-src/ | sort -u

# Frida-friendly endpoints
strings target.apk | grep -E "api_key|secret|/api/|jwt|bearer"
```

### iOS .ipa Surface
```bash
# Pull binary, run class-dump or otool to extract endpoints
class-dump -H target.app -o /tmp/headers/
strings target.app/target | grep -E "https?://|/api/"
```

---

## NEXT.JS / SPA-SPECIFIC ENDPOINT MINING
> Single-page apps hide most of their routes in JS-driven data calls. Standard crawlers miss them.

### Next.js `_next/data/*` Route Mining
```bash
# Find the Next.js buildId
BUILD_ID=$(curl -s https://$TARGET/ | grep -oP '"buildId":"\K[^"]+' | head -1)
echo "[+] Build ID: $BUILD_ID"

# Every app page has a JSON twin at /_next/data/$BUILD_ID/<route>.json
# Sweep common routes
for route in account settings profile dashboard admin users orders billing; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" "https://$TARGET/_next/data/$BUILD_ID/$route.json")
  [ "$CODE" = "200" ] && echo "[+] JSON: /_next/data/$BUILD_ID/$route.json"
done

# Also: /_next/static/<buildId>/_buildManifest.js exposes ALL route paths
curl -s "https://$TARGET/_next/static/$BUILD_ID/_buildManifest.js"
```

### Next.js Server Action Endpoints
```bash
# Server Actions are POSTed to the current URL with Next-Action header
# Grep HTML for: data-action= or formAction= references
curl -s https://$TARGET/ | grep -oE 'data-action="[^"]+"' | head
# These often skip CSRF protection — test them for IDOR
```

### React / Vue / Angular Route Manifests
```bash
# webpack manifests
curl -s https://$TARGET/static/js/manifest.js
# CRA precache list
curl -s https://$TARGET/precache-manifest.*.js
# Nuxt route map
curl -s https://$TARGET/__nuxt/*.js | grep -oE '"/[a-z][a-zA-Z0-9/_-]+"'
```

---

## CONTINUOUS MONITORING — EXPANSION
> Beyond subdomain diff: watch every artifact that changes. Diff = new attack surface.

### JS Bundle Hash Diff (catches deploys)
```bash
#!/bin/bash
TARGET="target.com"
STATE_DIR="$HOME/.monitor/$TARGET"
mkdir -p $STATE_DIR

# Fetch all current JS URLs + hashes
curl -s https://$TARGET/ | grep -oE 'src="[^"]+\.js[^"]*"' | sed 's/src="//;s/"$//' \
  | while read js; do
    HASH=$(curl -s "https://$TARGET$js" | sha256sum | cut -d' ' -f1)
    echo "$js $HASH"
  done > $STATE_DIR/js-current.txt

# Diff against last snapshot
if [ -f "$STATE_DIR/js-last.txt" ]; then
  DIFF=$(diff $STATE_DIR/js-last.txt $STATE_DIR/js-current.txt)
  [ -n "$DIFF" ] && echo "JS CHANGED: $DIFF"
fi
cp $STATE_DIR/js-current.txt $STATE_DIR/js-last.txt
# Schedule: 0 */2 * * *
```

### GraphQL Schema Drift
```bash
# Snapshot the schema daily; alert on any new mutation or field
curl -s -X POST -H "Content-Type: application/json" \
  -d '{"query":"{__schema{types{name fields{name}}}}"}' \
  https://$TARGET/graphql | jq -S . > $STATE_DIR/graphql-current.json

diff $STATE_DIR/graphql-last.json $STATE_DIR/graphql-current.json | head
# Each new mutation = test for auth presence
```

### OpenAPI Spec Diff
```bash
curl -s https://$TARGET/openapi.json | jq -S . > $STATE_DIR/openapi-current.json
diff $STATE_DIR/openapi-last.json $STATE_DIR/openapi-current.json
# Each new path = potentially un-tested endpoint
```

### ASN / IP / Favicon Drift
```bash
# IP change on apex domain — possible migration to new infra
DIG=$(dig +short $TARGET A | sort)
[ "$DIG" != "$(cat $STATE_DIR/ip-last 2>/dev/null)" ] && \
  echo "IP DRIFT: $DIG" && echo "$DIG" > $STATE_DIR/ip-last

# Favicon hash drift = potential rebrand / new app deploy
NEW_HASH=$(curl -s https://$TARGET/favicon.ico | md5sum | cut -d' ' -f1)
[ "$NEW_HASH" != "$(cat $STATE_DIR/favicon-last 2>/dev/null)" ] && \
  echo "FAVICON DRIFT: $NEW_HASH" && echo "$NEW_HASH" > $STATE_DIR/favicon-last
```

### Discord / Slack Webhook Alerting
```bash
# One-liner alert function
alert() {
  curl -s -X POST "$DISCORD_WEBHOOK" \
    -H "Content-Type: application/json" \
    -d "{\"content\":\"[$TARGET] $1\"}"
}

# Wire into every monitor above:
[ -n "$NEW_SUBS" ] && alert "New subs: $NEW_SUBS"
[ -n "$JS_DIFF" ] && alert "JS bundles changed"
[ -n "$SCHEMA_DIFF" ] && alert "GraphQL schema changed"
```

---

## RECON OUTPUT → TARGET-SCORE INTEGRATION
> Feed recon artifacts back into the GO/NO-GO scoring rubric.

### Auto-Score from Recon Output
```bash
score_target() {
  local TARGET=$1
  local SCORE=0

  # +2 if recon found GraphQL endpoint
  [ -s /tmp/$TARGET-graphql.txt ] && SCORE=$((SCORE+2))
  # +2 if recon found OAuth/SSO endpoints
  [ -s /tmp/$TARGET-auth-paths.txt ] && SCORE=$((SCORE+2))
  # +1 if recon found file upload features
  [ -s /tmp/$TARGET-uploads.txt ] && SCORE=$((SCORE+1))
  # +1 if recon found admin paths
  [ -s /tmp/$TARGET-admin-paths.txt ] && SCORE=$((SCORE+1))
  # +2 if any source maps recovered
  [ -d /tmp/restored-src/ ] && SCORE=$((SCORE+2))
  # +1 if any subdomain takeover candidates
  [ -s /tmp/takeovers.txt ] && SCORE=$((SCORE+1))
  # +2 if any unauth GraphQL/OpenAPI schema obtained
  [ -s /tmp/schema.json ] && SCORE=$((SCORE+2))

  echo "Recon-derived score: $SCORE"
  [ $SCORE -lt 4 ] && echo "VERDICT: SKIP (score < 4)"
  [ $SCORE -ge 9 ] && echo "VERDICT: EXCELLENT — spend a week"
}
```
