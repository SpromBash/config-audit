# Rule catalog

Generated from `src/config_audit/data/rules.yaml` with `config-audit rules --markdown -o docs/rules.md`. Do not edit by hand.

## HTTP security headers (26 rules)

| ID | Severity | Title |
|---|---|---|
| [`HTTP-NO-HTTPS`](#http-no-https) | high | Site is only available over plain HTTP |
| [`HTTP-NO-REDIRECT-TO-HTTPS`](#http-no-redirect-to-https) | medium | HTTP does not redirect to HTTPS |
| [`HTTP-HSTS-MISSING`](#http-hsts-missing) | medium | Strict-Transport-Security header missing |
| [`HTTP-HSTS-SHORT`](#http-hsts-short) | low | HSTS max-age is too short ({max_age} seconds) |
| [`HTTP-HSTS-NO-SUBDOMAINS`](#http-hsts-no-subdomains) | low | HSTS does not include subdomains |
| [`HTTP-HSTS-INVALID`](#http-hsts-invalid) | low | Strict-Transport-Security header is malformed |
| [`HTTP-CSP-MISSING`](#http-csp-missing) | medium | Content-Security-Policy header missing |
| [`HTTP-CSP-REPORT-ONLY`](#http-csp-report-only) | low | Content Security Policy is only in report-only mode |
| [`HTTP-CSP-UNSAFE-INLINE`](#http-csp-unsafe-inline) | medium | CSP allows inline scripts ('unsafe-inline' in {directive}) |
| [`HTTP-CSP-UNSAFE-EVAL`](#http-csp-unsafe-eval) | low | CSP allows eval() ('unsafe-eval' in {directive}) |
| [`HTTP-CSP-WILDCARD`](#http-csp-wildcard) | medium | CSP allows scripts from any source ({source} in {directive}) |
| [`HTTP-CSP-NO-OBJECT-SRC`](#http-csp-no-object-src) | low | CSP does not restrict plugins (object-src) |
| [`HTTP-CSP-NO-BASE-URI`](#http-csp-no-base-uri) | low | CSP does not restrict base-uri |
| [`HTTP-CLICKJACKING`](#http-clickjacking) | medium | No protection against clickjacking |
| [`HTTP-NOSNIFF-MISSING`](#http-nosniff-missing) | low | X-Content-Type-Options nosniff missing |
| [`HTTP-REFERRER-POLICY-MISSING`](#http-referrer-policy-missing) | info | Referrer-Policy header missing |
| [`HTTP-REFERRER-POLICY-UNSAFE`](#http-referrer-policy-unsafe) | low | Referrer-Policy leaks full URLs ({policy}) |
| [`HTTP-PERMISSIONS-POLICY-MISSING`](#http-permissions-policy-missing) | info | Permissions-Policy header missing |
| [`HTTP-COOP-MISSING`](#http-coop-missing) | info | Cross-Origin-Opener-Policy header missing |
| [`HTTP-VERSION-DISCLOSURE`](#http-version-disclosure) | low | Software version disclosed in {header} header |
| [`HTTP-COOKIE-NO-SECURE`](#http-cookie-no-secure) | medium | Cookie {cookie} without the Secure flag |
| [`HTTP-COOKIE-NO-HTTPONLY`](#http-cookie-no-httponly) | low | Cookie {cookie} without the HttpOnly flag |
| [`HTTP-COOKIE-NO-SAMESITE`](#http-cookie-no-samesite) | low | Cookie {cookie} without a SameSite attribute |
| [`HTTP-CORS-REFLECTED-CREDENTIALS`](#http-cors-reflected-credentials) | high | CORS reflects any origin and allows credentials |
| [`HTTP-CORS-REFLECTED`](#http-cors-reflected) | medium | CORS reflects any origin |
| [`HTTP-CORS-WILDCARD`](#http-cors-wildcard) | info | CORS allows any origin (Access-Control-Allow-Origin *) |

### HTTP-NO-HTTPS

**Site is only available over plain HTTP** · high · CWE-319

The site answers over HTTP and no HTTPS service was found. Everything, including credentials and session cookies, travels in clear text and can be read or modified by anyone on the network path.

**Fix:** Get a certificate (e.g. Let's Encrypt), serve the site over HTTPS and redirect all HTTP requests to it.

```nginx
# nginx
server {
    listen 80;
    server_name example.com;
    return 301 https://$host$request_uri;
}
```

References: <https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html>

### HTTP-NO-REDIRECT-TO-HTTPS

**HTTP does not redirect to HTTPS** · medium · CWE-319

HTTPS is available, but the HTTP version of the site serves content instead of redirecting. Users who type the address or follow an old link stay on an unencrypted connection.

**Fix:** Answer every HTTP request with a permanent redirect (301 or 308) to the same path over HTTPS, then add HSTS.

```nginx
# nginx
return 301 https://$host$request_uri;   # in the port 80 server block
```

```apache
# apache
Redirect permanent / https://example.com/
```

References: <https://developer.mozilla.org/en-US/docs/Web/HTTP/Redirections>

### HTTP-HSTS-MISSING

**Strict-Transport-Security header missing** · medium · CWE-319

Without HSTS a browser can still be tricked into connecting over plain HTTP (SSL stripping) before reaching the redirect, exposing cookies and credentials to an attacker on the network.

**Fix:** Send Strict-Transport-Security on every HTTPS response with a max-age of at least six months (one or two years is common) and includeSubDomains once all subdomains support HTTPS.

```nginx
# nginx
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
```

```apache
# apache
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
```

References: <https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security>

### HTTP-HSTS-SHORT

**HSTS max-age is too short ({max_age} seconds)** · low

HSTS protects only while the browser remembers it. A max-age of {max_age} seconds expires quickly, so returning visitors are often unprotected again.

**Fix:** Use a max-age of at least 15552000 seconds (180 days); 31536000 (one year) is the usual value.

```nginx
# nginx
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
```

```apache
# apache
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
```

References: <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security>

### HTTP-HSTS-NO-SUBDOMAINS

**HSTS does not include subdomains** · low

Without includeSubDomains, subdomains are not covered: an attacker can use a plain-HTTP subdomain to set or read cookies scoped to the parent domain.

**Fix:** Add includeSubDomains once every subdomain is served over HTTPS.

```nginx
# nginx
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
```

References: <https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html>

### HTTP-HSTS-INVALID

**Strict-Transport-Security header is malformed** · low

The header is present but browsers will ignore it ({problem}), so the site gets none of its protection.

**Fix:** Send exactly one header with a numeric max-age directive, e.g. "max-age=31536000; includeSubDomains".

References: <https://www.rfc-editor.org/rfc/rfc6797>

### HTTP-CSP-MISSING

**Content-Security-Policy header missing** · medium · CWE-693

A Content Security Policy is the main defence-in-depth against cross-site scripting: it limits where scripts, styles and frames may load from. Without it, any injected script runs with full access to the page.

**Fix:** Define a policy, start in Content-Security-Policy-Report-Only mode to find what breaks, then enforce it. A strict starting point: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'.

```nginx
# nginx
add_header Content-Security-Policy "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'" always;
```

```apache
# apache
Header always set Content-Security-Policy "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
```

References: <https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP>

### HTTP-CSP-REPORT-ONLY

**Content Security Policy is only in report-only mode** · low

Content-Security-Policy-Report-Only reports violations but blocks nothing, so it gives no protection against cross-site scripting yet.

**Fix:** Once the reports show no legitimate violations, send the same policy as Content-Security-Policy.

References: <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy-Report-Only>

### HTTP-CSP-UNSAFE-INLINE

**CSP allows inline scripts ('unsafe-inline' in {directive})** · medium · CWE-693

'unsafe-inline' in {directive} lets any inline script run, which is exactly what an XSS payload is. The policy no longer stops the most common attack.

**Fix:** Remove 'unsafe-inline' from script-src, move inline scripts to files, or allow specific ones with nonces or hashes (then 'unsafe-inline' is ignored by modern browsers).

References: <https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html>

### HTTP-CSP-UNSAFE-EVAL

**CSP allows eval() ('unsafe-eval' in {directive})** · low · CWE-693

'unsafe-eval' allows strings to be executed as code (eval, new Function, setTimeout with a string), which turns many injections into code execution.

**Fix:** Refactor the code (or update the library) that needs eval and remove 'unsafe-eval'.

References: <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/script-src>

### HTTP-CSP-WILDCARD

**CSP allows scripts from any source ({source} in {directive})** · medium · CWE-693

{source} in {directive} allows scripts from practically anywhere, so an attacker can load their own script from a host they control and the policy does not stop it.

**Fix:** List the exact origins that serve your scripts ('self', a CDN host) instead of wildcards or whole schemes.

References: <https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html>

### HTTP-CSP-NO-OBJECT-SRC

**CSP does not restrict plugins (object-src)** · low

Neither object-src nor default-src restricts <object> and <embed>, which can be used to run plugin content and bypass script restrictions.

**Fix:** Add object-src 'none'.

References: <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/object-src>

### HTTP-CSP-NO-BASE-URI

**CSP does not restrict base-uri** · low

base-uri is not covered by default-src. An injected <base> tag can make every relative script URL load from the attacker's host, even with a strict script-src.

**Fix:** Add base-uri 'self' (or 'none' if the page uses no <base> element).

References: <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/base-uri>

### HTTP-CLICKJACKING

**No protection against clickjacking** · medium · CWE-1021

Neither X-Frame-Options nor CSP frame-ancestors is set, so any site can load this page in an invisible frame and trick users into clicking on it.

**Fix:** Send CSP frame-ancestors 'self' (or 'none'); add X-Frame-Options DENY or SAMEORIGIN for older browsers.

```nginx
# nginx
add_header Content-Security-Policy "frame-ancestors 'self'" always;
add_header X-Frame-Options "SAMEORIGIN" always;
```

```apache
# apache
Header always set Content-Security-Policy "frame-ancestors 'self'"
Header always set X-Frame-Options "SAMEORIGIN"
```

References: <https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html>

### HTTP-NOSNIFF-MISSING

**X-Content-Type-Options nosniff missing** · low · CWE-693

Without nosniff, browsers may guess the type of a response and execute, for example, an uploaded text file as a script.

**Fix:** Send X-Content-Type-Options nosniff on every response and serve correct Content-Type headers.

```nginx
# nginx
add_header X-Content-Type-Options "nosniff" always;
```

```apache
# apache
Header always set X-Content-Type-Options "nosniff"
```

References: <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options>

### HTTP-REFERRER-POLICY-MISSING

**Referrer-Policy header missing** · info

Without an explicit policy the browser default applies. Modern browsers use strict-origin-when-cross-origin, but older ones send the full URL (with tokens or IDs in it) to other sites.

**Fix:** Send Referrer-Policy strict-origin-when-cross-origin (or no-referrer).

```nginx
# nginx
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
```

```apache
# apache
Header always set Referrer-Policy "strict-origin-when-cross-origin"
```

References: <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy>

### HTTP-REFERRER-POLICY-UNSAFE

**Referrer-Policy leaks full URLs ({policy})** · low · CWE-200

The policy {policy} sends the full URL, including paths and query strings that may contain tokens or personal data, to other sites (and over HTTP in the case of unsafe-url).

**Fix:** Use strict-origin-when-cross-origin or no-referrer.

References: <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy>

### HTTP-PERMISSIONS-POLICY-MISSING

**Permissions-Policy header missing** · info

Permissions-Policy limits which browser features (camera, microphone, geolocation...) the page and its frames may use, reducing the impact of an injected script or a malicious embedded frame.

**Fix:** Disable the features the site does not use, e.g. camera=(), microphone=(), geolocation=().

```nginx
# nginx
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
```

References: <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy>

### HTTP-COOP-MISSING

**Cross-Origin-Opener-Policy header missing** · info

Without COOP, a page opened from another site keeps a reference to it, which enables some cross-window attacks and side-channel leaks.

**Fix:** Send Cross-Origin-Opener-Policy same-origin (or same-origin-allow-popups if the site relies on popups such as OAuth windows).

```nginx
# nginx
add_header Cross-Origin-Opener-Policy "same-origin" always;
```

References: <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy>

### HTTP-VERSION-DISCLOSURE

**Software version disclosed in {header} header** · low · CWE-200

The {header} header reveals the exact software and version, letting an attacker look up known vulnerabilities for it without any probing.

**Fix:** Remove or genericise the header (keep the product name at most) and keep the software up to date.

```nginx
# nginx
server_tokens off;
```

```apache
# apache
ServerTokens Prod
ServerSignature Off
```

```bash
# shell
# PHP: hide X-Powered-By
sed -i 's/^expose_php = On/expose_php = Off/' /etc/php/*/*/php.ini
```

References: <https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html>

### HTTP-COOKIE-NO-SECURE

**Cookie {cookie} without the Secure flag** · medium · CWE-614

Without Secure, the browser also sends the cookie {cookie} over plain HTTP, where it can be captured on the network.

**Fix:** Set the Secure attribute on every cookie of an HTTPS site.

```nginx
# nginx
proxy_cookie_flags ~ secure;   # nginx 1.19.3+, when proxying an application
```

```apache
# apache
Header edit Set-Cookie ^(.*)$ "$1; Secure"
```

References: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html>

### HTTP-COOKIE-NO-HTTPONLY

**Cookie {cookie} without the HttpOnly flag** · low · CWE-1004

Without HttpOnly, JavaScript can read the cookie {cookie}. If it is a session cookie, any XSS can steal the session.

**Fix:** Set HttpOnly on every cookie that scripts do not need to read (always on session cookies).

```nginx
# nginx
proxy_cookie_flags ~ httponly;
```

```apache
# apache
Header edit Set-Cookie ^(.*)$ "$1; HttpOnly"
```

References: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html>

### HTTP-COOKIE-NO-SAMESITE

**Cookie {cookie} without a SameSite attribute** · low · CWE-1275

SameSite controls whether the cookie {cookie} is sent with requests started by other sites, the basis of cross-site request forgery. Relying on the browser default is inconsistent across browsers.

**Fix:** Set SameSite=Lax (or Strict) explicitly; use SameSite=None only together with Secure and only when the cookie must be sent cross-site.

```nginx
# nginx
proxy_cookie_flags ~ samesite=lax;
```

References: <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie>

### HTTP-CORS-REFLECTED-CREDENTIALS

**CORS reflects any origin and allows credentials** · high · CWE-942

The server copies the Origin of the request into Access-Control-Allow-Origin and sends Access-Control-Allow-Credentials true. Any website can read this site's responses as the logged-in victim.

**Fix:** Check the Origin against an explicit allow-list of trusted origins and never reflect it blindly when credentials are allowed.

References: <https://portswigger.net/web-security/cors> · <https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS>

### HTTP-CORS-REFLECTED

**CORS reflects any origin** · medium · CWE-942

The server copies any Origin into Access-Control-Allow-Origin. Without credentials the impact is limited to data reachable without logging in (e.g. on an internal network), but it shows there is no origin allow-list.

**Fix:** Allow only the origins that need access, from an explicit list.

References: <https://portswigger.net/web-security/cors>

### HTTP-CORS-WILDCARD

**CORS allows any origin (Access-Control-Allow-Origin *)** · info

Any website can read these responses. That is fine for public, anonymous data (an open API, static assets) but not for anything private.

**Fix:** Keep the wildcard only on public resources; use an allow-list elsewhere.

References: <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Origin>

## TLS (14 rules)

| ID | Severity | Title |
|---|---|---|
| [`TLS-PROTOCOL-SSL`](#tls-protocol-ssl) | high | Obsolete protocol {protocol} is accepted |
| [`TLS-PROTOCOL-LEGACY`](#tls-protocol-legacy) | medium | Deprecated protocol {protocol} is accepted |
| [`TLS-NO-MODERN-PROTOCOL`](#tls-no-modern-protocol) | high | Neither TLS 1.2 nor TLS 1.3 is supported |
| [`TLS-NO-TLS13`](#tls-no-tls13) | info | TLS 1.3 is not supported |
| [`TLS-WEAK-CIPHER`](#tls-weak-cipher) | high | Weak cipher suite accepted ({cipher}) |
| [`TLS-NO-FORWARD-SECRECY`](#tls-no-forward-secrecy) | medium | Cipher suite without forward secrecy accepted ({cipher}) |
| [`TLS-CERT-EXPIRED`](#tls-cert-expired) | high | Certificate expired on {date} |
| [`TLS-CERT-EXPIRING`](#tls-cert-expiring) | medium | Certificate expires in {days} days |
| [`TLS-CERT-NOT-YET-VALID`](#tls-cert-not-yet-valid) | high | Certificate is not valid until {date} |
| [`TLS-CERT-SELF-SIGNED`](#tls-cert-self-signed) | high | Self-signed certificate |
| [`TLS-CERT-UNTRUSTED`](#tls-cert-untrusted) | high | Certificate chain is not trusted ({reason}) |
| [`TLS-CERT-HOSTNAME-MISMATCH`](#tls-cert-hostname-mismatch) | high | Certificate does not match the host name {hostname} |
| [`TLS-CERT-WEAK-KEY`](#tls-cert-weak-key) | high | Weak certificate key ({key}) |
| [`TLS-CERT-WEAK-SIGNATURE`](#tls-cert-weak-signature) | medium | Certificate signed with a weak algorithm ({algorithm}) |

### TLS-PROTOCOL-SSL

**Obsolete protocol {protocol} is accepted** · high · CWE-327

{protocol} is broken (POODLE and other attacks) and prohibited by RFC 7568. A man-in-the-middle can force a downgrade and decrypt traffic.

**Fix:** Disable SSLv2 and SSLv3 entirely; accept only TLS 1.2 and TLS 1.3.

```nginx
# nginx
ssl_protocols TLSv1.2 TLSv1.3;
```

```apache
# apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
```

References: <https://www.rfc-editor.org/rfc/rfc7568> · <https://ssl-config.mozilla.org/>

### TLS-PROTOCOL-LEGACY

**Deprecated protocol {protocol} is accepted** · medium · CWE-327

{protocol} is deprecated by RFC 8996: it relies on weak constructions (SHA-1, CBC without modern protections) and is rejected by current browsers and compliance standards such as PCI DSS.

**Fix:** Disable TLS 1.0 and TLS 1.1; accept only TLS 1.2 and TLS 1.3.

```nginx
# nginx
ssl_protocols TLSv1.2 TLSv1.3;
```

```apache
# apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
```

References: <https://www.rfc-editor.org/rfc/rfc8996> · <https://ssl-config.mozilla.org/>

### TLS-NO-MODERN-PROTOCOL

**Neither TLS 1.2 nor TLS 1.3 is supported** · high · CWE-327

The server only speaks deprecated protocols. Modern clients refuse to connect, and those that do get a weak connection.

**Fix:** Upgrade the TLS library or server and enable TLS 1.2 and TLS 1.3.

```nginx
# nginx
ssl_protocols TLSv1.2 TLSv1.3;
```

```apache
# apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
```

References: <https://ssl-config.mozilla.org/>

### TLS-NO-TLS13

**TLS 1.3 is not supported** · info

TLS 1.3 removes legacy algorithms, always provides forward secrecy and makes the handshake faster. Not supporting it is not a vulnerability by itself.

**Fix:** Enable TLS 1.3 (OpenSSL 1.1.1 or later).

```nginx
# nginx
ssl_protocols TLSv1.2 TLSv1.3;
```

```apache
# apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
```

References: <https://wiki.mozilla.org/Security/Server_Side_TLS>

### TLS-WEAK-CIPHER

**Weak cipher suite accepted ({cipher})** · high · CWE-327

{cipher} uses broken or trivially weak cryptography (RC4, DES/3DES, NULL, EXPORT or anonymous key exchange). Traffic can be decrypted or the server impersonated.

**Fix:** Use the cipher list of Mozilla's "intermediate" profile, which only contains AEAD suites with forward secrecy.

```nginx
# nginx
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
ssl_prefer_server_ciphers off;
```

```apache
# apache
SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
```

References: <https://ssl-config.mozilla.org/> · <https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html>

### TLS-NO-FORWARD-SECRECY

**Cipher suite without forward secrecy accepted ({cipher})** · medium · CWE-327

{cipher} uses static RSA key exchange. Whoever obtains the server's private key in the future can decrypt all past recorded traffic.

**Fix:** Allow only ECDHE (or DHE) key exchange in TLS 1.2; TLS 1.3 always has forward secrecy.

```nginx
# nginx
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;
```

References: <https://ssl-config.mozilla.org/>

### TLS-CERT-EXPIRED

**Certificate expired on {date}** · high · CWE-298

Browsers show a full-page warning, and users who learn to click through it can no longer tell a real attack from this error.

**Fix:** Renew the certificate and automate renewal (e.g. certbot with a timer).

```bash
# shell
certbot renew && systemctl reload nginx
```

References: <https://letsencrypt.org/docs/>

### TLS-CERT-EXPIRING

**Certificate expires in {days} days** · medium · CWE-298

The certificate expires on {date}. Without timely renewal the site will start showing certificate errors.

**Fix:** Renew it now and automate renewal so it happens well before expiry.

```bash
# shell
certbot renew && systemctl reload nginx
```

References: <https://letsencrypt.org/docs/>

### TLS-CERT-NOT-YET-VALID

**Certificate is not valid until {date}** · high · CWE-298

The certificate's validity starts in the future, so clients reject it. It usually means a wrong server clock or a certificate deployed too early.

**Fix:** Check the server clock (NTP) and deploy a currently valid certificate.

```bash
# shell
timedatectl set-ntp true && timedatectl status
```

References: <https://www.rfc-editor.org/rfc/rfc5280>

### TLS-CERT-SELF-SIGNED

**Self-signed certificate** · high · CWE-295

No trusted authority vouches for this certificate. Clients must either reject the connection or accept any certificate, which removes protection against man-in-the-middle attacks.

**Fix:** Use a certificate from a trusted CA (Let's Encrypt is free), or an internal CA distributed to all clients for internal services.

```bash
# shell
certbot --nginx -d example.com   # or --apache
```

References: <https://letsencrypt.org/getting-started/>

### TLS-CERT-UNTRUSTED

**Certificate chain is not trusted ({reason})** · high · CWE-295

The certificate does not chain to a trusted root ({reason}). Often the server does not send the intermediate certificates.

**Fix:** Serve the full chain (certificate followed by intermediates) and make sure it leads to a trusted root.

```nginx
# nginx
ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;   # full chain, not cert.pem
```

```apache
# apache
SSLCertificateFile /etc/letsencrypt/live/example.com/fullchain.pem
```

References: <https://www.rfc-editor.org/rfc/rfc5280>

### TLS-CERT-HOSTNAME-MISMATCH

**Certificate does not match the host name {hostname}** · high · CWE-297

The certificate is valid for {names} but not for {hostname}, so clients show an error, and accepting it would accept any server.

**Fix:** Issue a certificate whose Subject Alternative Names include every name the service is reached by.

```bash
# shell
certbot --nginx -d example.com -d www.example.com
```

References: <https://www.rfc-editor.org/rfc/rfc6125>

### TLS-CERT-WEAK-KEY

**Weak certificate key ({key})** · high · CWE-326

A {key} key is below current minimums (RSA 2048 bits, ECDSA 256 bits) and may be factored or broken with enough resources.

**Fix:** Generate a new key (RSA 2048+ or ECDSA P-256) and reissue the certificate.

```bash
# shell
openssl ecparam -genkey -name prime256v1 -out example.com.key
```

References: <https://ssl-config.mozilla.org/>

### TLS-CERT-WEAK-SIGNATURE

**Certificate signed with a weak algorithm ({algorithm})** · medium · CWE-328

{algorithm} is vulnerable to collision attacks: a forged certificate with the same signature can be produced. Browsers reject such certificates.

**Fix:** Reissue the certificate with a SHA-256 (or stronger) signature.

```bash
# shell
openssl req -new -sha256 -key example.com.key -out example.com.csr
```

References: <https://www.rfc-editor.org/rfc/rfc9155>

## Local Linux (16 rules)

| ID | Severity | Title |
|---|---|---|
| [`LOCAL-SHADOW-READABLE`](#local-shadow-readable) | critical | Password hash file {path} is readable by non-root users |
| [`LOCAL-CRITICAL-FILE-WRITABLE`](#local-critical-file-writable) | critical | Account file {path} is writable by non-root users |
| [`LOCAL-CONFIG-FILE-WRITABLE`](#local-config-file-writable) | high | Privileged configuration {path} is writable by non-root users |
| [`LOCAL-SSH-HOST-KEY-READABLE`](#local-ssh-host-key-readable) | high | SSH host private key {path} is readable by non-root users |
| [`LOCAL-WORLD-WRITABLE-FILE`](#local-world-writable-file) | high | World-writable file in a system directory ({path}) |
| [`LOCAL-WORLD-WRITABLE-DIR-NO-STICKY`](#local-world-writable-dir-no-sticky) | medium | World-writable directory without sticky bit ({path}) |
| [`LOCAL-TMP-NO-STICKY`](#local-tmp-no-sticky) | high | Temporary directory {path} has no sticky bit |
| [`LOCAL-SUID-GTFOBINS`](#local-suid-gtfobins) | critical | SUID/SGID {binary} can be abused to get a root shell ({path}) |
| [`LOCAL-SUID-UNUSUAL`](#local-suid-unusual) | medium | Unusual SUID/SGID binary {path} |
| [`LOCAL-PATH-WRITABLE`](#local-path-writable) | high | Directory in PATH is writable by non-root users ({path}) |
| [`LOCAL-HOME-WORLD-ACCESSIBLE`](#local-home-world-accessible) | medium | Home directory {path} is accessible by other users (mode {mode}) |
| [`LOCAL-SSH-KEY-EXPOSED`](#local-ssh-key-exposed) | high | SSH file {path} has unsafe permissions (mode {mode}) |
| [`LOCAL-SSHD-ROOT-LOGIN`](#local-sshd-root-login) | medium | SSH allows direct root login (PermitRootLogin {value}) |
| [`LOCAL-SSHD-PASSWORD-AUTH`](#local-sshd-password-auth) | low | SSH accepts password authentication |
| [`LOCAL-SSHD-EMPTY-PASSWORDS`](#local-sshd-empty-passwords) | high | SSH allows accounts with empty passwords |
| [`LOCAL-SUDO-NOPASSWD-ALL`](#local-sudo-nopasswd-all) | medium | Passwordless sudo for every command ({entry}) |

### LOCAL-SHADOW-READABLE

**Password hash file {path} is readable by non-root users** · critical · CWE-732

{path} holds the password hashes. Readable by others (mode {mode}), any local user can copy them and crack them offline.

**Fix:** Restore the standard ownership and permissions (root:shadow 640 on Debian/Kali, root:root 000 on RHEL).

```bash
# shell
chown root:shadow {path}
chmod 640 {path}
```

References: <https://www.cisecurity.org/benchmark/distribution_independent_linux>

### LOCAL-CRITICAL-FILE-WRITABLE

**Account file {path} is writable by non-root users** · critical · CWE-732

{path} defines accounts or privileges. Writable by {who} (mode {mode}, owner {owner}), it lets that user add a root account or grant themselves sudo.

**Fix:** Make it owned by root and writable only by root.

```bash
# shell
chown root:root {path}
chmod go-w {path}
```

References: <https://www.cisecurity.org/benchmark/distribution_independent_linux>

### LOCAL-CONFIG-FILE-WRITABLE

**Privileged configuration {path} is writable by non-root users** · high · CWE-732

{path} is read or executed by root (cron, systemd, SSH, login scripts). Writable by {who} (mode {mode}, owner {owner}), it is a direct path to running commands as root.

**Fix:** Make it owned by root and writable only by root.

```bash
# shell
chown root:root {path}
chmod go-w {path}
```

References: <https://www.cisecurity.org/benchmark/distribution_independent_linux>

### LOCAL-SSH-HOST-KEY-READABLE

**SSH host private key {path} is readable by non-root users** · high · CWE-732

Whoever reads the host private key (mode {mode}) can impersonate this server to every SSH client that trusts it.

**Fix:** Restrict the key to root (600), and regenerate the host keys if the exposure may have been abused.

```bash
# shell
chown root:root {path}
chmod 600 {path}
```

References: <https://man.openbsd.org/sshd.8>

### LOCAL-WORLD-WRITABLE-FILE

**World-writable file in a system directory ({path})** · high · CWE-732

Any local user can modify {path}. In a system directory it is usually executed or read by privileged processes.

**Fix:** Remove write permission for others; check whether the file was tampered with.

```bash
# shell
chmod o-w {path}
```

References: <https://www.cisecurity.org/benchmark/distribution_independent_linux>

### LOCAL-WORLD-WRITABLE-DIR-NO-STICKY

**World-writable directory without sticky bit ({path})** · medium · CWE-732

In {path} any user can create files and also delete or rename other users' files, which enables tampering and race-condition attacks.

**Fix:** Set the sticky bit (like /tmp) or remove write permission for others.

```bash
# shell
chmod +t {path}   # or: chmod o-w {path}
```

References: <https://www.cisecurity.org/benchmark/distribution_independent_linux>

### LOCAL-TMP-NO-STICKY

**Temporary directory {path} has no sticky bit** · high · CWE-379

Every user writes to {path}. Without the sticky bit, users can delete or replace each other's temporary files, a classic route to privilege escalation through symlink and race attacks.

**Fix:** Restore the standard mode 1777.

```bash
# shell
chmod 1777 {path}
```

References: <https://www.cisecurity.org/benchmark/distribution_independent_linux>

### LOCAL-SUID-GTFOBINS

**SUID/SGID {binary} can be abused to get a root shell ({path})** · critical · CWE-250

{binary} is a known GTFOBins escape: with the {bit} bit set, any local user can use it to read, write or execute as its owner ({owner}).

**Fix:** Remove the SUID/SGID bit; if the program needs privileges, grant a specific command through sudo instead.

```bash
# shell
chmod u-s,g-s {path}
```

References: <https://gtfobins.github.io/>

### LOCAL-SUID-UNUSUAL

**Unusual SUID/SGID binary {path}** · medium · CWE-250

{path} runs with its owner's privileges ({bit}, owner {owner}) and is not in the list of binaries a standard system ships with SUID/SGID. Each one is attack surface for privilege escalation.

**Fix:** Confirm it is needed and comes from a trusted package (dpkg -S {path}); otherwise remove the bit.

```bash
# shell
chmod u-s,g-s {path}
```

References: <https://gtfobins.github.io/>

### LOCAL-PATH-WRITABLE

**Directory in PATH is writable by non-root users ({path})** · high · CWE-427

{path} is searched for commands and writable by {who}. A malicious program named like a common command placed there runs whenever root or another user types it.

**Fix:** Make every PATH directory owned by root and not writable by others; remove user-writable directories from root's PATH.

```bash
# shell
chmod go-w {path}
```

References: <https://www.cisecurity.org/benchmark/distribution_independent_linux>

### LOCAL-HOME-WORLD-ACCESSIBLE

**Home directory {path} is accessible by other users (mode {mode})** · medium · CWE-732

Other users can list or read {path}, which often holds SSH keys, shell history, tokens and configuration with secrets.

**Fix:** Restrict home directories to their owner (750 or 700).

```bash
# shell
chmod 750 {path}
```

References: <https://www.cisecurity.org/benchmark/distribution_independent_linux>

### LOCAL-SSH-KEY-EXPOSED

**SSH file {path} has unsafe permissions (mode {mode})** · high · CWE-732

{path} is readable or writable by other users: a private key can be stolen, or an authorized_keys file modified to grant access to this account.

**Fix:** Private keys and authorized_keys must be 600 and owned by their user; the ~/.ssh directory 700.

```bash
# shell
chmod 600 {path}
```

References: <https://man.openbsd.org/ssh.1#FILES>

### LOCAL-SSHD-ROOT-LOGIN

**SSH allows direct root login (PermitRootLogin {value})** · medium · CWE-250

Attackers can try passwords or keys directly against root, the one account that exists on every system, and logins cannot be attributed to a person.

**Fix:** Set PermitRootLogin no (or prohibit-password if key-only root access is needed) and log in as a normal user with sudo.

```text
# sshd_config
PermitRootLogin no
```

```bash
# shell
sshd -t && systemctl reload ssh
```

References: <https://man.openbsd.org/sshd_config#PermitRootLogin>

### LOCAL-SSHD-PASSWORD-AUTH

**SSH accepts password authentication** · low · CWE-307

Password logins can be brute-forced and are exposed to reused or leaked passwords; keys are far stronger.

**Fix:** Set PasswordAuthentication no once every user has a key (and rate-limit SSH, e.g. with fail2ban, until then).

```text
# sshd_config
PasswordAuthentication no
```

```bash
# shell
sshd -t && systemctl reload ssh
```

References: <https://man.openbsd.org/sshd_config#PasswordAuthentication>

### LOCAL-SSHD-EMPTY-PASSWORDS

**SSH allows accounts with empty passwords** · high · CWE-258

PermitEmptyPasswords yes lets anyone log in to an account that has no password, with no credentials at all.

**Fix:** Set PermitEmptyPasswords no and lock or set passwords for those accounts.

```text
# sshd_config
PermitEmptyPasswords no
```

```bash
# shell
sshd -t && systemctl reload ssh
```

References: <https://man.openbsd.org/sshd_config#PermitEmptyPasswords>

### LOCAL-SUDO-NOPASSWD-ALL

**Passwordless sudo for every command ({entry})** · medium · CWE-250

The rule "{entry}" in {path} gives full root without re-entering a password: whoever gets a shell as that user (a stolen session, a vulnerable service) is root immediately.

**Fix:** Require the password (remove NOPASSWD) or limit NOPASSWD to the specific commands that need it. Edit with visudo.

```text
# sudoers
%admins ALL=(ALL:ALL) ALL   # instead of NOPASSWD: ALL
```

```bash
# shell
visudo -f {path}
```

References: <https://www.sudo.ws/docs/man/sudoers.man/>
