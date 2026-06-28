# Security Audit Report - Crabwalk

**Date:** 2026-06-28
**Repository:** Devcode940/crabwalk
**Version:** 1.0.11
**Auditor:** Tembo Security Scanner

## Summary

A comprehensive security audit identified **12 vulnerabilities** across the codebase:

| Severity | Count |
|----------|-------|
| Critical | 2     |
| High     | 4     |
| Medium   | 4     |
| Low      | 2     |

---

## Critical Vulnerabilities

### VULN-001: No Authentication on tRPC API Endpoints

- **Severity:** Critical
- **Type:** Authentication/Authorization
- **CWE:** CWE-306 (Missing Authentication for Critical Function)
- **Files:**
  - `src/routes/api/trpc.$.ts:10`
  - `src/integrations/trpc/router.ts:39`

**Description:**
The tRPC API handler creates an empty context with no authentication (`createContext: () => ({})`). All tRPC procedures use `publicProcedure` with no auth middleware, meaning any client that can reach the API has full access to all functionality including:

- Reading, writing, and deleting workspace files
- Connecting/disconnecting the Clawdbot gateway
- Accessing persistence data and session information
- Managing debug mode and log collection

**Code:**
```typescript
// src/routes/api/trpc.$.ts:10
createContext: () => ({}),

// src/integrations/trpc/router.ts:39
export const publicProcedure = t.procedure
```

**Impact:**
An attacker on the same network can perform arbitrary file operations, access sensitive gateway data, and potentially pivot to the Clawdbot gateway itself.

**Recommended Fix:**
- Add authentication middleware to the tRPC context creation
- Implement session-based or token-based auth validation
- Separate public and authenticated procedures
- Add API key or JWT validation in `createContext`

---

### VULN-002: Unrestricted workspaceRoot Parameter in File System API

- **Severity:** Critical
- **Type:** Broken Access Control / Path Traversal
- **CWE:** CWE-22 (Path Traversal), CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Files:**
  - `src/integrations/trpc/router.ts:260-373`
  - `src/lib/workspace-fs.ts:29-52`

**Description:**
All workspace tRPC procedures (`listDirectory`, `readFile`, `writeFile`, `deleteFile`, `createFile`) accept `workspaceRoot` as a client-controlled string parameter. While `validatePath()` ensures the target path is within the specified root, it does NOT validate that the root itself is an allowed workspace directory. An attacker can set `workspaceRoot` to any directory on the server filesystem.

**Code:**
```typescript
// src/integrations/trpc/router.ts:286-299
listDirectory: publicProcedure
  .input(z.object({ workspaceRoot: z.string(), path: z.string() }))
  .query(async ({ input }) => {
    const expandedRoot = expandTilde(input.workspaceRoot)  // Attacker controls this!
    const expandedPath = expandTilde(input.path)
    const entries = await listDirectory(expandedRoot, expandedPath)
    return { entries }
  }),
```

**Impact:**
An attacker can set `workspaceRoot` to `/etc`, `/root`, `/home`, or `/` and read any file on the server, write files to any directory, or delete any file the application process has access to. Combined with the Docker container running as root (VULN-005), this gives full filesystem access.

**Recommended Fix:**
- Server-side allowlist of permitted workspace root directories
- Validate `workspaceRoot` against a configured allowed path (from env var or config)
- Remove `workspaceRoot` from client input entirely and derive it server-side from authenticated user context
- Add a `validateWorkspaceRoot()` function that checks the root is within allowed boundaries

---

## High Vulnerabilities

### VULN-003: Private Key Stored in Plaintext Without Access Controls

- **Severity:** High
- **Type:** Insecure Data Storage
- **CWE:** CWE-312 (Cleartext Storage of Sensitive Information), CWE-732 (Incorrect Permission Assignment for Critical Resource)
- **Files:**
  - `src/integrations/openclaw/device.ts:11-79`

**Description:**
The Ed25519 private key used for device authentication is stored in PEM format in `data/device-identity.json`. The file is written with `fs.writeFileSync` without setting file permissions, defaulting to the process umask (typically 644), making it readable by any user on the system.

**Code:**
```typescript
// src/integrations/openclaw/device.ts:77-80
function saveStoredIdentity(identity: StoredDeviceIdentity) {
  ensureDataDir()
  fs.writeFileSync(DEVICE_IDENTITY_FILE, JSON.stringify(identity, null, 2))
}
```

The stored identity includes `privateKeyPem` (line 96) which is the raw private key in PEM format.

**Impact:**
Any process or user on the host system can read the private key and impersonate the device to the Clawdbot gateway, bypassing device authentication.

**Recommended Fix:**
- Set file permissions to 600 (owner read/write only) when writing the identity file: `fs.writeFileSync(..., { mode: 0o600 })`
- Consider encrypting the private key at rest with a passphrase derived from a server secret
- Add the `data/` directory to `.gitignore` (already present) and ensure it's excluded from Docker builds

---

### VULN-004: Insecure WebSocket Connection to Gateway

- **Severity:** High
- **Type:** Insecure Communication
- **CWE:** CWE-319 (Cleartext Transmission of Sensitive Information)
- **Files:**
  - `src/integrations/openclaw/client.ts:17`

**Description:**
The default gateway URL uses `ws://` (unencrypted WebSocket) instead of `wss://` (encrypted WebSocket). Authentication tokens and device credentials (including the signed device identity) are transmitted in plaintext over this connection.

**Code:**
```typescript
// src/integrations/openclaw/client.ts:17
const DEFAULT_GATEWAY_URL = process.env.CLAWDBOT_URL || 'ws://127.0.0.1:18789'
```

**Impact:**
Man-in-the-middle attackers on the network can intercept the authentication token, device signature, and all session/event data transmitted between the application and the Clawdbot gateway.

**Recommended Fix:**
- Change default to `wss://` and document how to use `ws://` only for local development
- Enforce TLS for non-localhost connections
- Add a warning log when connecting via `ws://` to a non-local address

---

### VULN-005: Docker Container Runs as Root

- **Severity:** High
- **Type:** Privilege Escalation / Insecure Configuration
- **CWE:** CWE-250 (Execution with Unnecessary Privileges)
- **Files:**
  - `Dockerfile:16`

**Description:**
The Docker container sets `HOME=/root` and has no `USER` directive, meaning the application runs as root inside the container. Combined with VULN-002 (unrestricted file access), this means an attacker can read/write any file on the host filesystem that's mounted into the container.

**Code:**
```dockerfile
# Dockerfile:16
ENV HOME=/root
# No USER directive - runs as root
```

**Impact:**
Any file system vulnerability in the application has root-level access within the container. If the workspace volume mount includes sensitive host directories, those are also accessible.

**Recommended Fix:**
- Add a non-root user to the Dockerfile:
  ```dockerfile
  RUN addgroup -S crabwalk && adduser -S crabwalk -G crabwalk
  USER crabwalk
  ```
- Ensure the workspace directory is owned by the non-root user
- Use `chmod` to restrict access to the `data/` directory

---

### VULN-006: Multiple Vulnerable Dependencies

- **Severity:** High
- **Type:** Insecure Dependencies
- **CWE:** CWE-1035 (Using Components with Known Vulnerabilities)
- **Files:** `package.json`

**Description:**
`npm audit` identified 15 known vulnerabilities in dependencies, including several high-severity issues:

| Package | Severity | Issue |
|---------|----------|-------|
| ws 8.0.0-8.20.1 | High | Memory exhaustion DoS from tiny fragments (GHSA-96hv-2xvq-fx4p) |
| undici 7.0.0-7.27.2 | High | Multiple: WebSocket crash, memory consumption, DoS (6 high advisories) |
| vite 7.0.0-7.3.3 | High | Arbitrary file read via WebSocket, `server.fs.deny` bypass (3 high) |
| h3 2.0.0-2.0.1-rc.17 | High | Middleware bypass, SSE injection (GHSA-3vj8-jmxq-cgj5) |
| rollup 4.0.0-4.58.0 | High | Arbitrary file write via path traversal |
| picomatch | High | ReDoS vulnerability via extglob quantifiers |

**Impact:**
Known vulnerabilities in dependencies could be exploited for denial of service, file read/write bypass, and other attacks depending on the attack surface exposed.

**Recommended Fix:**
- Run `npm audit fix` to apply available fixes
- Update `ws` to >=8.21.0
- Update `vite` to latest patched version
- Update `undici` to >=7.28.0
- Consider replacing `nitro-nightly` with a stable release that includes patched `h3` and `srvx`
- Add `npm audit` to CI pipeline to catch future vulnerabilities

---

## Medium Vulnerabilities

### VULN-007: Potential XSS via ReactMarkdown Rendering

- **Severity:** Medium
- **Type:** Cross-Site Scripting (XSS)
- **CWE:** CWE-79 (Cross-site Scripting)
- **Files:**
  - `src/components/workspace/FileEditor.tsx:355-425`
  - `src/components/monitor/ActionNode.tsx:211`

**Description:**
Markdown content from workspace files and gateway events is rendered using `react-markdown` without explicit sanitization configuration. While `react-markdown` v10+ does not render raw HTML by default (without `rehype-raw`), JavaScript URLs in links (`[click](javascript:alert(1))`) may still be rendered depending on the version and configuration.

The `ActionNode` component renders gateway event content directly as markdown, which could contain malicious payloads from a compromised or rogue gateway.

**Impact:**
If a malicious markdown file is opened in the workspace viewer, or if a rogue gateway sends crafted event content, it could execute JavaScript in the user's browser context.

**Recommended Fix:**
- Add explicit URL sanitization to the `a` component to block `javascript:`, `data:`, and `vbscript:` schemes:
  ```typescript
  a: ({ children, href }) => {
    const safeHref = href?.match(/^(javascript|data|vbscript):/i) ? undefined : href
    return <a href={safeHref} ...>{children}</a>
  }
  ```
- Consider using `rehype-sanitize` for comprehensive HTML sanitization
- Sanitize gateway event content before rendering

---

### VULN-008: No CSRF Protection on API Endpoints

- **Severity:** Medium
- **Type:** Cross-Site Request Forgery (CSRF)
- **CWE:** CWE-352 (Cross-Site Request Forgery)
- **Files:**
  - `src/routes/api/trpc.$.ts:5-21`
  - `src/integrations/trpc/router.ts`

**Description:**
The tRPC API endpoints do not implement CSRF protection. Since the API is accessible via HTTP and uses cookie-based or no authentication, a malicious website could make cross-origin requests to the API when a user has the application open in another tab.

**Impact:**
A malicious website could trick the browser into making file operations, gateway connections/disconnections, or data modifications on behalf of the authenticated user.

**Recommended Fix:**
- Add CSRF token validation to tRPC context
- Use the `SameSite` cookie attribute for any authentication cookies
- Implement the double-submit cookie pattern or Synchronizer Token Pattern
- Consider adding `Origin`/`Referer` header validation

---

### VULN-009: No Rate Limiting on API Endpoints

- **Severity:** Medium
- **Type:** Denial of Service
- **CWE:** CWE-770 (Allocation of Resources Without Limits)
- **Files:**
  - `src/routes/api/trpc.$.ts:5-21`
  - `src/integrations/trpc/router.ts`

**Description:**
There is no rate limiting on any tRPC API endpoint. An attacker can make unlimited requests to the file system operations, gateway commands, persistence operations, and other sensitive endpoints.

**Impact:**
Denial of service through resource exhaustion, brute-force attacks on file system paths, or overwhelming the persistence layer with data.

**Recommended Fix:**
- Implement rate limiting middleware using a library like `rate-limiter-flexible`
- Add per-IP and per-endpoint rate limits
- Consider using a reverse proxy (nginx) with rate limiting for production deployments

---

### VULN-010: Error Messages Leak Internal Server Information

- **Severity:** Medium
- **Type:** Information Disclosure
- **CWE:** CWE-209 (Generation of Error Message with Sensitive Information)
- **Files:**
  - `src/integrations/trpc/router.ts:297-298,317,335,353,368`
  - `src/lib/workspace-fs.ts:106,145,282,308,356`

**Description:**
Error messages from file system operations include raw error details that can reveal internal server paths, file system structure, and other implementation details. These errors are returned directly to the client.

**Code:**
```typescript
// src/integrations/trpc/router.ts:297-298
error: error instanceof Error ? error.message : 'Failed to list directory',

// src/lib/workspace-fs.ts:106
throw new Error(`Failed to list directory: ${error instanceof Error ? error.message : 'Unknown error'}`)
```

**Impact:**
Information leakage helps attackers understand the server's directory structure, operating system, and internal implementation details, aiding further exploitation.

**Recommended Fix:**
- Return generic error messages to clients while logging detailed errors server-side
- Sanitize error messages to remove file paths and system-specific details
- Use error codes instead of descriptive messages for client-facing responses

---

## Low Vulnerabilities

### VULN-011: CLI Token Auto-Detection Reads Sensitive Configuration

- **Severity:** Low
- **Type:** Information Disclosure
- **CWE:** CWE-200 (Exposure of Sensitive Information)
- **Files:**
  - `bin/crabwalk:23-27`

**Description:**
The CLI script's `auto_token` function reads the authentication token from `~/.openclaw/openclaw.json` using Python. If the configuration file has overly permissive permissions, other users on the system could read the token.

**Code:**
```bash
# bin/crabwalk:23-27
auto_token() {
  if [ -f "$HOME/.openclaw/openclaw.json" ]; then
    python3 -c "import json,os; print(json.load(open(os.path.expanduser('~/.openclaw/openclaw.json')))['gateway']['auth']['token'])" 2>/dev/null || true
  fi
}
```

**Impact:**
Local users could read the gateway authentication token if file permissions on `openclaw.json` are permissive.

**Recommended Fix:**
- Check and warn about file permissions on `openclaw.json` before reading
- Suggest `chmod 600` for the configuration file
- Consider using a more secure token storage mechanism

---

### VULN-012: crypto.randomUUID Polyfill in Non-Secure Context

- **Severity:** Low
- **Type:** Insufficient Randomness
- **CWE:** CWE-330 (Use of Insufficiently Random Values)
- **Files:**
  - `src/router.tsx:5-14`

**Description:**
A custom polyfill for `crypto.randomUUID` is implemented for non-secure contexts (HTTP). While it uses `crypto.getRandomValues()` as its entropy source (which is secure), the polyfill's output format and generation method differ from the native implementation, and its use in HTTP contexts means the overall page context is not secure.

**Code:**
```typescript
// src/router.tsx:5-14
if (typeof crypto !== 'undefined' && !crypto.randomUUID) {
  crypto.randomUUID = function () {
    return '10000000-1000-4000-8000-100000000000'.replace(/[018]/g, (c) =>
      (Number(c) ^ (crypto.getRandomValues(new Uint8Array(1))[0]! & (15 >> (Number(c) / 4)))).toString(16)
    ) as `${string}-${string}-${string}-${string}-${string}`
  }
}
```

**Impact:**
Low risk - the randomness quality is adequate for most purposes, but running in a non-secure (HTTP) context is itself a concern.

**Recommended Fix:**
- Ensure the application is always served over HTTPS in production
- Remove the polyfill if HTTPS is enforced
- Document that HTTP should only be used for local development

---

## Linear Ticket Mapping

The following tickets should be created in Linear:

| Ticket # | Title | Priority | Labels |
|----------|-------|----------|--------|
| VULN-001 | Missing Authentication on tRPC API | Urgent | security, vulnerability, authentication |
| VULN-002 | Unrestricted workspaceRoot Allows Full Filesystem Access | Urgent | security, vulnerability, path-traversal |
| VULN-003 | Private Key Stored in Plaintext Without Access Controls | Urgent | security, vulnerability, insecure-storage |
| VULN-004 | Insecure WebSocket Connection Transmits Credentials in Cleartext | Urgent | security, vulnerability, insecure-communication |
| VULN-005 | Docker Container Runs as Root User | Urgent | security, vulnerability, privilege-escalation |
| VULN-006 | Multiple High-Severity Vulnerable Dependencies | Urgent | security, vulnerability, dependencies |
| VULN-007 | Potential XSS via ReactMarkdown Rendering | High | security, vulnerability, xss |
| VULN-008 | No CSRF Protection on API Endpoints | High | security, vulnerability, csrf |
| VULN-009 | No Rate Limiting on API Endpoints | High | security, vulnerability, dos |
| VULN-010 | Error Messages Leak Internal Server Information | High | security, vulnerability, information-disclosure |
| VULN-011 | CLI Token Auto-Detection Reads Sensitive Config | Normal | security, vulnerability, information-disclosure |
| VULN-012 | crypto.randomUUID Polyfill in Non-Secure Context | Normal | security, vulnerability, weak-randomness |

---

## Recommendations Summary

1. **Immediate (Critical):** Add authentication to the tRPC API and restrict the `workspaceRoot` parameter to server-configured allowed paths
2. **Short-term (High):** Fix file permissions on private key storage, enforce TLS for gateway connections, run Docker as non-root, update vulnerable dependencies
3. **Medium-term (Medium):** Add URL sanitization to ReactMarkdown, implement CSRF protection, add rate limiting, sanitize error messages
4. **Low-priority (Low):** Add permission checks for CLI config files, enforce HTTPS in production
