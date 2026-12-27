"""CWE remediation templates for developer-applied fixes (CodeShield v2.6)."""

CWE_FIX_TEMPLATES = {
    "CWE-22": "Validate canonical paths: resolve with Path.resolve() and verify it starts with the allowed base directory.",
    "CWE-59": "Remove symlinks from archives and reject links pointing outside the destination root.",
    "CWE-78": "Avoid shell=True / os.system(). Pass command arguments as an explicit list (e.g., subprocess.run(['ls', path], shell=False)).",
    "CWE-89": "Use parameterized queries / prepared statements instead of string concatenation or f-strings.",
    "CWE-94": "Remove eval()/exec() on untrusted input. Use safe parsers (ast.literal_eval / json.loads).",
    "CWE-120": "Replace strcpy/strcat/gets/sprintf with bounded equivalents (strncpy/strncat/fgets/snprintf), and validate destination buffer size >= copy length before memcpy/memmove.",
    "CWE-134": "Always pass a literal format string: printf(\"%s\", user_input).",
    "CWE-190": "Validate arithmetic before allocation (e.g., check `a > SIZE_MAX - b` or `a >= b` for subtraction) and prefer `size_t` / `calloc(n, elem_size)`.",
    "CWE-242": "Avoid unsafe pointers/FFI unless strictly required and isolate them behind safe wrappers.",
    "CWE-284": "Enforce least privilege: disable privileged containers, avoid 0.0.0.0/0, restrict ACLs.",
    "CWE-295": "Always verify TLS certificates; remove `InsecureSkipVerify: true`, `verify=False`, or `danger_accept_invalid_certs(true)`.",
    "CWE-312": "Remove hardcoded secrets and read credentials from environment variables or a secrets manager.",
    "CWE-327": "Replace MD5/SHA-1 with SHA-256/SHA-512 for integrity or Argon2/bcrypt for passwords.",
    "CWE-338": "Use a CSPRNG (secrets.token_hex in Python, crypto.randomBytes in Node.js) for security tokens.",
    "CWE-347": "Always verify JWT signatures and reject alg='none'.",
    "CWE-369": "Guard every non-constant divisor before division or modulo: `if (divisor == 0) return -1;`.",
    "CWE-400": "Cap loop iterations and total allocation size, and check allocation return values before continuing.",
    "CWE-401": "Ensure every malloc/calloc/fopen resource is freed/closed on all code paths including early returns.",
    "CWE-409": "Limit archive size, entry count, and nesting depth before extracting.",
    "CWE-415": "Set pointers to `NULL` immediately after `free(ptr)` so a second free becomes a safe no-op.",
    "CWE-416": "Set pointers to `NULL` after `free(ptr)` and never read, write, or dereference them after freeing.",
    "CWE-476": "Check pointers for `NULL` after allocation/lookup before dereferencing: `if (ptr == NULL) return;`.",
    "CWE-502": "Avoid pickle/marshal/BinaryFormatter on untrusted data; use JSON or safe loaders (yaml.safe_load).",
    "CWE-506": "Remove compromised packages immediately and pin clean verified versions.",
    "CWE-611": "Disable external entity resolution in XML parsers (defusedxml / resolve_entities=False).",
    "CWE-639": "Verify the authenticated user owns the requested object ID before returning or mutating it (prevent IDOR).",
    "CWE-674": "Add an explicit base case and maximum recursion depth limit, or convert recursion to an iterative loop.",
    "CWE-787": "Bounds-check array indices (`idx >= 0 && idx < len`) and verify `dest_size >= copy_len` before writing or calling `memcpy`/`memmove`.",
    "CWE-798": "Revoke/rotate the exposed secret immediately and load it from environment variables.",
    "CWE-862": "Enforce server-side authentication & authorization checks (decorators/middleware + object ownership) on every mutating endpoint.",
    "CWE-918": "Validate URL schemes/hostnames against an explicit allowlist before making outbound requests.",
    "CWE-942": "Never combine `Access-Control-Allow-Origin: *` with credentials; restrict CORS to explicit trusted origins.",
    "CWE-1104": "Verify package legitimacy, pin explicit versions, and upgrade vulnerable dependencies.",
    "CWE-1321": "Sanitize keys (__proto__, constructor, prototype) or use Object.create(null) when merging objects.",
    "CWE-1333": "Rewrite nested-quantifier regexes (e.g. `(a+)+`) to linear patterns or use a linear-time engine (re2).",
}


def get_fix_template(cwe_id: str, fallback: str = "Review the flagged lines and apply least-privilege/input validation.") -> str:
    return CWE_FIX_TEMPLATES.get(cwe_id, fallback)
