"""CWE remediation templates for developer-applied fixes (CodeShield v2.6)."""

CWE_FIX_TEMPLATES = {
    "CWE-22": "Validate canonical paths: resolve with Path.resolve() and verify it starts with the allowed base directory.",
    "CWE-59": "Remove symlinks from archives and reject links pointing outside the destination root.",
    "CWE-78": "Avoid shell=True / os.system(). Pass command arguments as an explicit list (e.g., subprocess.run(['ls', path], shell=False)).",
    "CWE-89": "Use parameterized queries / prepared statements instead of string concatenation or f-strings.",
    "CWE-94": "Remove eval()/exec() on untrusted input. Use safe parsers (ast.literal_eval / json.loads).",
    "CWE-120": "Replace strcpy/strcat/gets/sprintf with bounded equivalents (strncpy/strncat/fgets/snprintf).",
    "CWE-134": "Always pass a literal format string: printf(\"%s\", user_input).",
    "CWE-284": "Enforce least privilege: disable privileged containers, avoid 0.0.0.0/0, restrict ACLs.",
    "CWE-312": "Remove hardcoded secrets and read credentials from environment variables or a secrets manager.",
    "CWE-338": "Use a CSPRNG (secrets.token_hex in Python, crypto.randomBytes in Node.js) for security tokens.",
    "CWE-347": "Always verify JWT signatures and reject alg='none'.",
    "CWE-409": "Limit archive size, entry count, and nesting depth before extracting.",
    "CWE-502": "Avoid pickle/marshal/BinaryFormatter on untrusted data; use JSON or safe loaders (yaml.safe_load).",
    "CWE-506": "Remove compromised packages immediately and pin clean verified versions.",
    "CWE-611": "Disable external entity resolution in XML parsers (defusedxml / resolve_entities=False).",
    "CWE-798": "Revoke/rotate the exposed secret immediately and load it from environment variables.",
    "CWE-918": "Validate URL schemes/hostnames against an explicit allowlist before making outbound requests.",
    "CWE-1104": "Verify package legitimacy, pin explicit versions, and upgrade vulnerable dependencies.",
    "CWE-1321": "Sanitize keys (__proto__, constructor, prototype) or use Object.create(null) when merging objects.",
}


def get_fix_template(cwe_id: str, fallback: str = "Review the flagged lines and apply least-privilege/input validation.") -> str:
    return CWE_FIX_TEMPLATES.get(cwe_id, fallback)
