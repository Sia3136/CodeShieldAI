from collections import deque
from contextlib import asynccontextmanager
from fastapi import FastAPI, Body, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
import os
try:
    import torch
except ImportError:
    torch = None
from typing import Dict, Any
from datetime import datetime, timedelta
from pymongo import MongoClient
from pymongo.errors import ConnectionFailure
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from dotenv import load_dotenv
import certifi
from pydantic import BaseModel
import uuid
import re
from typing import Dict, Any, List, Optional
from auth import UserCreate, UserLogin, create_access_token, get_password_hash, verify_password, verify_token
from github_auth import generate_oauth_url, exchange_code_for_token as github_exchange_code, encrypt_token, decrypt_token, get_user_repositories, get_repository_branches, GitHubAuthError
from google_auth import generate_google_oauth_url, exchange_code_for_token as google_exchange_code, GoogleAuthError
from hybrid_detection import rule_based_scan, compute_weighted_risk, merge_findings
from repo_scanner import RepositoryScanner, parse_github_url, RepositoryScannerError
from jobs import JobManager

# Optional Sentry error tracking (activates only when SENTRY_DSN is set and sentry-sdk is installed)
_SENTRY_ENABLED = False
_SENTRY_DSN = os.getenv("SENTRY_DSN", "").strip()
if _SENTRY_DSN:
    try:
        import sentry_sdk
        sentry_sdk.init(dsn=_SENTRY_DSN, traces_sample_rate=float(os.getenv("SENTRY_TRACES_SAMPLE_RATE", "0.1")))
        _SENTRY_ENABLED = True
        print("[SENTRY] Initialized error monitoring.")
    except ImportError:
        print("[SENTRY] SENTRY_DSN set but sentry-sdk not installed; continuing without Sentry.")

_JOB_MANAGER = JobManager()

import sys
import time
from pathlib import Path
import json
try:
    from transformers import AutoTokenizer, AutoModelForSequenceClassification
except ImportError:
    AutoTokenizer = None
    AutoModelForSequenceClassification = None
import numpy as np

# Allow importing CodeShield offline scanner package alongside backend modules
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

class CodeRequest(BaseModel):
    code: str
    model: str = "GraphCodeBERT"
    filename: str = "snippet"

class CompareRequest(BaseModel):
    code: str
    filename: str = "snippet"
    models: List[str] = ["CodeBERT", "GraphCodeBERT", "Qwen2.5-Coder-1.5B"]

class RepositoryScanRequest(BaseModel):
    repo_url: str
    branch: str = "main"
    file_patterns: Optional[List[str]] = None
    model: str = "CodeShield-Rules"
    access_token: Optional[str] = None
    use_model: bool = False
    smart_ml: bool = True
    skip_tests: bool = True
    skip_examples: bool = True

# ── Model Configuration & Verified Benchmark Metadata ──
MODEL_REGISTRY = {
    "GraphCodeBERT": "models/graphcodebert",
    "CodeBERT": "models/codebert"
}
DEFAULT_MODEL = "GraphCodeBERT"

MODEL_BENCHMARKS = {
    "CodeBERT": {
        "dataset": "PrimeVul test (n=24,788 C/C++)",
        "f1": 0.0849,
        "pr_auc": 0.1163,
        "fpr": 0.4713,
        "context_tokens": 256,
    },
    "GraphCodeBERT": {
        "dataset": "PrimeVul test (n=24,788 C/C++)",
        "f1": 0.0931,
        "pr_auc": 0.1141,
        "fpr": 0.4174,
        "context_tokens": 256,
    },
    "Qwen2.5-Coder-1.5B": {
        "dataset": "PrimeVul test (C/C++) / MegaVul test (Java)",
        "c_cpp": {"f1": 0.2461, "pr_auc": 0.1715, "roc_auc": 0.8662, "fpr": 0.0232, "context_tokens": 2048},
        "java": {"f1": 0.4845, "pr_auc": 0.4908, "roc_auc": 0.9010, "fpr": 0.0458, "context_tokens": 2048},
        "note": "Python & JS Qwen adapters were rejected on OOD Zenodo checks (ROC-AUC 0.44 / 0.58) and are NOT served.",
    },
    "CodeShield-Rules": {
        "dataset": "19 real-world repos (offline rules + secrets + taint + 5-eco OSV deps)",
        "fpr_note": "Deterministic rules, redacted secrets, Python/JS/Go cross-file taint, offline OSV ranges & lockfiles; 0 ML latency.",
    },
}

_QWEN_ONNX_PATHS = {
    "c_cpp": _REPO_ROOT / "models" / "qwen_v2_5_onnx",
    "java": _REPO_ROOT / "models" / "qwen_v3_2_java_onnx",
}
MODAL_INFERENCE_URL = os.getenv("MODAL_INFERENCE_URL", "").strip()

# ── Production Abuse Caps, Sliding-Window Rate Limiter & Prometheus Metrics (v5.1) ──
MAX_SNIPPET_BYTES = int(os.getenv("CODESHIELD_MAX_SNIPPET_BYTES", "512000"))  # 512 KB cap
SNIPPET_RATE_LIMIT_RPM = int(os.getenv("CODESHIELD_RATE_LIMIT_RPM", "60"))
REPO_RATE_LIMIT_RPM = int(os.getenv("CODESHIELD_REPO_RATE_LIMIT_RPM", "10"))
_START_TIME = time.time()
_RATE_BUCKETS: Dict[str, deque] = {}
_METRICS: Dict[str, int] = {
    "scans_snippet_total": 0,
    "scans_compare_total": 0,
    "scans_repository_total": 0,
    "scans_repository_errors_total": 0,
    "rate_limit_rejected_total": 0,
    "payload_rejected_total": 0,
}


def _client_ip(req: Optional[Request]) -> str:
    if req is None:
        return "local"
    xff = req.headers.get("cf-connecting-ip") or req.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return (req.client.host if req.client else "unknown") or "unknown"


def _enforce_rate_limit(req: Optional[Request], scope: str, limit_rpm: int, window_s: float = 60.0) -> None:
    if limit_rpm <= 0:
        return
    now = time.monotonic()
    key = f"{scope}:{_client_ip(req)}"
    dq = _RATE_BUCKETS.setdefault(key, deque())
    while dq and (now - dq[0]) > window_s:
        dq.popleft()
    if len(dq) >= limit_rpm:
        _METRICS["rate_limit_rejected_total"] += 1
        raise HTTPException(status_code=429, detail=f"Rate limit exceeded ({limit_rpm} req/min for {scope}).")
    dq.append(now)


def _enforce_snippet_size(code: str) -> None:
    if len(code.encode("utf-8", errors="ignore")) > MAX_SNIPPET_BYTES:
        _METRICS["payload_rejected_total"] += 1
        raise HTTPException(
            status_code=413,
            detail=f"Code snippet exceeds maximum size ({MAX_SNIPPET_BYTES // 1000} KB).",
        )


def _detect_qwen_lang(filename: str) -> Optional[str]:
    ext = Path(filename or "snippet").suffix.lower()
    if ext in {".c", ".cpp", ".cc", ".cxx", ".h", ".hpp"}:
        return "c_cpp"
    if ext == ".java":
        return "java"
    return None


def _format_finding_as_highlight(f: Dict[str, Any]) -> Dict[str, Any]:
    """Convert a unified codeshield.scanner finding into the frontend VulnerabilityHighlight shape."""
    return {
        "line": int(f.get("line", 1)),
        "content": f.get("snippet", ""),
        "severity": str(f.get("severity", "LOW")).upper(),
        "type": f.get("title") or f.get("cwe_id") or "Security Finding",
        "description": f.get("message", ""),
        "recommendation": f.get("fix", "Review manually."),
        "fix": f.get("fix", ""),
        "cwe_id": f.get("cwe_id", ""),
        "rule_id": f.get("rule_id", ""),
        "source": f.get("source", "codeshield"),
        "action": f.get("action", "WARN"),
    }


def _risk_score_from_findings(findings: List[Dict[str, Any]]) -> float:
    """Compute a 0–100 summary risk score from unified codeshield findings."""
    weights = {"CRITICAL": 35.0, "HIGH": 20.0, "MEDIUM": 10.0, "LOW": 4.0}
    total = sum(weights.get(str(f.get("severity", "LOW")).upper(), 5.0) for f in findings)
    return round(min(100.0, total), 1)


def _run_codeshield_snippet(code: str, filename: str, use_model: bool = False) -> Dict[str, Any]:
    """Run unified codeshield.scanner on a single in-memory snippet without persisting files."""
    from codeshield.scanner import run_scan
    safe_name = Path(filename or "snippet").name or "snippet"
    return run_scan(
        mode="file",
        repo_root=_REPO_ROOT,
        use_model=use_model,
        targets_override=[(safe_name, code.encode("utf-8", errors="ignore"))],
    )


def _score_qwen_onnx(code: str, filename: str) -> Dict[str, Any]:
    """Score a C/C++ or Java snippet with calibrated Qwen2.5-Coder-1.5B INT8 ONNX if installed."""
    t0 = time.perf_counter()
    lang = _detect_qwen_lang(filename) or "c_cpp"
    model_dir = _QWEN_ONNX_PATHS.get(lang)
    onnx_file = (model_dir / "model_int8_wo.onnx") if model_dir else None
    if not onnx_file or not onnx_file.exists():
        # Serverless fallback: delegate to Modal ONNX worker when local weights aren't mounted
        if MODAL_INFERENCE_URL and lang in {"c_cpp", "java"}:
            try:
                import requests as _req
                resp = _req.post(
                    MODAL_INFERENCE_URL,
                    json={"language": lang, "text": code},
                    timeout=90,
                )
                resp.raise_for_status()
                mdata = resp.json()
                if "error" in mdata:
                    raise RuntimeError(mdata["error"])
                prob = float(mdata["prob"])
                thr = float(mdata.get("threshold", 0.5))
                is_vuln = bool(mdata.get("flagged", prob >= thr))
                return {
                    "model": "Qwen2.5-Coder-1.5B",
                    "language": lang,
                    "available": True,
                    "backend": "modal",
                    "score": round(prob * 100.0, 2),
                    "calibrated_prob": round(prob, 4),
                    "temperature": float(mdata.get("temperature", 1.0)),
                    "threshold": thr,
                    "vulnerable": is_vuln,
                    "severity": "High" if prob >= 0.82 else ("Medium" if is_vuln else "Low"),
                    "decision": "WARN" if is_vuln else "PASS",
                    "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
                    "benchmark_ref": MODEL_BENCHMARKS["Qwen2.5-Coder-1.5B"].get(lang),
                }
            except Exception as exc:
                return {
                    "model": "Qwen2.5-Coder-1.5B",
                    "language": lang,
                    "available": False,
                    "backend": "modal",
                    "error": f"Modal inference failed: {exc}",
                    "score": None,
                    "vulnerable": False,
                    "severity": "Low",
                    "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
                    "benchmark_ref": MODEL_BENCHMARKS["Qwen2.5-Coder-1.5B"].get(lang),
                }
        return {
            "model": "Qwen2.5-Coder-1.5B",
            "language": lang,
            "available": False,
            "error": f"ONNX model not found at {model_dir}. Python/JS adapters are excluded after OOD checks.",
            "score": None,
            "vulnerable": False,
            "severity": "Low",
            "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
            "benchmark_ref": MODEL_BENCHMARKS["Qwen2.5-Coder-1.5B"].get(lang),
        }
    from codeshield.model_onnx import OfflineOnnxModel
    runner = OfflineOnnxModel(model_dir, language=lang)
    if not runner.ensure_loaded():
        return {
            "model": "Qwen2.5-Coder-1.5B",
            "language": lang,
            "available": False,
            "error": runner.load_error or "Failed to load Qwen ONNX model.",
            "score": None,
            "vulnerable": False,
            "severity": "Low",
            "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
            "benchmark_ref": MODEL_BENCHMARKS["Qwen2.5-Coder-1.5B"].get(lang),
        }
    pred = runner.score_function(code)
    prob = float(pred["score"])
    score_pct = round(prob * 100.0, 2)
    is_vuln = prob >= runner.warn_threshold
    return {
        "model": "Qwen2.5-Coder-1.5B",
        "language": lang,
        "available": True,
        "score": score_pct,
        "calibrated_prob": round(prob, 4),
        "temperature": runner.temperature,
        "threshold": runner.warn_threshold,
        "vulnerable": is_vuln,
        "severity": "High" if prob >= runner.strict_threshold else ("Medium" if is_vuln else "Low"),
        "decision": "WARN" if is_vuln else "PASS",
        "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
        "benchmark_ref": MODEL_BENCHMARKS["Qwen2.5-Coder-1.5B"].get(lang),
    }

class VulnerabilityScanner:
    def __init__(self, model_display_name: str):
        if torch is None or AutoTokenizer is None or AutoModelForSequenceClassification is None:
            raise RuntimeError("PyTorch/transformers are not installed in this slim deployment.")
        self.model_name = model_display_name
        self.path = MODEL_REGISTRY[model_display_name]
        
        print(f"[ML] Loading {model_display_name} from {self.path}...")
        self.tokenizer = AutoTokenizer.from_pretrained(self.path)
        self.model = AutoModelForSequenceClassification.from_pretrained(self.path)
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.model.to(self.device)
        self.model.eval()
        
        # Load local config
        config_path = os.path.join(self.path, "model_config.json")
        with open(config_path, "r") as f:
            self.config = json.load(f)
        
        self.threshold = self.config.get("threshold", 0.5)
        print(f"[ML] {model_display_name} loaded (Threshold: {self.threshold})")

    def scan(self, code: str) -> Dict[str, Any]:
        inputs = self.tokenizer(
            code, 
            return_tensors="pt", 
            truncation=True, 
            max_length=self.config.get("max_length", 512),
            padding=True
        ).to(self.device)
        
        with torch.no_grad():
            outputs = self.model(**inputs)
            probs = torch.softmax(outputs.logits, dim=1)
            # Assuming binary classification: [Clean, Vulnerable]
            score = probs[0][1].item() * 100
        
        is_vulnerable = (score / 100.0) >= self.threshold
        
        return {
            "vulnerable": is_vulnerable,
            "score": round(score, 2),
            "risk_level": self.get_risk_level(score),
            "model_used": self.model_name
        }

    def get_risk_level(self, score: float) -> str:
        if score > 80: return "Critical"
        if score > 60: return "High"
        if score > 40: return "Medium"
        return "Low"

class ModelManager:
    def __init__(self):
        self._scanners = {}

    def get_scanner(self, model_name: str) -> VulnerabilityScanner:
        if model_name not in MODEL_REGISTRY:
            model_name = DEFAULT_MODEL
            
        if model_name not in self._scanners:
            self._scanners[model_name] = VulnerabilityScanner(model_name)
        return self._scanners[model_name]

    def is_loaded(self, model_name: str) -> bool:
        return model_name in self._scanners

# Initialize global manager
model_manager = ModelManager()

load_dotenv()

app = FastAPI(title="CodeShield AI Backend")
from fastapi.middleware.cors import CORSMiddleware

# Get origins from environment variable or default to localhost
FRONTEND_URL = os.getenv("FRONTEND_URL", "").strip()
allowed_origins = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:5174",
    "http://127.0.0.1:5174",
    # Production Vercel deployment (explicit)
    "https://code-shield-ai-brown.vercel.app",
]
if FRONTEND_URL and FRONTEND_URL not in allowed_origins:
    allowed_origins.append(FRONTEND_URL)

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    # Allow only CodeShield's own Vercel production & preview deployments (not arbitrary *.vercel.app or deleted HF Spaces)
    allow_origin_regex=r"^https://code-shield-ai[a-z0-9-]*\.vercel\.app$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["*"],
)

# ── Environment ──
load_dotenv()

# Print critical env status (sanitized)
print(f"[ENV] FRONTEND_URL: {FRONTEND_URL}")
print(f"[ENV] MONGO_URI present: {'Yes' if os.getenv('MONGO_URI') else 'No'}")
print(f"[ENV] JWT_SECRET present: {'Yes' if os.getenv('JWT_SECRET_KEY') else 'No'}")

# MongoDB connection
MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017/codeshield_db")
client = None
db = None
scans_collection = None
users_collection = None
github_tokens_collection = None
repository_scans_collection = None

# Email config
EMAIL_SENDER = os.getenv("EMAIL_SENDER", "").strip()
EMAIL_PASSWORD = os.getenv("EMAIL_PASSWORD", "").strip()
EMAIL_RECEIVER = os.getenv("EMAIL_RECEIVER", "").strip()
ALERT_THRESHOLD = 70.0

# Globals for lazy loading
clf = None
tokenizer = None
code_model = None
device = torch.device("cpu") if torch is not None else "cpu"

def connect_to_mongodb():
    global client, db, scans_collection, users_collection, github_tokens_collection, repository_scans_collection
    try:
        # Add SSL/TLS options for MongoDB Atlas with certifi
        client = MongoClient(
            MONGO_URI,
            serverSelectionTimeoutMS=5000,
            tlsCAFile=certifi.where()  # Use certifi for SSL certificates
        )
        client.server_info()  # force connection test
        db = client["codeshield_db"]
        scans_collection = db["scan_results"]
        users_collection = db["users"]
        github_tokens_collection = db["github_tokens"]
        repository_scans_collection = db["repository_scans"]
        print("[DB] Successfully connected to MongoDB Atlas")
        print(f"[DB] Using database: codeshield_db | collections: scan_results, users, github_tokens, repository_scans")
    except ConnectionFailure as e:
        print(f"[DB ERROR] Failed to connect to MongoDB: {str(e)}")
        print("   → Check MONGO_URI in .env and MongoDB Atlas network access")
    except Exception as e:
        print(f"[DB CRITICAL] MongoDB setup failed: {str(e)}")

# ── Helper Functions ──

def get_embedding(code: str) -> np.ndarray:
    if not isinstance(code, str) or not code.strip():
        return np.zeros(768, dtype=np.float32)
    try:
        inputs = tokenizer(code, return_tensors="pt", truncation=True, max_length=512, padding=True)
        inputs = {k: v.to(device) for k, v in inputs.items()}
        with torch.no_grad():
            outputs = code_model(**inputs)
        emb = outputs.last_hidden_state.mean(dim=1).squeeze().cpu().numpy()
        return emb
    except Exception as e:
        print(f"[Embedding ERROR] {str(e)}")
        return np.zeros(768, dtype=np.float32)

def get_severity(score: float) -> str:
    if score > 80: return "Critical"
    if score > 60: return "High"
    if score > 40: return "Medium"
    return "Low"

def explain_prediction(code: str, is_vulnerable: bool, score: float) -> List[Dict[str, Any]]:
    if not is_vulnerable:
        return []

    lines = code.splitlines()
    vulnerabilities = []
    
    # Advanced pattern mapping with targeted fixes
    patterns = {
        r'pickle\.loads|pickle\.load|joblib\.load': ('CRITICAL', 'Insecure Deserialization', 
            'Picking or loading untrusted data can lead to Remote Code Execution.',
            'Use JSON or another safe serialization format. For joblib, ensure the source is trusted.'),
        r'yaml\.load\s*\(': ('HIGH', 'Insecure YAML Loading', 
            'Loading YAML without a safe loader can lead to code execution.',
            'Use yaml.safe_load() instead of yaml.load().'),
        r'os\.system\s*\(|subprocess\.call\s*\(|subprocess\.run\s*\(.*shell\s*=\s*True': ('HIGH', 'Command Injection', 
            'Direct system calls or shell=True can lead to OS command injection.',
            'Use subprocess.run with arguments as a list: subprocess.run(["ls", "-l", path])'),
        r'exec\s*\(|eval\s*\(': ('CRITICAL', 'Arbitrary Code Execution', 
            'Execution of arbitrary strings as code is extremely dangerous.',
            'Avoid dynamic code execution. Use safer alternatives like literal_eval for data.'),
        r'(SELECT|INSERT|UPDATE|DELETE).*FROM.*WHERE.*(\%|\+|\{)': ('HIGH', 'Potential SQL Injection', 
            'Using string formatting or concatenation for SQL queries is a major risk.',
            'Use parameterized queries: cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))'),
        r'(password|api_key|secret|token|passphrase|access_token)\s*=\s*[\'\"].+[\'\"]': ('HIGH', 'Hardcoded Credential', 
            'A hardcoded secret was detected in the source code.',
            'Use environment variables: os.getenv("API_KEY") or a secret manager.'),
        r'jwt\.decode\(.*verify\s*=\s*False\)': ('CRITICAL', 'Insecure JWT Validation', 
            'JWT signature verification is disabled.',
            'Always enable signature verification: jwt.decode(token, key, algorithms=["HS256"])'),
    }

    for i, line in enumerate(lines):
        line_clean = line.strip()
        if not line_clean or line_clean.startswith('#') or line_clean.startswith('//'):
            continue

        for pattern, (severity, vuln_type, desc, fix) in patterns.items():
            if re.search(pattern, line, re.IGNORECASE):
                vulnerabilities.append({
                    "line": i + 1,
                    "content": line_clean,
                    "severity": severity,
                    "type": vuln_type,
                    "description": desc,
                    "fix": fix
                })
                break
    
    if not vulnerabilities and (is_vulnerable or score >= 35.0):
        vulnerabilities.append({
            "line": 1,
            "content": "Overall code structure (ML Prediction)",
            "severity": get_severity(score),
            "type": "Deep Learning Risk Assessment",
            "description": f"The neural network detected Semantic Risk Patterns with {score:.1f}% confidence.",
            "fix": "Conduct a manual review. The code may be semantically similar to vulnerable codebases."
        })

    return vulnerabilities

def apply_heuristic_boost(code: str, original_score: float) -> float:
    """Boosts the score if known dangerous combinations exist."""
    lower_code = code.lower()
    boosted_score = original_score

    # Rule: Pickle + System/Subprocess = Guaranteed RCE
    if ("pickle" in lower_code or "__reduce__" in lower_code) and "os.system" in lower_code:
        boosted_score = max(boosted_score, 98.5)
    
    # Rule: f-string or concat in SQL execute
    if "execute" in lower_code and ("f\"" in lower_code or "f'" in lower_code or "+" in lower_code):
        if "select" in lower_code or "where" in lower_code:
            boosted_score = max(boosted_score, 85.0)

    # Rule: Hardcoded passwords/keys
    if any(kw in lower_code for kw in ["api_key =", "password =", "secret ="]) and len(lower_code) < 500:
        boosted_score = max(boosted_score, 75.0)

    return min(boosted_score, 100.0)

def suggest_fix(code: str) -> str:
    lower = code.lower()
    if "select" in lower and any(op in lower for op in ["+", "'", '"']):
        return "Use parameterized queries:\ncursor.execute('SELECT ... = ?', (value,))"
    if "password =" in lower:
        return "Use environment variables:\nimport os\npassword = os.getenv('DB_PASS')"
    if "pickle.load" in lower or "pickle.loads" in lower:
        return "Avoid pickle on untrusted data — use JSON instead"
    if any(x in lower for x in ["os.system", "exec(", "eval("]):
        return "Never pass user input to exec/eval/os.system"
    return "No obvious fix detected — review manually"

def send_email_alert(code: str, score: float, severity: str, highlights: str):
    if score < ALERT_THRESHOLD or not all([EMAIL_SENDER, EMAIL_PASSWORD, EMAIL_RECEIVER]):
        return False

    try:
        msg = MIMEMultipart()
        msg['From'] = EMAIL_SENDER
        msg['To'] = EMAIL_RECEIVER
        msg['Subject'] = f"CodeShield AI ALERT: {severity} Vulnerability ({score}% risk)"

        body = f"""URGENT: High-risk code detected!

Severity: {severity}
Risk Score: {score}%

Code:
{code[:500]}{"..." if len(code)>500 else ""}

Highlights:
{highlights}

Review immediately!
CodeShield AI
"""
        msg.attach(MIMEText(body, 'plain'))

        with smtplib.SMTP('smtp.gmail.com', 587) as server:
            server.starttls()
            server.login(EMAIL_SENDER, EMAIL_PASSWORD)
            server.send_message(msg)
        print("[EMAIL] Alert sent successfully")
        return True
    except Exception as e:
        print(f"[EMAIL ERROR] {str(e)}")
        return False

def save_scan_to_db(code: str, result: Dict, email_sent: bool, user_email: str = None):
    try:
        scan_doc = {
            "scan_time": datetime.utcnow().isoformat(),
            "code_snippet": code,
            "vulnerable": result["vulnerable"],
            "risk_score": result["score"],
            "severity": result["severity"],
            "highlights": result["highlights"],
            "suggested_fix": result.get("suggested_fix", ""),
            "email_sent": email_sent,
            "user_email": user_email,
        }
        insert_result = scans_collection.insert_one(scan_doc)
        print(f"[DB] Scan saved → _id: {insert_result.inserted_id} | user: {user_email or 'anonymous'}")
    except Exception as e:
        print(f"[DB ERROR] Save failed: {str(e)}")

# ── Lifespan (startup) ──
@asynccontextmanager
async def lifespan(app: FastAPI):
    print("[STARTUP] Connecting to MongoDB...")
    try:
        connect_to_mongodb()
    except Exception as e:
        print(f"[STARTUP WARNING] MongoDB connection failed but continuing: {e}")
    yield
    try:
        if client:
            client.close()
            print("[SHUTDOWN] MongoDB connection closed")
    except Exception:
        pass

app.router.lifespan_context = lifespan

@app.get("/")
def root():
    db_status = "Connected" if scans_collection is not None else "Not connected"
    return {
        "message": "CodeShield AI Backend",
        "version": "5.2.0",
        "db_status": db_status,
        "job_backend": _JOB_MANAGER.backend_name,
        "sentry_enabled": _SENTRY_ENABLED,
    }


@app.get("/health")
def health():
    return {
        "status": "ok",
        "version": "5.2.0",
        "uptime_s": round(time.time() - _START_TIME, 1),
        "db_connected": scans_collection is not None,
        "job_backend": _JOB_MANAGER.backend_name,
        "sentry_enabled": _SENTRY_ENABLED,
    }


@app.get("/metrics", response_class=PlainTextResponse)
def prometheus_metrics():
    """Prometheus text exposition endpoint (ready for Grafana Cloud / Fly.io scraping)."""
    lines = [
        "# HELP codeshield_uptime_seconds Process uptime in seconds.",
        "# TYPE codeshield_uptime_seconds gauge",
        f"codeshield_uptime_seconds {time.time() - _START_TIME:.2f}",
    ]
    for k, v in sorted(_METRICS.items()):
        lines.append(f"# TYPE codeshield_{k} counter")
        lines.append(f"codeshield_{k} {v}")
    for lang, p in sorted(_QWEN_ONNX_PATHS.items()):
        avail = 1 if (p / "model_int8_wo.onnx").exists() else 0
        lines.append(f'codeshield_onnx_model_available{{language="{lang}"}} {avail}')
    return "\n".join(lines) + "\n"

@app.get("/models/benchmarks")
def get_model_benchmarks():
    """Return verified unbiased benchmark metrics and local ONNX availability."""
    return {
        "models": MODEL_BENCHMARKS,
        "qwen_onnx_available": {
            lang: (p / "model_int8_wo.onnx").exists() or bool(MODAL_INFERENCE_URL)
            for lang, p in _QWEN_ONNX_PATHS.items()
        },
        "qwen_backend": "local" if any((p / "model_int8_wo.onnx").exists() for p in _QWEN_ONNX_PATHS.values()) else ("modal" if MODAL_INFERENCE_URL else "unavailable"),
    }


@app.post("/scan/compare")
async def compare_models(request: CompareRequest, http_req: Request = None):
    """
    Compare CodeBERT, GraphCodeBERT, and calibrated Qwen2.5-Coder-1.5B INT8
    on the same snippet alongside unified CodeShield rules/secrets output.
    """
    _enforce_rate_limit(http_req, "compare", SNIPPET_RATE_LIMIT_RPM)
    code = (request.code or "").strip()
    if not code:
        raise HTTPException(status_code=400, detail="Code snippet cannot be empty.")
    _enforce_snippet_size(code)
    _METRICS["scans_compare_total"] += 1

    cs_res = _run_codeshield_snippet(code, request.filename, use_model=False)
    unified_findings = [_format_finding_as_highlight(f) for f in cs_res["findings"]]
    comparisons: List[Dict[str, Any]] = []

    for model_name in request.models:
        if model_name == "Qwen2.5-Coder-1.5B":
            comparisons.append(_score_qwen_onnx(code, request.filename))
            continue
        if model_name not in MODEL_REGISTRY:
            comparisons.append({
                "model": model_name,
                "available": False,
                "error": f"Unknown model: {model_name}",
                "score": None,
                "vulnerable": False,
                "severity": "Low",
                "latency_ms": 0.0,
            })
            continue
        t0 = time.perf_counter()
        try:
            scanner = model_manager.get_scanner(model_name)
            ml_res = scanner.scan(code)
            comparisons.append({
                "model": model_name,
                "available": True,
                "score": ml_res["score"],
                "threshold": scanner.threshold,
                "vulnerable": ml_res["vulnerable"],
                "severity": ml_res["risk_level"],
                "decision": "WARN" if ml_res["vulnerable"] else "PASS",
                "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
                "benchmark_ref": MODEL_BENCHMARKS.get(model_name),
            })
        except Exception as e:
            comparisons.append({
                "model": model_name,
                "available": False,
                "error": str(e),
                "score": None,
                "vulnerable": False,
                "severity": "Low",
                "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
                "benchmark_ref": MODEL_BENCHMARKS.get(model_name),
            })

    return {
        "filename": request.filename,
        "decision": cs_res["decision"],
        "rules_findings": unified_findings,
        "rules_risk_score": _risk_score_from_findings(cs_res["findings"]),
        "suppressed_count": cs_res["suppressed_count"],
        "duration_s": cs_res["duration_s"],
        "comparisons": comparisons,
    }


@app.post("/scan")
async def scan_code(request: CodeRequest, token: str = None, http_req: Request = None):
    _enforce_rate_limit(http_req, "scan", SNIPPET_RATE_LIMIT_RPM)
    code = (request.code or "").strip()
    _enforce_snippet_size(code)
    _METRICS["scans_snippet_total"] += 1
    selected_model = request.model or DEFAULT_MODEL
    filename = request.filename or "snippet"

    # Resolve user email from token (if provided)
    user_email = None
    if token:
        try:
            user_email = verify_token(token)
        except Exception:
            pass  # Continue as anonymous

    if not code:
        return {"vulnerable": False, "score": 0.0, "severity": "Low", "highlights": [], "ml_observations": [], "message": "Empty code"}

    print(f"[DEBUG] Request Model: {selected_model} | File: {filename} | Code len: {len(code)}")

    try:
        # 1. Unified CodeShield offline scanner (rules + redacted secrets + inline ignore + deps)
        cs_res = _run_codeshield_snippet(code, filename, use_model=False)
        highlights_list = [_format_finding_as_highlight(f) for f in cs_res["findings"]]
        ml_observations: List[Dict[str, Any]] = []

        # 2. Optional ML scorer
        ml_score = 0.0
        ml_vulnerable = False
        model_used = selected_model
        if selected_model == "CodeShield-Rules":
            final_score = _risk_score_from_findings(cs_res["findings"])
        elif selected_model == "Qwen2.5-Coder-1.5B":
            q_res = _score_qwen_onnx(code, filename)
            if not q_res["available"]:
                raise HTTPException(status_code=503, detail=q_res["error"])
            ml_score = float(q_res["score"] or 0.0)
            ml_vulnerable = bool(q_res["vulnerable"])
            final_score = max(_risk_score_from_findings(cs_res["findings"]), ml_score) if (cs_res["findings"] or ml_vulnerable) else round(ml_score * 0.5, 1)
            if ml_vulnerable:
                ml_observations.append({
                    "line": 1,
                    "content": f"Qwen2.5-Coder-1.5B ({q_res['language']}) INT8 calibrated score",
                    "severity": q_res["severity"].upper(),
                    "type": "ML Risk Warning (CWE-ML)",
                    "description": f"Calibrated score {q_res['calibrated_prob']:.3f} >= {q_res['threshold']:.3f} (T={q_res['temperature']}).",
                    "recommendation": "Manually inspect data flow and memory/input handling.",
                    "fix": "Review function carefully; ML-only warnings do not auto-block.",
                    "source": "ml-onnx-int8",
                    "action": "WARN",
                })
        else:
            scanner = model_manager.get_scanner(selected_model)
            ml_result = scanner.scan(code)
            ml_score = ml_result["score"]
            ml_vulnerable = ml_result["vulnerable"]
            model_used = ml_result["model_used"]
            rule_findings = rule_based_scan(code, filename=filename)
            final_score = compute_weighted_risk(rule_findings, ml_score)
            if ml_vulnerable:
                ml_observations = explain_prediction(code, True, ml_score)

        is_vuln = bool(highlights_list) or final_score > 35.0 or ml_vulnerable
        severity = get_severity(final_score)
        fix = highlights_list[0]["fix"] if highlights_list else (suggest_fix(code) if is_vuln else "")

        result = {
            "vulnerable": is_vuln,
            "score": final_score,
            "severity": severity,
            "decision": cs_res["decision"] if cs_res["decision"] == "BLOCK" else ("WARN" if is_vuln else "PASS"),
            "highlights": highlights_list,
            "ml_observations": ml_observations,
            "findings": cs_res["findings"],
            "suppressed_count": cs_res["suppressed_count"],
            "duration_s": cs_res["duration_s"],
            "suggested_fix": fix,
            "model_used": model_used,
        }

        # Email alert if high risk
        email_body_highlights = "\n".join(f"- {h['type']} ({h['severity']}) at line {h['line']}" for h in highlights_list[:5])
        email_sent = send_email_alert(code, final_score, severity, email_body_highlights or "No rule findings.")

        # Save to MongoDB
        if scans_collection is not None:
            save_scan_to_db(code, result, email_sent, user_email)

        return result

    except HTTPException:
        raise
    except Exception as e:
        print(f"[scan ERROR] {str(e)}")
        raise HTTPException(status_code=500, detail=f"Scan failed: {str(e)}")


# ── Repository Scanning Endpoints ──

def scan_single_file(file_info: Dict, model_name: str) -> Dict:
    """Helper function to scan a single file from repository"""
    try:
        path = file_info["absolute_path"]
        if not os.path.exists(path):
            return {"file_path": file_info["path"], "status": "error", "error": "File not found"}
            
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read(1024 * 512) # Read first 512KB
        
        if not content:
            return {"file_path": file_info["path"], "status": "skipped", "reason": "File empty"}
        
        # Simple scan logic for file
        scanner = model_manager.get_scanner(model_name)
        ml_result = scanner.scan(content)
        rule_findings = rule_based_scan(content)
        final_score = compute_weighted_risk(rule_findings, ml_result["score"])
        
        is_vuln = final_score > 40.0
        
        return {
            "file_path": file_info["path"],
            "status": "scanned",
            "risk_score": final_score,
            "vulnerable": is_vuln,
            "highlights": explain_prediction(content, is_vuln, final_score),
            "suggested_fix": suggest_fix(content) if is_vuln else ""
        }
    except Exception as e:
        return {"file_path": file_info["path"], "status": "error", "error": str(e)}

@app.post("/scan/repository")
async def scan_repository(request: RepositoryScanRequest, token: Optional[str] = Query(None), http_req: Request = None):
    """
    Fast whole-repository scan backed by unified `codeshield.scanner.run_scan`:
    rules + redacted secrets + Python/JS/Go cross-file taint + offline OSV deps + archive gates.
    Hardened against SSRF, Git hook/option injection, token log leaks, and oversized clones.
    """
    _enforce_rate_limit(http_req, "repo_scan", REPO_RATE_LIMIT_RPM)
    _METRICS["scans_repository_total"] += 1
    scan_id = str(uuid.uuid4())
    user_email = None
    if token:
        try:
            user_email = verify_token(token)
        except Exception:
            pass

    try:
        from collections import defaultdict
        from codeshield.scanner import run_scan

        repo_info = parse_github_url(request.repo_url)
        with RepositoryScanner() as scanner:
            clone_path = scanner.clone_repository(request.repo_url, branch=request.branch, access_token=request.access_token)
            cs_res = run_scan(
                mode="all",
                repo_root=Path(clone_path),
                use_model=bool(request.use_model),
                smart_ml=bool(request.smart_ml),
                skip_tests=bool(request.skip_tests),
                skip_examples=bool(request.skip_examples),
                time_limit_s=120.0,
            )

            by_file: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
            for f in cs_res["findings"]:
                by_file[f.get("file", "unknown")].append(f)

            file_results = []
            for fpath, items in sorted(by_file.items()):
                score = _risk_score_from_findings(items)
                file_results.append({
                    "file_path": fpath,
                    "status": "scanned",
                    "risk_score": score,
                    "severity": get_severity(score),
                    "vulnerable": True,
                    "highlights": [_format_finding_as_highlight(i) for i in items],
                    "suggested_fix": items[0].get("fix", "") if items else "",
                })

            overall_risk = _risk_score_from_findings(cs_res["findings"]) if cs_res["findings"] else 0.0
            scan_result = {
                "scan_id": scan_id,
                "repository": repo_info["full_name"],
                "branch": request.branch,
                "scan_time": datetime.utcnow().isoformat(),
                "total_files": cs_res["files_scanned"],
                "scanned_files": cs_res["files_scanned"],
                "vulnerable_files": len(file_results),
                "overall_risk_score": overall_risk,
                "decision": cs_res["decision"],
                "findings": cs_res["findings"],
                "suppressed_count": cs_res["suppressed_count"],
                "unscanned": cs_res["unscanned"],
                "duration_s": cs_res["duration_s"],
                "model_used": "CodeShield-Rules + Smart-ML" if request.use_model else "CodeShield-Rules (0 ML)",
                "file_results": file_results,
                "status": "completed",
                "user_email": user_email,
            }

            if repository_scans_collection is not None:
                repository_scans_collection.insert_one(scan_result.copy())

            return scan_result
    except HTTPException:
        raise
    except Exception as e:
        _METRICS["scans_repository_errors_total"] += 1
        raise HTTPException(status_code=400, detail=str(e))

@app.get("/scan/repository/{scan_id}")
async def get_repo_scan(scan_id: str):
    if repository_scans_collection is None: raise HTTPException(status_code=503, detail="DB Error")
    scan = repository_scans_collection.find_one({"scan_id": scan_id}, {"_id": 0})
    if not scan: raise HTTPException(status_code=404, detail="Scan not found")
    return scan


def _execute_repo_scan_sync(request: RepositoryScanRequest, user_email: Optional[str]) -> Dict[str, Any]:
    from collections import defaultdict
    from codeshield.scanner import run_scan

    scan_id = str(uuid.uuid4())
    repo_info = parse_github_url(request.repo_url)
    with RepositoryScanner() as scanner:
        clone_path = scanner.clone_repository(request.repo_url, branch=request.branch, access_token=request.access_token)
        cs_res = run_scan(
            mode="all",
            repo_root=Path(clone_path),
            use_model=bool(request.use_model),
            smart_ml=bool(request.smart_ml),
            skip_tests=bool(request.skip_tests),
            skip_examples=bool(request.skip_examples),
            time_limit_s=120.0,
        )
        by_file: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for f in cs_res["findings"]:
            by_file[f.get("file", "unknown")].append(f)
        file_results = []
        for fpath, items in sorted(by_file.items()):
            score = _risk_score_from_findings(items)
            file_results.append({
                "file_path": fpath,
                "status": "scanned",
                "risk_score": score,
                "severity": get_severity(score),
                "vulnerable": True,
                "highlights": [_format_finding_as_highlight(i) for i in items],
                "suggested_fix": items[0].get("fix", "") if items else "",
            })
        overall_risk = _risk_score_from_findings(cs_res["findings"]) if cs_res["findings"] else 0.0
        result = {
            "scan_id": scan_id,
            "repository": repo_info["full_name"],
            "branch": request.branch,
            "scan_time": datetime.utcnow().isoformat(),
            "total_files": cs_res["files_scanned"],
            "scanned_files": cs_res["files_scanned"],
            "vulnerable_files": len(file_results),
            "overall_risk_score": overall_risk,
            "decision": cs_res["decision"],
            "findings": cs_res["findings"],
            "suppressed_count": cs_res["suppressed_count"],
            "unscanned": cs_res["unscanned"],
            "duration_s": cs_res["duration_s"],
            "model_used": "CodeShield-Rules + Smart-ML" if request.use_model else "CodeShield-Rules (0 ML)",
            "file_results": file_results,
            "status": "completed",
            "user_email": user_email,
        }
        if repository_scans_collection is not None:
            repository_scans_collection.insert_one(result.copy())
        return result


@app.post("/scan/repository/async")
async def scan_repository_async(request: RepositoryScanRequest, token: Optional[str] = Query(None), http_req: Request = None):
    """Queue a repository scan asynchronously and return `job_id` immediately (avoids proxy timeouts)."""
    _enforce_rate_limit(http_req, "repo_scan", REPO_RATE_LIMIT_RPM)
    repo_info = parse_github_url(request.repo_url)
    user_email = None
    if token:
        try:
            user_email = verify_token(token)
        except Exception:
            pass
    _METRICS["scans_repository_total"] += 1
    job_id = _JOB_MANAGER.submit(
        lambda: _execute_repo_scan_sync(request, user_email),
        meta={"repository": repo_info["full_name"], "branch": request.branch},
    )
    return {"job_id": job_id, "status": "queued", "backend": _JOB_MANAGER.backend_name}


@app.get("/jobs/{job_id}")
async def get_job_status(job_id: str):
    """Poll status/result of an async repository scan job."""
    job = _JOB_MANAGER.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found or expired.")
    return job


# ── Auth Endpoints ──

@app.post("/auth/register")
async def register_user(user_data: UserCreate):
    print(f"[AUTH] Attempting to register: {user_data.email}")
    if users_collection is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    existing = users_collection.find_one({"email": user_data.email})
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")
    hashed_pw = get_password_hash(user_data.password)
    user_doc = {
        "email": user_data.email,
        "password": hashed_pw, # Old field name
        "password_hash": hashed_pw, # New field name (consistent with auth.py)
        "name": user_data.name or user_data.email.split('@')[0],
        "auth_provider": "email",
        "created_at": datetime.utcnow().isoformat(),
        "last_login": None,
    }
    users_collection.insert_one(user_doc)
    token = create_access_token({"sub": user_data.email}, expires_delta=timedelta(hours=24))
    return {"access_token": token, "token_type": "bearer"}


@app.post("/auth/login")
async def login_user(user_data: UserLogin):
    print(f"[AUTH] Login attempt: {user_data.email}")
    if users_collection is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    user = users_collection.find_one({"email": user_data.email})
    if not user:
        raise HTTPException(status_code=401, detail="Invalid email or password")
    
    # Check both potential password field names (password or password_hash)
    stored_pw = user.get("password") or user.get("password_hash")
    if not stored_pw or not verify_password(user_data.password, stored_pw):
        print(f"[AUTH] Password mismatch or missing for: {user_data.email}")
        raise HTTPException(status_code=401, detail="Invalid email or password")
        
    users_collection.update_one({"email": user_data.email}, {"$set": {"last_login": datetime.utcnow().isoformat()}})
    token = create_access_token({"sub": user_data.email}, expires_delta=timedelta(hours=24))
    return {"access_token": token, "token_type": "bearer"}


@app.get("/auth/me")
async def get_current_user(token: str):
    email = verify_token(token)
    if not email:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    if users_collection is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    user = users_collection.find_one({"email": email}, {"_id": 0, "password": 0, "github_token": 0})
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    user["created_at"] = user.get("created_at", datetime.utcnow()).isoformat()
    user["last_login"] = user.get("last_login").isoformat() if user.get("last_login") else None
    return user


@app.get("/auth/github")
async def github_auth_init():
    try:
        result = generate_oauth_url()
        return {"auth_url": result["url"], "state": result["state"]}
    except GitHubAuthError as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/auth/github/callback")
async def github_auth_callback(data: dict = Body(...)):
    code = data.get("code")
    if not code:
        raise HTTPException(status_code=400, detail="Authorization code required")
    if users_collection is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    try:
        token_data = github_exchange_code(code)
        user_info = token_data["user"]
        email = user_info.get("email") or f"{user_info['login']}@github.com"
        encrypted_token = encrypt_token(token_data["access_token"])
        
        # Consistent user payload
        user_payload = {
            "email": email,
            "name": user_info.get("name") or user_info["login"],
            "username": user_info["login"],
            "avatar_url": user_info.get("avatar_url"),
            "auth_provider": "github",
            "github_token": encrypted_token,
            "last_login": datetime.utcnow().isoformat(),
        }
        
        users_collection.update_one(
            {"email": email},
            {"$set": user_payload, "$setOnInsert": {"created_at": datetime.utcnow().isoformat()}},
            upsert=True,
        )
        app_token = create_access_token({"sub": email}, expires_delta=timedelta(hours=24))
        return {
            "access_token": app_token,
            "token_type": "bearer",
            "user": {
                "email": email,
                "name": user_payload["name"],
                "username": user_payload["username"],
                "avatar_url": user_payload["avatar_url"],
                "auth_provider": "github",
            },
        }
    except GitHubAuthError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/auth/github/repositories")
async def get_repos(access_token: str):
    try:
        repos = get_user_repositories(access_token)
        return {"repositories": repos}
    except GitHubAuthError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/auth/github/branches")
async def get_branches(repo_full_name: str, access_token: str):
    try:
        branches = get_repository_branches(access_token, repo_full_name)
        return {"branches": branches}
    except GitHubAuthError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/auth/github/token")
async def get_github_token(token: str):
    email = verify_token(token)
    if not email:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    if users_collection is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    user = users_collection.find_one({"email": email})
    if not user or "github_token" not in user:
        raise HTTPException(status_code=404, detail="GitHub token not found for this user")
    return {"access_token": decrypt_token(user["github_token"])}


@app.get("/auth/google")
async def google_auth_init():
    try:
        result = generate_google_oauth_url()
        return {"auth_url": result["url"]}
    except GoogleAuthError as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/auth/google/callback")
async def google_auth_callback(data: dict = Body(...)):
    code = data.get("code")
    if not code:
        raise HTTPException(status_code=400, detail="Authorization code required")
    if users_collection is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    try:
        token_data = google_exchange_code(code)
        user_info = token_data["user"]
        email = user_info.get("email")
        if not email:
            raise HTTPException(status_code=400, detail="Email not provided by Google")
        
        user_payload = {
            "email": email,
            "name": user_info.get("name", ""),
            "avatar_url": user_info.get("picture"),
            "auth_provider": "google",
            "last_login": datetime.utcnow().isoformat(),
        }
        
        users_collection.update_one(
            {"email": email},
            {"$set": user_payload, "$setOnInsert": {"created_at": datetime.utcnow().isoformat()}},
            upsert=True,
        )
        app_token = create_access_token({"sub": email}, expires_delta=timedelta(hours=24))
        return {
            "access_token": app_token,
            "token_type": "bearer",
            "user": {
                "email": email,
                "name": user_payload["name"],
                "avatar_url": user_payload["avatar_url"],
                "auth_provider": "google",
            },
        }
    except GoogleAuthError as e:
        raise HTTPException(status_code=400, detail=str(e))


# ── Analytics Endpoints ──

@app.get("/analytics/detailed")
async def get_analytics_detailed(token: str = None):
    if scans_collection is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    try:
        query = {}
        if token:
            email = verify_token(token)
            if email:
                query["user_email"] = email

        scans = list(scans_collection.find(query).sort("scan_time", -1).limit(500))
        total_scans = len(scans)
        total_vulnerabilities = sum(1 for s in scans if s.get("vulnerable"))

        # Vulnerability distribution from pattern keywords in highlights string
        from collections import defaultdict
        vuln_counts = defaultdict(int)
        PATTERN_NAMES = [
            ("pickle.loads", "Insecure Deserialization"),
            ("__reduce__", "Malicious Pickle Payload"),
            ("os.system", "Command Injection"),
            ("exec(", "Arbitrary Code Execution"),
            ("eval(", "Dynamic Code Evaluation"),
            ("SELECT", "SQL Injection"),
            ("password =", "Hardcoded Credentials"),
            ("api_key =", "Hardcoded Credentials"),
        ]
        for scan in scans:
            highlights = scan.get("highlights", [])
            snippet = scan.get("code_snippet", "")
            
            # Check snippet and highlights list
            found_patterns = set()
            for pattern, name in PATTERN_NAMES:
                # Check snippet
                if pattern in snippet:
                    found_patterns.add(name)
                # Check structured highlights if it's a list
                if isinstance(highlights, list):
                    for h in highlights:
                        content = h.get("content", "")
                        if pattern in content:
                            found_patterns.add(name)
                # Fallback for old string format
                elif isinstance(highlights, str) and pattern in highlights:
                    found_patterns.add(name)
            
            for name in found_patterns:
                vuln_counts[name] += 1
        vulnerability_distribution = [
            {"name": k, "value": v}
            for k, v in sorted(vuln_counts.items(), key=lambda x: -x[1])
        ]

        # Scan timeline — last 10 days
        now = datetime.utcnow()
        timeline = {}
        for i in range(10):
            date = (now - timedelta(days=i)).strftime("%Y-%m-%d")
            timeline[date] = {"date": date, "total": 0, "vulnerable": 0, "clean": 0}
        for scan in scans:
            scan_time = scan.get("scan_time")
            if not scan_time:
                continue
            
            date = None
            if isinstance(scan_time, datetime):
                date = scan_time.strftime("%Y-%m-%d")
            elif isinstance(scan_time, str):
                try:
                    # Handle ISO string YYYY-MM-DD...
                    date = scan_time.split("T")[0]
                except:
                    continue
            
            if date and date in timeline:
                timeline[date]["total"] += 1
                if scan.get("vulnerable"):
                    timeline[date]["vulnerable"] += 1
                else:
                    timeline[date]["clean"] += 1
        scan_timeline = list(reversed(list(timeline.values())))

        # Risk distribution
        risk_dist = {"0-25 (Low)": 0, "26-50 (Medium)": 0, "51-75 (High)": 0, "76-100 (Critical)": 0}
        for scan in scans:
            score = scan.get("risk_score") or 0
            if score <= 25:
                risk_dist["0-25 (Low)"] += 1
            elif score <= 50:
                risk_dist["26-50 (Medium)"] += 1
            elif score <= 75:
                risk_dist["51-75 (High)"] += 1
            else:
                risk_dist["76-100 (Critical)"] += 1
        risk_distribution = [{"range": k, "count": v} for k, v in risk_dist.items()]

        return {
            "vulnerability_distribution": vulnerability_distribution,
            "scan_timeline": scan_timeline,
            "risk_distribution": risk_distribution,
            "top_vulnerable_files": [],
            "model_performance": [],
            "security_trend": [],
            "confidence_distribution": [],
            "total_scans": total_scans,
            "total_vulnerabilities": total_vulnerabilities,
        }
    except Exception as e:
        print(f"[Analytics ERROR] {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to compute analytics")


@app.get("/analytics/scan-history")
async def get_scan_history(limit: int = 20, token: str = None):
    if scans_collection is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    try:
        query = {}
        if token:
            email = verify_token(token)
            if email:
                query["user_email"] = email

        scans = list(
            scans_collection.find(query, {"_id": 0, "email_sent": 0})
            .sort("scan_time", -1)
            .limit(limit)
        )
        total = scans_collection.count_documents(query)

        for scan in scans:
            if isinstance(scan.get("scan_time"), datetime):
                scan["scan_time"] = scan["scan_time"].isoformat()

        return {"scans": scans, "total": total}
    except Exception as e:
        print(f"[Analytics ERROR] {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to fetch scan history")


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 7860))
    uvicorn.run("app:app", host="0.0.0.0", port=port)