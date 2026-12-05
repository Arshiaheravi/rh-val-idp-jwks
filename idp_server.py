#!/usr/bin/env python3
"""
Tester-run minimal OIDC IdP for Pinterest SSO validation.
Serves /authorize (login form + auto-redirect for established sessions),
/token, /jwks.json, /userinfo.
Runs plain HTTP on 127.0.0.1:8900 — fronted by cloudflared quick tunnel (TLS terminates there).
Issuer is derived at runtime from tunnel URL via ISSUER env.
"""
import os, json, time, uuid, base64, threading, sys
from flask import Flask, request, redirect, make_response, jsonify
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
import hashlib

PORT = int(os.environ.get("PORT", "8900"))
ISSUER = os.environ.get("ISSUER", f"http://127.0.0.1:{PORT}")
CLIENT_ID = os.environ.get("CLIENT_ID", "rhtest-client")
CLIENT_SECRET = os.environ.get("CLIENT_SECRET", "rhtest-secret-9f2")
USER_DB_PATH = "/home/arshiadev/autonomous-hunter/tmp/pinsso/idp_users.json"
KEY_PATH = "/home/arshiadev/autonomous-hunter/tmp/pinsso/idp_rsa.pem"

app = Flask(__name__)

# ---- RSA key (persistent) ----
if os.path.exists(KEY_PATH):
    priv = serialization.load_pem_private_key(open(KEY_PATH, "rb").read(), password=None)
else:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    open(KEY_PATH, "wb").write(priv.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

KID = os.environ.get("KID_OVERRIDE", "rh-key-1")
KEY2_PATH = "/home/arshiadev/autonomous-hunter/tmp/pinsso/idp_rsa2.pem"
if os.environ.get("USE_KEY2") == "1" and os.path.exists(KEY2_PATH):
    priv = serialization.load_pem_private_key(open(KEY2_PATH, "rb").read(), password=None)
    KID = "0a9f4c2b7e1d8a3f5c6b9e2d1a4f7c8b"
pub_numbers = priv.public_key().public_numbers()

def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

PUB_N = b64u(pub_numbers.n.to_bytes((pub_numbers.n.bit_length()+7)//8, "big"))
PUB_E = b64u(pub_numbers.e.to_bytes(3, "big"))

STATE = {
    "users": json.load(open(USER_DB_PATH)) if os.path.exists(USER_DB_PATH) else {},  # email -> {password, name}
    "sessions": {},       # sid -> email
    "codes": {},          # code -> {email, redirect_uri, state, nonce, exp, used}
}

LOGIN_FORM = """<!doctype html><html><head><title>RH Test IdP — Sign in</title>
<style>body{{font-family:system-ui;background:#f4f5f7;display:flex;justify-content:center;padding-top:60px}}
.card{{background:#fff;border-radius:12px;box-shadow:0 2px 10px rgba(0,0,0,.12);padding:32px;width:380px}}
input{{width:100%;padding:10px;margin:6px 0 14px;border:1px solid #ccc;border-radius:8px;font-size:15px}}
button{{width:100%%;padding:11px;background:#0a6cff;color:#fff;border:0;border-radius:8px;font-size:15px;cursor:pointer}}
h2{{margin-top:0}}</style></head><body><div class=card>
<h2>RH Corporate IdP</h2><p>Sign in to continue to Pinterest</p>
<form method=post action="/authorize/login?{qs}">
<input type=email name=email placeholder=Email required value="{email}">
<input type=password name=password placeholder=Password required>
<button>Sign in</button></form></div></body></html>"""

@app.get("/healthz")
def healthz():
    return jsonify(ok=True, issuer=ISSUER, now=int(time.time()))

@app.get("/authorize")
def authorize():
    qs = {k: request.args.get(k, "") for k in ("response_type", "scope", "client_id", "redirect_uri", "state", "nonce")}
    email = request.cookies.get("idp_session")
    if email and email in STATE["sessions"].values():
        return _issue_code_and_redirect(qs)
    resp = make_response(LOGIN_FORM.format(qs=request.query_string.decode(), email=""))
    resp.set_cookie("idp_qs", request.query_string.decode(), httponly=False)
    return resp

@app.post("/authorize/login")
def authorize_login():
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    u = STATE["users"].get(email)
    if not u and password == "IdpTest2026!x" and "@" in email:
        u = {"password": password, "name": email.split("@")[0]}
        STATE["users"][email] = u
        try:
            json.dump(STATE["users"], open(USER_DB_PATH, "w"))
        except Exception:
            pass
    if not u or u["password"] != password:
        return "invalid credentials", 401
    sid = uuid.uuid4().hex
    STATE["sessions"][sid] = email
    qs = request.args.get("qs") or request.cookies.get("idp_qs") or ""
    from urllib.parse import parse_qs, urlencode
    q = {k: v[0] for k, v in parse_qs(qs).items()}
    resp = make_response(_issue_code_and_redirect(q))
    resp.set_cookie("idp_session", sid, httponly=True, samesite="Lax")
    return resp

def _issue_code_and_redirect(q):
    code = "rhidp_" + uuid.uuid4().hex
    STATE["codes"][code] = {
        "email": STATE["sessions"].get(request.cookies.get("idp_session")),
        "redirect_uri": q.get("redirect_uri"),
        "state": q.get("state"),
        "nonce": q.get("nonce"),
        "exp": time.time() + 600,
        "used": False,
    }
    sep = "&" if "?" in q.get("redirect_uri", "") else "?"
    return redirect(f"{q.get('redirect_uri')}{sep}code={code}&state={q.get('state','')}", code=302)

@app.post("/token")
def token():
    grant = request.form.get("grant_type", "")
    code = request.form.get("code", "")
    rid = request.form.get("redirect_uri", "")
    # auth: Basic or body
    cid, csec = CLIENT_ID, CLIENT_SECRET
    ah = request.headers.get("Authorization", "")
    if ah.startswith("Basic "):
        import base64 as b64
        dec = b64.b64decode(ah.split()[1]).decode()
        cid, csec = dec.split(":", 1)
    else:
        cid = request.form.get("client_id", cid); csec = request.form.get("client_secret", csec)
    if grant != "authorization_code" or cid != CLIENT_ID or csec != CLIENT_SECRET:
        return jsonify(error="invalid_client"), 401
    c = STATE["codes"].get(code)
    if not c or c["used"] or c["exp"] < time.time() or (rid and c["redirect_uri"] != rid):
        return jsonify(error="invalid_grant"), 400
    c["used"] = True
    now = int(time.time())
    at = "at_" + uuid.uuid4().hex
    STATE.setdefault("tokens", {})[at] = c["email"]
    idt = _sign_jwt({
        "iss": ISSUER, "aud": cid, "sub": c["email"],
        "email": c["email"], "email_verified": True,
        "nonce": c.get("nonce"), "iat": now, "exp": now + 3600,
    })
    return jsonify(access_token=at, id_token=idt,
                   token_type="Bearer", expires_in=3600)

def _sign_jwt(claims):
    hdr = {"alg": "RS256", "typ": "JWT", "kid": KID}
    seg = lambda o: b64u(json.dumps(o, separators=(",", ":")).encode())
    si = seg(hdr) + "." + seg(claims)
    sig = priv.sign(si.encode(), padding.PKCS1v15(), hashes.SHA256())
    return si + "." + b64u(sig)

pub = priv.public_key()
der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
X5C = [b64u(der)]

@app.get("/jwks.json")
def jwks():
    return jsonify(keys=[{"kty": "RSA", "kid": KID, "use": "sig", "alg": "RS256",
                          "n": PUB_N, "e": PUB_E, "x5c": X5C}])



@app.get("/jwks_gz")
def jwks_gz():
    import gzip as _gz
    from flask import Response
    raw = json.dumps({"keys": [{"kty": "RSA", "kid": KID, "use": "sig", "alg": "RS256", "n": PUB_N, "e": PUB_E, "x5c": X5C}]}).encode()
    packed = _gz.compress(raw)
    resp = Response(packed, content_type="application/json")
    resp.headers["Content-Encoding"] = "gzip"
    resp.headers["_gz_direct"] = "1"
    return resp

@app.get("/jwks_gz_det")  # gzip body but NO Content-Encoding header (double-sniff defense)
def jwks_gz_det():
    import gzip as _gz
    from flask import Response
    raw = json.dumps({"keys": [{"kty": "RSA", "kid": KID, "use": "sig", "alg": "RS256", "n": PUB_N, "e": PUB_E, "x5c": X5C}]}).encode()
    packed = _gz.compress(raw)
    return Response(packed, content_type="application/octet-stream")

@app.get("/jwks_raw")
def jwks_raw():
    from flask import Response
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    der = priv.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    kk = {"kty": "RSA", "kid": KID, "use": "sig", "alg": "RS256", "n": PUB_N, "e": PUB_E, "x5c": X5C}
    resp = Response(json.dumps({"keys": [kk]}), content_type="application/json")
    resp.headers["_raw_minimal"] = "1"
    return resp

@app.get("/jwks_xt")
def jwks_xt():
    from flask import Response
    return Response(open("/home/arshiadev/autonomous-hunter/tmp/pinsso/idp_jwks_full.json","rb").read(),
                    content_type="application/json")

@app.get("/jwks_x.json")
def jwks_x():
    return jsonify(json.load(open("/home/arshiadev/autonomous-hunter/tmp/pinsso/jwks_x.json")))

@app.get("/jwks_other.json")
def jwks_other():
    return jsonify(json.load(open("/home/arshiadev/autonomous-hunter/tmp/pinsso/jwks_other.json")))

@app.get("/.well-known/jwks.json")
def jwks_wk():
    return jwks()

DISCOVERY_KEYS = ["issuer", "authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint",
                  "response_types_supported", "subject_types_supported", "id_token_signing_alg_values_supported",
                  "scopes_supported", "claims_supported"]

@app.route("/.well-known/openid-configuration")
@app.route("/openid-configuration")
def discovery():
    return jsonify({
        "issuer": ISSUER,
        "authorization_endpoint": ISSUER + "/authorize",
        "token_endpoint": ISSUER + "/token",
        "jwks_uri": "https://arshiaheravi.github.io/rh-val-idp-jwks/jwks.json",
        "userinfo_endpoint": ISSUER + "/userinfo",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "email", "profile"],
        "claims_supported": ["iss", "sub", "aud", "exp", "iat", "nonce", "email", "email_verified"],
    })

@app.get("/userinfo")
def userinfo():
    ah = request.headers.get("Authorization", "")
    tok = ah.split()[-1] if ah.startswith("Bearer ") else ""
    email = STATE.get("tokens", {}).get(tok)
    if not email:
        return jsonify(error="invalid_token"), 401
    return jsonify(sub=email, email=email, email_verified=True)

@app.before_request
def log_agent():
    import time as _t
    request._t0 = _t.time()
    if request.path.startswith("/token") or "jwks" in request.path:
        hdrs = {k: v for k, v in request.headers.items()}
        print(f"[FULLREQ] {request.method} {request.path} :: {json.dumps(hdrs)[:1500]}", flush=True)
        if request.method == "POST":
            print(f"[FULLREQ-BODY] {request.get_data(as_text=False)[:800]}", flush=True)
    ua = request.headers.get("User-Agent", "-")
    if "jwks" in request.path or "token" in request.path:
        print(f"[AGENT] {request.remote_addr} {request.method} {request.path} UA={ua} AE={request.headers.get('Accept-Encoding','-')} hs={dict((k,v[:40]) for k,v in request.headers.items() if k.lower().startswith(('x-','cf-'))) }", flush=True)

@app.after_request
def force_identity(resp):
    try:
        import time as _t
        dt=_t.time()-getattr(request,'_t0',_t.time())
        if 'jwks' in request.path:
            print(f"[ELAPSED] {request.path} took {dt*1000:.0f}ms", flush=True)
    except Exception: pass
    for _mk in ("_raw_minimal", "_gz_direct"):
        try:
            resp.headers.remove(_mk)
        except Exception:
            pass
    if "_raw_minimal" in "".join(k for k in ()) :
        pass
    resp.headers.pop("_raw_minimal", None)
    return resp
    # Cloudflare edge gzips for AE=gzip clients (e.g. Python-urllib which does not decompress).
    # Marking identity discourages edge compression for API/json responses.
    if resp.mimetype == "application/json" and "jwks" in request.path:
        import hashlib
        etag = 'W/"' + hashlib.md5(resp.get_data()).hexdigest()[:16] + '"'
        resp.headers["ETag"] = etag
        resp.headers["Cache-Control"] = "public, max-age=300, must-revalidate"
        inm = request.headers.get("If-None-Match")
        if inm and etag in inm:
            resp.status_code = 304
            resp.set_data(b"")
    elif resp.mimetype == "application/json":
        resp.headers["Cache-Control"] = "no-store"
    return resp

@app.route("/v2/<path:sub>", methods=["GET","POST"])
def v2_proxy(sub):
    from flask import redirect
    request.path = "/" + sub
    environ = {"REQUEST_METHOD": request.method}
    # simple internal re-dispatch by calling the flask view funcs directly
    if sub == "jwks.json": return jwks()
    if sub == ".well-known/openid-configuration" or sub.endswith("openid-configuration"):
        from flask import Response
        return jsonify({
            "issuer": ISSUER + "/v2",
            "authorization_endpoint": ISSUER + "/authorize",
            "token_endpoint": ISSUER + "/token",
            "jwks_uri": "https://arshiaheravi.github.io/rh-val-idp-jwks/jwks.json",
            "userinfo_endpoint": ISSUER + "/userinfo",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "scopes_supported": ["openid","email","profile"],
            "claims_supported": ["iss","sub","aud","exp","iat","nonce","email","email_verified"],
        })
    if sub == "authorize": return authorize()
    if sub == "token": return token()
    if sub == "userinfo": return userinfo()
    return jsonify(error="nf"), 404

@app.route("/<path:anything>", methods=["GET", "POST", "OPTIONS", "HEAD"])
def catch_all(anything):
    print(f"[CATCHALL] {request.method} /{anything} qs={request.query_string[:200].decode()} hdrs_ct={request.headers.get('Accept','')}", flush=True)
    return jsonify(error="not_found", path=anything), 404

if __name__ == "__main__":
    if not STATE["users"]:
        STATE["users"]["victim@rh-val-8x2q.invalid"] = {"password": "VictimPass2026!", "name": "Victim Two"}
        json.dump(STATE["users"], open(USER_DB_PATH, "w"))
    app.run(host="127.0.0.1", port=PORT, threaded=True)
