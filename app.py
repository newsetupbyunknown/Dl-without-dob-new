# app.py
# DL2 API — Vercel-ready Flask app
# Developer: Abhigyan
# Har response me credit + developer mandatory hai.
#
# Endpoint: /api/dl?dlNo=XXXX     (GET)
# Endpoint: POST /api/dl           body: {"dlNo": "XXXX"}
# Dob optional/ignored — sirf DL number accept karta hai.
# 2 attempts: pehla current Param1 se, doosra fresh Param1 se.

import io
import json
import re
import time
import base64
from flask import Flask, request, jsonify
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import requests

# ─────────────────────────────────────────────────────────────────
# IDENTITY / CREDITS
# ─────────────────────────────────────────────────────────────────
DEVELOPER = "Abhigyan"
CREDIT = "Abhigyan"


def _wrap(success, http_status=200, **payload):
    """Har response yahin se guzarta hai — credit + developer always included."""
    out = {
        "success": bool(success),
        "credit": CREDIT,
        "developer": DEVELOPER,
    }
    out.update(payload)
    return jsonify(out), http_status


# ─────────────────────────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────────────────────────
BASE = "https://delhigw.napix.gov.in/nic/parivahan"
PARAM1_URL = "https://param-1.vercel.app/token?tkn=generate"
PARAM2 = "2.0.145"
DID = "073a08bc5e100f15"
RECORD_ID = 100032602
MID = "8260656237"

TMPFILES_UPLOAD = "https://tmpfiles.org/api/v1/upload"
TMPFILES_EXPIRE = 86400

PER_REQ_TIMEOUT = 10      # har HTTP call
TOTAL_BUDGET = 25         # poore request ka max budget (Vercel safe)

SESSION_CODES = {"NR026", "NR090", "WRPR076", "WRPR098", "CTZN076", "CTZN098"}
SESSION_PHRASES = ("session time out", "login again", "token has been expired")


# ─────────────────────────────────────────────────────────────────
# CRYPTO
# ─────────────────────────────────────────────────────────────────
def make_key():
    ctime = str(int(time.time() * 1000))
    return ctime, ctime[-4:][::-1] + ctime[:4][::-1] + "!~)#@*&^"


def aes_encrypt_ecb_pkcs7(plaintext, key):
    k = key.encode() if isinstance(key, str) else key
    c = AES.new(k, AES.MODE_ECB)
    return base64.b64encode(c.encrypt(pad(plaintext.encode(), 16))).decode()


def aes_decrypt_ecb_pkcs7(encrypted_text, key):
    k = key.encode() if isinstance(key, str) else key
    c = AES.new(k, AES.MODE_ECB)
    return unpad(c.decrypt(base64.b64decode(encrypted_text)), 16).decode()


# ─────────────────────────────────────────────────────────────────
# PARAM1 / OAUTH
# ─────────────────────────────────────────────────────────────────
def fetch_fresh_param1():
    try:
        r = requests.get(PARAM1_URL, timeout=PER_REQ_TIMEOUT)
        j = r.json()
        if j.get("status") == "success" and j.get("token"):
            return str(j["token"])
    except Exception as e:
        print("[param1]", e)
    return None


def get_access_token():
    try:
        r = requests.post(
            f"{BASE}/oauth2/token",
            data=(
                "grant_type=client_credentials&scope=napix"
                "&client_id=b91c303443f61b37106750823881cd2f"
                "&client_secret=de83eeeb148878ae375f28756492e8a0"
            ),
            headers={
                "User-Agent": "okhttp/4.9.2",
                "Connection": "Keep-Alive",
                "Accept-Encoding": "gzip",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            timeout=PER_REQ_TIMEOUT,
        )
        return r.json().get("access_token")
    except Exception as e:
        print("[oauth]", e)
        return None


# ─────────────────────────────────────────────────────────────────
# CORE FETCH
# ─────────────────────────────────────────────────────────────────
def fetch_licence(dlno, access_token, param1):
    """Returns (parsed_dict, error_msg)."""
    body = {
        "dlReq": {"dlno": dlno},
        "recordId": RECORD_ID,
        "did": DID,
        "mid": MID,
        "tid": param1,
    }
    ctime, key = make_key()
    inner = base64.b64encode(
        aes_encrypt_ecb_pkcs7(json.dumps(body), key).encode()
    ).decode()
    payload = json.dumps({"data": inner})

    headers = {
        "User-Agent": "okhttp/4.9.2",
        "Connection": "Keep-Alive",
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
        "Param2": PARAM2,
        "Param1": param1,
        "Content-Type": "application/json; charset=utf-8",
        "timestamp": ctime,
        "Authorization": f"Bearer {access_token}",
    }

    try:
        r = requests.post(
            f"{BASE}/mparivahan/nrapi/service/getLicenceDetails",
            data=payload, headers=headers, timeout=PER_REQ_TIMEOUT,
        )
        if not r.text.strip():
            return None, "empty response from server"
        j = r.json()
        enc = j.get("data")
        if not enc:
            return None, f"no data key (keys={list(j.keys())})"
        plain = aes_decrypt_ecb_pkcs7(base64.b64decode(enc).decode(), key)
        return json.loads(plain), None
    except Exception as e:
        return None, f"fetch error: {e}"


# ─────────────────────────────────────────────────────────────────
# SUCCESS / SESSION DETECTION
# ─────────────────────────────────────────────────────────────────
def is_session_error(obj):
    if not isinstance(obj, dict):
        return False
    code = str(obj.get("statusCode") or "")
    if code in SESSION_CODES:
        return True
    desc = str(obj.get("statusDesc") or obj.get("message") or "").lower()
    return any(p in desc for p in SESSION_PHRASES)


def is_success(obj):
    if not isinstance(obj, dict):
        return False
    if is_session_error(obj):
        return False
    arr = obj.get("dldetobj")
    if isinstance(arr, list) and arr:
        rec = arr[0]
        if isinstance(rec, dict) and rec.get("errorcd") == 0:
            return True
    return False


# ─────────────────────────────────────────────────────────────────
# EXTRACTION (photo / signature)
# ─────────────────────────────────────────────────────────────────
def _b64_decode_loose(s):
    s = s.strip()
    if "," in s[:64] and s[:64].lower().startswith("data:"):
        s = s.split(",", 1)[1]
    s = re.sub(r"\s+", "", s)
    try:
        return base64.b64decode(s)
    except Exception:
        try:
            return base64.b64decode(s + "=" * (-len(s) % 4))
        except Exception:
            return None


def extract_photo_bytes(obj):
    if isinstance(obj, dict):
        bio_img = obj.get("bioImgObj")
        if isinstance(bio_img, dict):
            p = bio_img.get("biPhoto")
            if isinstance(p, str) and p.strip():
                out = _b64_decode_loose(p)
                if out:
                    return out
        for k in ("biPhotoBase64", "biPhoto", "pht", "photo",
                  "photoBase64", "dlPhoto"):
            if k in obj and isinstance(obj[k], str) and obj[k].strip():
                out = _b64_decode_loose(obj[k])
                if out:
                    return out
        for v in obj.values():
            r = extract_photo_bytes(v)
            if r:
                return r
    elif isinstance(obj, list):
        for item in obj:
            r = extract_photo_bytes(item)
            if r:
                return r
    return None


def extract_signature_bytes(obj):
    if isinstance(obj, dict):
        bio_img = obj.get("bioImgObj")
        if isinstance(bio_img, dict):
            p = bio_img.get("biSignature")
            if isinstance(p, str) and p.strip():
                out = _b64_decode_loose(p)
                if out:
                    return out
        for k in ("biSignatureBase64", "biSignature", "biSignatureStr"):
            if k in obj:
                v = obj[k]
                if isinstance(v, str) and v.strip():
                    out = _b64_decode_loose(v)
                    if out:
                        return out
                elif isinstance(v, (list, tuple)) and len(v) > 8:
                    try:
                        return bytes(int(x) & 0xFF for x in v)
                    except Exception:
                        pass
        for v in obj.values():
            r = extract_signature_bytes(v)
            if r:
                return r
    elif isinstance(obj, list):
        for item in obj:
            r = extract_signature_bytes(item)
            if r:
                return r
    return None


# ─────────────────────────────────────────────────────────────────
# TMPFILES UPLOAD
# ─────────────────────────────────────────────────────────────────
def upload_to_tmpfiles(image_bytes, filename):
    try:
        files = {"file": (filename, io.BytesIO(image_bytes), "image/jpeg")}
        data = {"expire": str(TMPFILES_EXPIRE)}
        r = requests.post(TMPFILES_UPLOAD, files=files, data=data,
                          timeout=PER_REQ_TIMEOUT)
        j = r.json()
        if j.get("status") != "success":
            return None
        url = j.get("data", {}).get("url")
        if not url:
            return None
        return url.replace("tmpfiles.org/", "tmpfiles.org/dl/")
    except Exception as e:
        print("[tmpfiles]", e)
        return None


# ─────────────────────────────────────────────────────────────────
# ORCHESTRATOR — 2 Attempts
# ─────────────────────────────────────────────────────────────────
def process_licence(dlno):
    """
    2 attempts:
      Attempt 1: fresh Param1 + fresh token → fetch
      Attempt 2: (agar fail) fresh Param1 + fresh token → fetch
    Returns (record_dict_or_None, error_msg_or_None, attempt_count, trace)
    """
    trace = []
    started = time.time()

    def _elapsed_ok():
        return (time.time() - started) < TOTAL_BUDGET

    last_err = "no attempt made"
    last_result = None

    for attempt in (1, 2):
        if not _elapsed_ok():
            trace.append({"attempt": attempt, "skipped": "time budget exceeded"})
            break

        p1 = fetch_fresh_param1()
        if not p1:
            trace.append({"attempt": attempt, "error": "Param1 fetch failed"})
            last_err = "could not obtain Param1"
            continue

        tk = get_access_token()
        if not tk:
            trace.append({"attempt": attempt, "error": "OAuth failed"})
            last_err = "could not obtain access token"
            continue

        result, err = fetch_licence(dlno, tk, p1)
        if result is None:
            trace.append({"attempt": attempt, "error": err})
            last_err = err or "no response"
            continue

        if is_success(result):
            trace.append({"attempt": attempt, "ok": True})
            return result, None, attempt, trace

        # Not success — extract reason
        last_result = result
        sc = result.get("statusCode")
        sd = result.get("statusDesc") or result.get("message")
        trace.append({
            "attempt": attempt,
            "statusCode": sc,
            "statusDesc": sd,
            "session_error": is_session_error(result),
        })
        last_err = sd or sc or "unknown error"

        # Agar session error NAHI hai to retry ka fayda nahi (e.g. DL hi galat)
        if not is_session_error(result):
            # could still retry once just in case, but cheap skip
            break

        time.sleep(0.4)  # chhota sa gap

    return last_result, last_err, len(trace), trace


# ─────────────────────────────────────────────────────────────────
# RESPONSE BUILDER
# ─────────────────────────────────────────────────────────────────
def build_clean_data(rec, dlno_clean):
    bio = rec.get("bioObj", {}) or {}
    dl = rec.get("dlobj", {}) or {}
    covs_raw = rec.get("dlcovs", []) or []

    covers = [
        {"code": c.get("covabbrv"), "desc": c.get("covdesc")}
        for c in covs_raw if isinstance(c, dict)
    ]

    data = {
        "bio": {
            "fullName": (bio.get("bioFullName") or "").strip(),
            "dob": bio.get("bioDob"),
            "gender": (bio.get("bioGenderDesc") or "").strip(),
            "bloodGroup": (bio.get("bioBloodGroupname") or "").strip(),
            "fatherName": (bio.get("bioSwdFullName") or "").strip(),
            "address": " ".join(filter(None, [
                (bio.get("bioPermAdd1") or "").strip(),
                (bio.get("bioPermAdd2") or "").strip(),
                (bio.get("bioPermAdd3") or "").strip(),
            ])),
            "pincode": bio.get("bioPermPin"),
            "mobile": bio.get("bioMobileNo"),
            "organDonor": bio.get("bioOrganDonor"),
        },
        "dl": {
            "number": (dl.get("dlLicno") or "").strip(),
            "status": dl.get("dlStatus"),
            "state": dl.get("stateName"),
            "rto": dl.get("olaName") or dl.get("omRtoFullname"),
            "issueDate": dl.get("dlIssuedt"),
            "validFrom": dl.get("dlNtValdfrDt"),
            "validTo": dl.get("dlNtValdtoDt"),
        },
        "covers": covers,
    }

    # Photo
    photo = extract_photo_bytes(rec)
    if photo:
        data["photo_size"] = len(photo)
        url = upload_to_tmpfiles(photo, f"photo_{dlno_clean}_{int(time.time())}.jpg")
        if url:
            data["photo_url"] = url
        else:
            data["photo_upload_error"] = "tmpfiles upload failed"

    # Signature
    sig = extract_signature_bytes(rec)
    if sig:
        data["signature_size"] = len(sig)
        url = upload_to_tmpfiles(sig, f"signature_{dlno_clean}_{int(time.time())}.jpg")
        if url:
            data["signature_url"] = url
        else:
            data["signature_upload_error"] = "tmpfiles upload failed"

    return data


# ─────────────────────────────────────────────────────────────────
# FLASK ROUTES
# ─────────────────────────────────────────────────────────────────
@app.after_request
def _cors(resp):
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
    return resp


@app.route("/", methods=["GET"])
def home():
    return _wrap(
        True,
        message="DL2 API live",
        usage={
            "GET": "/api/dl?dlNo=YOUR_DL_NUMBER",
            "POST": "/api/dl  body: {\"dlNo\":\"YOUR_DL_NUMBER\"}",
        },
        note="Only DL number is required. DOB is not accepted.",
    )


@app.route("/api/dl", methods=["GET", "POST", "OPTIONS"])
def api_dl():
    if request.method == "OPTIONS":
        return _wrap(True, message="preflight ok")

    # Input
    if request.method == "GET":
        dlno = (request.args.get("dlNo") or request.args.get("dlno") or "").strip()
    else:
        body = request.get_json(silent=True) or {}
        dlno = (body.get("dlNo") or body.get("dlno") or "").strip()

    if not dlno:
        return _wrap(False, 400, error="dlNo is required",
                     hint="Pass ?dlNo=XXXX (GET) or {\"dlNo\":\"XXXX\"} (POST)")

    dlno_clean = re.sub(r"\s+", "", dlno)
    if len(dlno_clean) < 8:
        return _wrap(False, 400, error="dlNo too short",
                     hint="DL numbers are typically 15-16 chars")

    # Fetch with retries
    result, err, attempts, trace = process_licence(dlno_clean)

    if result is None or not is_success(result):
        # failure
        status_desc = None
        if isinstance(result, dict):
            status_desc = result.get("statusDesc") or result.get("message")
        return _wrap(
            False, 404,
            dlNo=dlno_clean,
            error=status_desc or err or "no record found",
            attempts=attempts,
            trace=trace,
        )

    # success
    rec = result["dldetobj"][0]
    try:
        data = build_clean_data(rec, dlno_clean)
    except Exception as e:
        return _wrap(
            False, 500,
            dlNo=dlno_clean,
            error=f"parse failed: {e}",
            attempts=attempts,
            trace=trace,
        )

    return _wrap(
        True, 200,
        dlNo=dlno_clean,
        attempts=attempts,
        data=data,
    )


# ─────────────────────────────────────────────────────────────────
# VERCEL ENTRY
# ─────────────────────────────────────────────────────────────────
# Vercel's @vercel/python builder looks for `app` — ye Flask app hai.
# Local testing: python app.py
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
