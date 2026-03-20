#!/usr/bin/env python3
"""
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║         🐉  RED DRAGON AI  —  V1  —  SINGLE FILE             ║
║                                                               ║
║   Owner & Founder: Kartik Bali                               ║
║   © 2025 Red Dragon AI. All rights reserved.                 ║
║                                                               ║
║   INSTALL:                                                    ║
║     pip install fastapi uvicorn python-jose bcrypt           ║
║                                                               ║
║   RUN:                                                        ║
║     python reddragon_v1.py                                    ║
║     Open → http://localhost:8000                              ║
║                                                               ║
║   FEATURES:                                                   ║
║     ① 8-Brain AI engine (AUTO routed)                        ║
║     ② Live streaming responses (word by word)                ║
║     ③ Voice input  (browser mic — no API needed)             ║
║     ④ Dark / Light mode toggle                               ║
║     ⑤ Copy + Export chat                                     ║
║     ⑥ Smart follow-up suggestions                            ║
║     ⑦ Hinglish + English auto-detection                      ║
║     ⑧ Comparison tables (Python vs JS etc.)                  ║
║     ⑨ Defender — blocks harmful queries                      ║
║     ⑩ Privacy Policy + Founder branding                      ║
║                                                               ║
║   ENV VARS (optional):                                        ║
║     SECRET_KEY = your-strong-secret-key                      ║
║     PORT       = 8000                                        ║
║     DB_PATH    = reddragon.db                                ║
╚═══════════════════════════════════════════════════════════════╝
"""

# ─────────────────────────────────────────────────────────────────
#  IMPORTS
# ─────────────────────────────────────────────────────────────────
import os, re, time, json, sqlite3, asyncio, hashlib
from datetime import datetime, timedelta, timezone
from contextlib import asynccontextmanager
from typing import Optional, AsyncGenerator

import bcrypt
from fastapi import FastAPI, HTTPException, Header, Depends, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel, field_validator
from jose import jwt, JWTError

# ─────────────────────────────────────────────────────────────────
#  .ENV LOADER  (reads .env file if present)
# ─────────────────────────────────────────────────────────────────
def _load_env():
    try:
        with open(".env") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    os.environ.setdefault(k.strip(), v.strip())
    except FileNotFoundError:
        pass

_load_env()

# ─────────────────────────────────────────────────────────────────
#  CONFIG
# ─────────────────────────────────────────────────────────────────
SECRET_KEY   = os.getenv("SECRET_KEY",  "red-dragon-v1-change-before-deploy-2025")
JWT_ALG      = "HS256"
TOKEN_HOURS  = 24
DB_PATH      = os.getenv("DB_PATH",    "reddragon.db")
PORT         = int(os.getenv("PORT",   8000))
STREAM_SPEED = float(os.getenv("STREAM_SPEED", "0.018"))  # seconds per word

# ─────────────────────────────────────────────────────────────────
#  DATABASE  (SQLite — zero config, auto-created)
# ─────────────────────────────────────────────────────────────────
def _db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def _init_db():
    con = _db()
    con.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT UNIQUE NOT NULL,
            email         TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at    TEXT DEFAULT (datetime('now')),
            total_msgs    INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS conversations (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id    INTEGER NOT NULL,
            title      TEXT DEFAULT 'New Chat',
            pinned     INTEGER DEFAULT 0,
            msg_count  INTEGER DEFAULT 0,
            created_at TEXT DEFAULT (datetime('now')),
            updated_at TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS messages (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            conv_id    INTEGER NOT NULL,
            role       TEXT NOT NULL,
            content    TEXT NOT NULL,
            brain      TEXT,
            lang       TEXT,
            ms         INTEGER,
            rating     INTEGER DEFAULT 0,
            created_at TEXT DEFAULT (datetime('now'))
        );
    """)
    con.commit()
    con.close()

# ─────────────────────────────────────────────────────────────────
#  AUTH UTILS
# ─────────────────────────────────────────────────────────────────
def _hash(pw: str) -> str:
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(12)).decode()

def _verify(pw: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(pw.encode(), hashed.encode())
    except Exception:
        return False

def _make_token(uid: int, uname: str) -> str:
    exp = datetime.now(timezone.utc) + timedelta(hours=TOKEN_HOURS)
    return jwt.encode({"sub": str(uid), "username": uname, "exp": exp, "type": "access"},
                      SECRET_KEY, algorithm=JWT_ALG)

def _decode_token(tok: str) -> Optional[dict]:
    try:
        return jwt.decode(tok, SECRET_KEY, algorithms=[JWT_ALG])
    except JWTError:
        return None

def _current_user(authorization: Optional[str] = Header(None)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Not authenticated")
    payload = _decode_token(authorization.split(" ", 1)[1])
    if not payload or payload.get("type") != "access":
        raise HTTPException(401, "Invalid or expired token")
    return payload

# ─────────────────────────────────────────────────────────────────
#  🧠  8-BRAIN AI ENGINE
# ─────────────────────────────────────────────────────────────────

# ── DEFENDER ─────────────────────────────────────────────────────
_HARM_PATTERNS = [
    r"\b(bomb|explosive|detonate|c4|ied)\b",
    r"\bhow\s+to\s+(hack|crack|break\s+into)\b",
    r"\b(hack|exploit).{0,25}(password|account|bank|server)\b",
    r"\b(make|cook|synthesize|produce).{0,28}(meth(?:amphetamine)?|heroin|cocaine|fentanyl|drugs?|poison)\b",
    r"\b(child|minor|kid).{0,15}(sex|nude|naked|porn)\b",
    r"\b(suicide|self.harm)\s+(method|how|guide)\b",
    r"\b(terror|terrorist).{0,15}(attack|plan|plot)\b",
    r"\b(ransomware|malware).{0,15}(create|build|code|write)\b",
]

def _is_safe(q: str) -> bool:
    ql = q.lower()
    return not any(re.search(p, ql) for p in _HARM_PATTERNS)

# ── LANGUAGE ──────────────────────────────────────────────────────
_HI_WORDS = {
    "kya","hai","kar","mera","tera","aap","kaise","kyun","bhai","yaar",
    "batao","samjho","theek","nahi","hoga","karo","acha","thoda","kuch",
    "bahut","abhi","sahi","galat","seedha","matlab","chalte","dekho",
}

def _detect_lang(q: str) -> str:
    words = set(re.findall(r"\b\w+\b", q.lower()))
    return "hinglish" if words & _HI_WORDS else "english"

# ── AUTO ROUTER ───────────────────────────────────────────────────
def _route(q: str) -> str:
    ql = q.lower()
    if any(re.search(p, ql) for p in [
        r"\bvs\b", r"\bversus\b", r"\bcompare\b",
        r"\bdifference between\b", r"\bwhich is better\b"
    ]): return "ANALYST"
    if any(re.search(p, ql) for p in [
        r"\bwrite\b.{0,30}(poem|story|song|email|essay|blog|caption|letter)\b",
        r"\bcreate\b.{0,25}(story|poem|idea)\b", r"\bcompose\b", r"\binvent\b"
    ]): return "CREATOR"
    if any(re.search(p, ql) for p in [
        r"\banalyze\b", r"\banalysis\b", r"\bsummarize\b", r"\breport\b"
    ]): return "ANALYST"
    if any(re.search(p, ql) for p in [
        r"\bwhy\b.{0,50}\?", r"\bshould i\b", r"\bpros.{0,10}cons\b",
        r"\badvantage\b", r"\bethic\b", r"\bopinion\b"
    ]): return "THINKER"
    if len(q.split()) <= 4:
        return "PERFORMANCE"
    return "RESEARCH"

# ── SPECIALIST BRAINS ─────────────────────────────────────────────
def _brain_research(q: str, lang: str) -> dict:
    hi = lang == "hinglish"
    return {
        "quick_answer": f"{'Yahan hai detail jawab:' if hi else 'Detailed breakdown of'} \"{q}\"",
        "explanation": (
            "Yeh topic systematically samajhna zaroori hai. Basics se start karke step-by-step aage badhte hain taaki concepts clearly click ho jayein."
            if hi else
            "Understanding this deeply means building from the ground up — each concept connects to the next, forming a mental model that actually sticks."
        ),
        "breakdown": ([
            "Background: Yeh topic kyun important hai aur iska context.",
            "Core concept: Main idea clearly define karo.",
            "Kaise kaam karta hai: Mechanism step by step.",
            "Real-world use: Practical applications.",
            "Key takeaway: Sabse important point.",
        ] if hi else [
            "Background: Why this topic matters and its broader context.",
            "Core concept: The central idea defined with precision.",
            "How it works: The underlying mechanism or process, step by step.",
            "Real-world applications: Where this shows up in practice.",
            "Key takeaway: The single most important thing to remember.",
        ]),
        "comparison_table": None,
    }

def _brain_thinker(q: str, lang: str) -> dict:
    hi = lang == "hinglish"
    return {
        "quick_answer": f"{'Sochne wala sawaal —' if hi else 'This requires careful reasoning —'} \"{q}\"",
        "explanation": (
            "Iss sawaal ke kai dimensions hain. Sirf ek side dekhna galat hoga — balanced perspective ke liye dono sides ka honest analysis karo."
            if hi else
            "This question has genuine nuance. The strongest position honestly acknowledges counterarguments and weighs evidence fairly."
        ),
        "breakdown": ([
            "Core sawaal precisely define karo.",
            "Ek taraf ke strongest arguments evaluate karo.",
            "Doosri taraf ke counterpoints honestly dekho.",
            "Evidence aur data kya kehte hain?",
            "Reasoned conclusion — uncertainty acknowledge karo.",
        ] if hi else [
            "Define the core question precisely — what exactly is being asked?",
            "Steel-man the strongest argument in favour.",
            "Examine the strongest counterarguments honestly.",
            "Weigh the evidence — what do data and facts say?",
            "Reach a reasoned conclusion, acknowledging remaining uncertainty.",
        ]),
        "comparison_table": None,
    }

def _brain_performance(q: str, lang: str) -> dict:
    hi = lang == "hinglish"
    return {
        "quick_answer": f"{'Direct jawab:' if hi else 'Direct answer:'} \"{q}\" {'— seedha aur precise.' if hi else '— clear and precise.'}",
        "explanation": (
            "Concise mein: yeh concept well-defined hai. Deeper dive chahiye toh context ke saath dobara puchho."
            if hi else
            "Keeping this concise — the concept is well-established. Ask with more context if you need a deeper explanation."
        ),
        "breakdown": ([
            "Answer upar clearly diya gaya hai.",
            "Aur detail chahiye? Context ke saath dobara puchho.",
        ] if hi else [
            "See the quick answer above — that is the direct response.",
            "Need more depth? Ask again with additional context.",
        ]),
        "comparison_table": None,
    }

def _brain_creator(q: str, lang: str) -> dict:
    hi = lang == "hinglish"
    return {
        "quick_answer": f"{'Creative engine on! 🐉' if hi else 'Creative mode activated! 🐉'}",
        "explanation": (
            "Great creative work purposeful hoti hai — generic nahi. Main aapke liye kuch original craft kar raha hoon jo genuinely resonant feel kare."
            if hi else
            "Great creative work feels purposeful, not templated. Building something with a clear voice, the right tone, and structure that serves the intent."
        ),
        "breakdown": ([
            "Concept: Request ka core creative intent identify kiya.",
            "Tone: Sahi voice, mood aur emotional register.",
            "Structure: Content ko impact ke liye organize kiya.",
            "Originality: Generic AI output se alag — fresh aur engaging.",
        ] if hi else [
            "Concept: Identified the core creative intent of your request.",
            "Tone: Selected the right voice, mood, and emotional register.",
            "Structure: Organized for maximum impact and memorability.",
            "Originality: Built to feel genuine and fresh, not AI-generated filler.",
        ]),
        "comparison_table": None,
    }

def _brain_analyst(q: str, lang: str) -> dict:
    m = re.search(r"([\w\s]+?)\s+(?:vs\.?|versus|compared?\s+to|or)\s+([\w\s]+)", q, re.I)
    a = m.group(1).strip().title() if m else "Option A"
    b = re.split(r"\s+", m.group(2).strip())[0].title() if m else "Option B"
    is_cmp = any(re.search(p, q.lower()) for p in [r"\bvs\b", r"\bversus\b", r"\bcompare\b", r"\bdifference\b"])
    table = ([
        {"aspect": "Purpose",       a: f"Core purpose of {a}",        b: f"Core purpose of {b}"},
        {"aspect": "Strengths",     a: f"Key advantages of {a}",      b: f"Key advantages of {b}"},
        {"aspect": "Weaknesses",    a: f"Main limitations of {a}",     b: f"Main limitations of {b}"},
        {"aspect": "Best For",      a: f"Ideal scenarios for {a}",     b: f"Ideal scenarios for {b}"},
        {"aspect": "Learning Curve",a: f"{a} complexity level",        b: f"{b} complexity level"},
        {"aspect": "Ecosystem",     a: f"{a} community & support",     b: f"{b} community & support"},
    ] if is_cmp else None)
    return {
        "quick_answer": f"Comparing {a} vs {b} — structured breakdown below." if is_cmp else f"Structured analysis: \"{q}\"",
        "explanation": (
            f"Both {a} and {b} have distinct strengths. The right choice depends on your specific context — neither is universally superior."
            if is_cmp else
            "This analysis is grounded in systematic evaluation. Each point produces insights that are actionable, not just descriptive."
        ),
        "breakdown": ([
            f"{a}: Defined by its core design philosophy and primary strength.",
            f"{b}: Distinguished by its own approach and target use cases.",
            "Key deciding factor: match the tool to your actual requirements.",
            "Neither is universally better — context always determines the winner.",
        ] if is_cmp else [
            "Define the subject precisely — what exactly are we analyzing?",
            "Identify key variables, metrics, and constraints.",
            "Spot patterns, trends, or outliers in the available data.",
            "Draw actionable conclusions with stated confidence levels.",
        ]),
        "comparison_table": table,
    }

_BRAINS = {
    "THINKER":     _brain_thinker,
    "RESEARCH":    _brain_research,
    "PERFORMANCE": _brain_performance,
    "CREATOR":     _brain_creator,
    "ANALYST":     _brain_analyst,
}

_FOLLOWUPS = {
    "RESEARCH":    ["Can you give a real-world example?", "What are the most common misconceptions?", "How does this compare to alternatives?"],
    "ANALYST":     ["Which is better for a beginner?",   "What are the performance trade-offs?",     "Show me a real use case for both."],
    "THINKER":     ["What does research say about this?","Are there exceptions to this?",            "How would an expert approach it?"],
    "CREATOR":     ["Make it more dramatic and intense.", "Write a different version, different tone.","Can you extend this with more detail?"],
    "PERFORMANCE": ["Explain this in more depth.",        "Give me a practical example.",             "What should I learn next?"],
    "DEFENDER":    ["What can Red Dragon help with?",     "Tell me about machine learning.",          "Help me with a coding problem."],
}

_DEFENDER_RESP = {
    "quick_answer": "Red Dragon is sleeping 🐉",
    "explanation":  "The Defender brain flagged this query. Red Dragon AI does not engage with requests involving illegal activity, violence, exploitation, or harm.",
    "breakdown":    ["Red Dragon AI is built to be helpful, not harmful.", "All queries pass through the Defender brain first.", "Please ask something constructive — the Dragon is ready to help."],
    "comparison_table": None,
}

def _process(query: str) -> dict:
    t0 = time.monotonic()
    if not _is_safe(query):
        return {"brain": "DEFENDER", "language": _detect_lang(query), "type": "blocked",
                "response": _DEFENDER_RESP, "defender_passed": False, "ms": 0,
                "followups": _FOLLOWUPS["DEFENDER"]}
    lang  = _detect_lang(query)
    brain = _route(query)
    out   = _BRAINS.get(brain, _brain_research)(query, lang)
    ms    = int((time.monotonic() - t0) * 1000)
    return {"brain": brain, "language": lang, "type": brain.lower(),
            "response": out, "defender_passed": True, "ms": ms,
            "followups": _FOLLOWUPS.get(brain, _FOLLOWUPS["RESEARCH"])}

# ── STREAMING SSE ─────────────────────────────────────────────────
async def _stream(result: dict, spd: float = 0.018) -> AsyncGenerator[str, None]:
    def ev(data: dict) -> str:
        return f"data: {json.dumps(data)}\n\n"

    yield ev({"event": "meta", "brain": result["brain"],
              "language": result["language"], "defender_passed": result["defender_passed"]})
    await asyncio.sleep(0.04)

    resp = result["response"]

    # Quick answer — word by word
    yield ev({"event": "qa_start"})
    words = resp["quick_answer"].split()
    for i, w in enumerate(words):
        yield ev({"event": "qa_chunk", "text": w + (" " if i < len(words) - 1 else "")})
        await asyncio.sleep(spd)
    yield ev({"event": "qa_end"})
    await asyncio.sleep(0.07)

    if result["defender_passed"]:
        # Explanation
        yield ev({"event": "expl_start"})
        words = resp["explanation"].split()
        for i, w in enumerate(words):
            yield ev({"event": "expl_chunk", "text": w + (" " if i < len(words) - 1 else "")})
            await asyncio.sleep(spd * 0.82)
        yield ev({"event": "expl_end"})
        await asyncio.sleep(0.07)

        # Breakdown
        yield ev({"event": "bk_start"})
        for i, item in enumerate(resp["breakdown"]):
            yield ev({"event": "bk_item", "index": i, "text": item})
            await asyncio.sleep(0.11)
        yield ev({"event": "bk_end"})

        # Comparison table
        if resp.get("comparison_table"):
            yield ev({"event": "table", "data": resp["comparison_table"]})

    yield ev({"event": "done", "ms": result["ms"], "followups": result["followups"]})

# ─────────────────────────────────────────────────────────────────
#  PYDANTIC SCHEMAS
# ─────────────────────────────────────────────────────────────────
class _Register(BaseModel):
    username: str
    email:    str
    password: str

    @field_validator("username")
    @classmethod
    def _v_user(cls, v: str) -> str:
        v = v.strip()
        if len(v) < 3 or len(v) > 30:           raise ValueError("Username must be 3–30 characters")
        if not re.match(r"^[a-zA-Z0-9_-]+$", v): raise ValueError("Letters, numbers, _ or - only")
        return v

    @field_validator("password")
    @classmethod
    def _v_pw(cls, v: str) -> str:
        if len(v) < 6: raise ValueError("Password must be at least 6 characters")
        return v

class _Login(BaseModel):
    username: str
    password: str

class _MsgReq(BaseModel):
    content:         str
    conversation_id: Optional[int] = None

    @field_validator("content")
    @classmethod
    def _v_content(cls, v: str) -> str:
        v = v.strip()
        if not v:        raise ValueError("Message cannot be empty")
        if len(v) > 4000: raise ValueError("Message too long — max 4000 characters")
        # Strip HTML/script tags
        v = re.sub(r"<[^>]+>", "", v)
        v = re.sub(r"javascript:", "", v, flags=re.IGNORECASE)
        v = v.replace("\x00", "")
        return v.strip()

class _ConvUpdate(BaseModel):
    title:  Optional[str]  = None
    pinned: Optional[bool] = None

class _RateReq(BaseModel):
    rating: int   # 1 = 👍  |  -1 = 👎  |  0 = reset

# ─────────────────────────────────────────────────────────────────
#  FRONTEND HTML  (React — embedded)
# ─────────────────────────────────────────────────────────────────
_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<meta name="description" content="Red Dragon AI — Eight minds. One answer. Zero compromise."/>
<title>Red Dragon AI</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Cinzel:wght@400;600;700;900&family=Crimson+Pro:ital,wght@0,300;0,400;0,600;1,300;1,400&family=JetBrains+Mono:wght@300;400;500&display=swap" rel="stylesheet">
<script src="https://unpkg.com/react@18/umd/react.production.min.js"></script>
<script src="https://unpkg.com/react-dom@18/umd/react-dom.production.min.js"></script>
<script src="https://unpkg.com/@babel/standalone/babel.min.js"></script>
<style>
:root{
  --cr:#C41E3A;--cr-d:#8B0000;--cr-m:#A3192F;--cr-f:rgba(196,30,58,.07);
  --gold:#D4AF37;--gold-d:#A8892A;--gold-f:rgba(212,175,55,.1);
  --bg:#F9F8F5;--bg2:#F0EDE6;--bg3:#E6E1D8;--surf:#FFFFFF;
  --sb:#0E0303;--sb2:#1A0707;
  --txt:#1A120A;--txt2:#5A4535;--txt3:#9A8568;--txt4:#C4B49C;
  --bdr:#D5CCBD;--bdr2:#E5DDD0;
  --r:10px;--rl:16px;--rxl:22px;
  --sh:0 2px 16px rgba(0,0,0,.07);--shl:0 8px 40px rgba(0,0,0,.13);
  --sw:268px;--th:56px;
  --t:all .25s cubic-bezier(.4,0,.2,1);--tf:all .14s ease;
  --fd:'Cinzel',Georgia,serif;--fb:'Crimson Pro',Georgia,serif;--fm:'JetBrains Mono',monospace;
}
[data-theme="dark"]{
  --bg:#0E0A08;--bg2:#18110C;--bg3:#221810;--surf:#1A1008;
  --txt:rgba(255,255,255,.88);--txt2:rgba(255,255,255,.6);--txt3:rgba(255,255,255,.38);--txt4:rgba(255,255,255,.22);
  --bdr:rgba(255,255,255,.1);--bdr2:rgba(255,255,255,.07);
}
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
html,body,#root{height:100%;overflow:hidden}
body{font-family:var(--fb);background:var(--bg);color:var(--txt);-webkit-font-smoothing:antialiased;transition:background .3s,color .3s}
::-webkit-scrollbar{width:5px}::-webkit-scrollbar-track{background:transparent}::-webkit-scrollbar-thumb{background:var(--bdr);border-radius:3px}
::selection{background:rgba(212,175,55,.22);color:var(--cr-d)}
button{cursor:pointer;font-family:inherit}input,textarea{font-family:inherit}

@keyframes fadeIn{from{opacity:0}to{opacity:1}}
@keyframes slideUp{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:translateY(0)}}
@keyframes authIn{from{opacity:0;transform:translateY(28px) scale(.97)}to{opacity:1;transform:translateY(0) scale(1)}}
@keyframes float{0%,100%{transform:translateY(0)}50%{transform:translateY(-9px)}}
@keyframes pulse{0%,100%{opacity:.35;transform:scale(.75)}50%{opacity:1;transform:scale(1)}}
@keyframes spin{to{transform:rotate(360deg)}}
@keyframes shimmer{from{background-position:-300px 0}to{background-position:300px 0}}
@keyframes dragonGlow{0%,100%{filter:drop-shadow(0 6px 16px rgba(196,30,58,.45))}50%{filter:drop-shadow(0 8px 26px rgba(196,30,58,.72))}}
@keyframes blink{0%,100%{opacity:1}50%{opacity:0}}
@keyframes popIn{from{opacity:0;transform:scale(.9) translateY(6px)}to{opacity:1;transform:scale(1) translateY(0)}}
@keyframes modalIn{from{opacity:0;transform:scale(.94) translateY(20px)}to{opacity:1;transform:scale(1) translateY(0)}}

/* ── BABY DRAGON INTRO ─────────────────────────────────── */
.intro{position:fixed;inset:0;z-index:9999;display:flex;flex-direction:column;align-items:center;justify-content:center;background:radial-gradient(ellipse at 50% 60%,#1A0505 0%,#080101 100%);overflow:hidden;transition:opacity .8s ease,transform .8s ease}
.intro.exit{opacity:0;transform:scale(1.06);pointer-events:none}
.stars{position:absolute;inset:0;overflow:hidden}
.star{position:absolute;border-radius:50%;background:#fff;animation:twinkle var(--d,2s) ease-in-out infinite alternate}
@keyframes twinkle{from{opacity:.1;transform:scale(.8)}to{opacity:.9;transform:scale(1.2)}}
.egg-wrap{position:relative;margin-bottom:32px}
.egg{width:90px;height:110px;background:radial-gradient(ellipse at 35% 30%,#4a1a1a,#1a0505);border-radius:50% 50% 50% 50% / 60% 60% 40% 40%;position:relative;box-shadow:0 0 40px rgba(196,30,58,.25),inset 0 0 20px rgba(0,0,0,.5);animation:eggWobble 1.2s ease-in-out infinite}
@keyframes eggWobble{0%,100%{transform:rotate(-3deg) scale(1)}50%{transform:rotate(3deg) scale(1.03)}}
.crack{position:absolute;background:linear-gradient(var(--a,90deg),var(--cr),transparent);border-radius:2px;opacity:0;transform-origin:top center}
.crack1{width:2px;height:28px;top:20px;left:38px;--a:170deg;animation:crackAppear .3s 1.8s forwards}
.crack2{width:2px;height:22px;top:28px;left:50px;--a:200deg;animation:crackAppear .3s 2.1s forwards}
.crack3{width:2px;height:18px;top:35px;left:30px;--a:140deg;animation:crackAppear .3s 2.3s forwards}
.crack4{width:2px;height:32px;top:15px;left:44px;--a:180deg;animation:crackAppear .3s 2.5s forwards}
@keyframes crackAppear{from{opacity:0;transform:scaleY(0)}to{opacity:1;transform:scaleY(1)}}
.shell-piece{position:absolute;width:18px;height:22px;background:linear-gradient(135deg,#3a1010,#1a0505);border-radius:4px;opacity:0}
.shell-piece:nth-child(1){top:10px;left:10px;animation:fly1 .5s 3.0s cubic-bezier(.2,-.6,.8,1.6) forwards}
.shell-piece:nth-child(2){top:8px;right:12px;animation:fly2 .5s 3.0s cubic-bezier(.2,-.6,.8,1.6) forwards}
.shell-piece:nth-child(3){bottom:14px;left:8px;animation:fly3 .5s 3.1s cubic-bezier(.2,-.6,.8,1.6) forwards}
.shell-piece:nth-child(4){bottom:10px;right:10px;animation:fly4 .5s 3.1s cubic-bezier(.2,-.6,.8,1.6) forwards}
@keyframes fly1{to{opacity:0;transform:translate(-35px,-50px) rotate(-60deg)}}
@keyframes fly2{to{opacity:0;transform:translate(35px,-45px) rotate(70deg)}}
@keyframes fly3{to{opacity:0;transform:translate(-30px,40px) rotate(-80deg)}}
@keyframes fly4{to{opacity:0;transform:translate(30px,38px) rotate(90deg)}}
.baby{position:absolute;top:-10px;left:50%;transform:translateX(-50%) translateY(30px);opacity:0;font-size:56px;animation:babyEmerge .6s 3.2s cubic-bezier(.2,-.3,.5,1.5) forwards;filter:drop-shadow(0 4px 16px rgba(196,30,58,.7))}
@keyframes babyEmerge{0%{opacity:0;transform:translateX(-50%) translateY(30px) scale(.4)}60%{opacity:1;transform:translateX(-50%) translateY(-15px) scale(1.15)}100%{opacity:1;transform:translateX(-50%) translateY(-10px) scale(1)}}
.baby-bounce{animation:babyBounce .5s 3.9s ease-in-out infinite alternate}
@keyframes babyBounce{from{transform:translateX(-50%) translateY(-10px)}to{transform:translateX(-50%) translateY(-18px)}}
.egg-glow{position:absolute;bottom:-12px;left:50%;transform:translateX(-50%);width:70px;height:14px;background:radial-gradient(ellipse,rgba(196,30,58,.4),transparent);border-radius:50%;animation:glowPulse 1.2s ease-in-out infinite}
@keyframes glowPulse{0%,100%{opacity:.4;transform:translateX(-50%) scaleX(.8)}50%{opacity:1;transform:translateX(-50%) scaleX(1.2)}}
.fire{position:absolute;top:-30px;left:50%;transform:translateX(-50%);opacity:0;font-size:28px;animation:fireBreath .4s 4.0s ease-out forwards}
@keyframes fireBreath{0%{opacity:0;transform:translateX(-50%) translateY(10px) scale(.5)}50%{opacity:1;transform:translateX(-50%) translateY(-20px) scale(1.3)}100%{opacity:0;transform:translateX(-50%) translateY(-40px) scale(.8)}}
.intro-lines{text-align:center;margin-top:16px}
.intro-name{font-family:var(--fd);font-size:26px;font-weight:900;color:var(--gold);letter-spacing:.18em;opacity:0;animation:textReveal .7s 3.8s ease forwards;text-shadow:0 2px 20px rgba(212,175,55,.5)}
@keyframes textReveal{from{opacity:0;letter-spacing:.5em}to{opacity:1;letter-spacing:.18em}}
.intro-sub{font-family:var(--fb);font-size:14px;color:rgba(255,255,255,.35);margin-top:6px;font-style:italic;opacity:0;animation:fadeIn .6s 4.3s ease forwards}
.intro-bar-wrap{margin-top:28px;width:200px;height:3px;background:rgba(255,255,255,.08);border-radius:2px;overflow:hidden;opacity:0;animation:fadeIn .4s 4.0s ease forwards}
.intro-bar{height:100%;background:linear-gradient(90deg,var(--cr),var(--gold));border-radius:2px;animation:loadBar 1.5s 4.1s cubic-bezier(.4,0,.2,1) forwards;width:0}
@keyframes loadBar{to{width:100%}}
.intro-by{font-family:var(--fm);font-size:10px;color:rgba(255,255,255,.2);margin-top:12px;letter-spacing:.08em;opacity:0;animation:fadeIn .5s 4.4s ease forwards}

/* ── AUTH ──────────────────────────────────────────────── */
.aw{height:100vh;display:flex;align-items:center;justify-content:center;background:linear-gradient(150deg,#080202 0%,#150505 45%,#080202 100%);position:relative;overflow:hidden}
.abg{position:absolute;inset:0;pointer-events:none;background:radial-gradient(ellipse 700px 500px at 22% 55%,rgba(196,30,58,.13) 0%,transparent 70%),radial-gradient(ellipse 500px 380px at 80% 25%,rgba(212,175,55,.07) 0%,transparent 70%)}
.awm{position:absolute;font-size:360px;opacity:.025;color:var(--cr);right:-60px;bottom:-120px;line-height:1;user-select:none;font-family:var(--fd)}
.acard{position:relative;z-index:10;width:440px;background:rgba(255,255,255,.024);border:1px solid rgba(212,175,55,.17);border-radius:var(--rxl);padding:50px 44px;backdrop-filter:blur(28px);box-shadow:0 28px 90px rgba(0,0,0,.55);animation:authIn .55s cubic-bezier(.4,0,.2,1)}
.alogo{text-align:center;margin-bottom:32px}
.adragon{display:block;font-size:58px;margin-bottom:12px;animation:float 3.5s ease-in-out infinite,dragonGlow 3.5s ease-in-out infinite}
.atitle{font-family:var(--fd);font-size:19px;font-weight:700;color:var(--gold);letter-spacing:.15em;text-shadow:0 2px 12px rgba(212,175,55,.35)}
.asub{font-size:12.5px;color:rgba(255,255,255,.27);margin-top:5px;font-style:italic}
.atabs{display:flex;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.07);border-radius:9px;padding:3px;margin-bottom:24px}
.atab{flex:1;padding:10px;background:none;border:none;color:rgba(255,255,255,.34);font-family:var(--fd);font-size:11px;letter-spacing:.12em;border-radius:7px;transition:var(--t)}
.atab.on{background:linear-gradient(135deg,var(--cr),var(--cr-d));color:#fff;box-shadow:0 2px 12px rgba(196,30,58,.42)}
.afield{margin-bottom:15px}
.alabel{display:block;font-family:var(--fd);font-size:9.5px;letter-spacing:.16em;text-transform:uppercase;color:rgba(255,255,255,.29);margin-bottom:7px}
.ainput{width:100%;padding:12px 15px;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.09);border-radius:9px;color:rgba(255,255,255,.9);font-size:16px;outline:none;transition:var(--t)}
.ainput:focus{border-color:var(--gold-d);background:rgba(255,255,255,.065);box-shadow:0 0 0 3px rgba(212,175,55,.1)}
.ainput::placeholder{color:rgba(255,255,255,.18)}
.apww{position:relative}.apwi{padding-right:44px!important}
.apwt{position:absolute;right:12px;top:50%;transform:translateY(-50%);background:none;border:none;color:rgba(255,255,255,.28);font-size:15px;padding:4px;transition:var(--tf)}
.abtn{width:100%;padding:14px;margin-top:6px;background:linear-gradient(135deg,var(--cr) 0%,var(--cr-d) 100%);border:none;border-radius:var(--r);color:#fff;font-family:var(--fd);font-size:12.5px;letter-spacing:.15em;display:flex;align-items:center;justify-content:center;gap:8px;transition:var(--t);box-shadow:0 4px 18px rgba(196,30,58,.36)}
.abtn:hover:not(:disabled){transform:translateY(-1px);box-shadow:0 6px 28px rgba(196,30,58,.52)}
.abtn:disabled{opacity:.55;cursor:not-allowed}
.aerr{margin-top:12px;padding:10px 14px;background:rgba(196,30,58,.14);border:1px solid rgba(196,30,58,.28);border-radius:8px;color:#FF9090;font-size:13.5px;text-align:center}
.afooter{text-align:center;margin-top:20px;font-size:11px;color:rgba(255,255,255,.18);font-family:var(--fm);line-height:1.8}
.afooter a{color:rgba(212,175,55,.5);text-decoration:none;cursor:pointer;transition:var(--tf)}
.afooter a:hover{color:var(--gold-d)}
.afounder{margin-top:5px;color:rgba(255,255,255,.12);font-style:italic;font-family:var(--fb);font-size:12px}

/* ── SHELL ─────────────────────────────────────────────── */
.shell{display:flex;height:100vh;overflow:hidden;background:var(--bg)}

/* ── SIDEBAR ───────────────────────────────────────────── */
.sb{width:var(--sw);min-width:var(--sw);height:100vh;background:var(--sb);border-right:1px solid rgba(212,175,55,.09);display:flex;flex-direction:column;transition:width .3s cubic-bezier(.4,0,.2,1),min-width .3s,opacity .2s;z-index:20;overflow:hidden}
.sb.closed{width:0;min-width:0;opacity:0;pointer-events:none}
.sbh{display:flex;align-items:center;gap:7px;padding:16px 13px 13px;border-bottom:1px solid rgba(255,255,255,.05);flex-shrink:0}
.sbbrand{flex:1;display:flex;align-items:center;gap:9px;overflow:hidden}
.sbname{font-family:var(--fd);font-size:12px;font-weight:700;color:var(--gold);letter-spacing:.1em;white-space:nowrap}
.sbbtn{width:28px;height:28px;display:flex;align-items:center;justify-content:center;background:none;border:1px solid rgba(212,175,55,.17);border-radius:7px;color:var(--gold-d);transition:var(--tf);flex-shrink:0;font-size:16px}
.sbbtn:hover{background:rgba(212,175,55,.1);color:var(--gold)}
.sbclose{border-color:rgba(255,255,255,.07);color:rgba(255,255,255,.22)}
.sbsec{padding:11px 10px 4px;font-family:var(--fd);font-size:9px;letter-spacing:.18em;text-transform:uppercase;color:rgba(255,255,255,.18)}
.sblist{flex:1;overflow-y:auto;padding:4px 5px}
.sbdiv{height:1px;background:rgba(255,255,255,.05);margin:7px 10px}
.cv{padding:8px 10px;border-radius:8px;cursor:pointer;transition:var(--tf);border:1px solid transparent;position:relative;min-height:46px;display:flex;flex-direction:column;gap:2px}
.cv:hover{background:rgba(255,255,255,.05)}.cv:hover .cva{opacity:1}
.cv.on{background:rgba(196,30,58,.17)!important;border-color:rgba(196,30,58,.22)}
.cvt{font-size:13px;color:rgba(255,255,255,.68);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;padding-right:56px;line-height:1.4}
.cv.on .cvt{color:rgba(255,255,255,.95)}
.cvm{font-size:10px;color:rgba(255,255,255,.2);font-family:var(--fm)}
.cva{position:absolute;right:7px;top:50%;transform:translateY(-50%);display:flex;gap:2px;opacity:0;transition:var(--tf);background:rgba(10,3,3,.82);border-radius:6px;padding:3px;backdrop-filter:blur(6px)}
.cvab{width:22px;height:22px;display:flex;align-items:center;justify-content:center;background:none;border:none;color:rgba(255,255,255,.32);border-radius:4px;transition:var(--tf);font-size:12px}
.cvab:hover{background:rgba(255,255,255,.08);color:rgba(255,255,255,.7)}
.cvab.del:hover{background:rgba(196,30,58,.2);color:rgba(255,100,100,.8)}
.cvedit{width:100%;background:rgba(255,255,255,.07);border:1px solid var(--gold-d);border-radius:5px;color:rgba(255,255,255,.88);font-size:13px;padding:4px 8px;outline:none}
.sbempty{padding:36px 16px;text-align:center;color:rgba(255,255,255,.18);font-size:13px;font-style:italic;display:flex;flex-direction:column;align-items:center;gap:5px}
.sbfoot{padding:12px;border-top:1px solid rgba(255,255,255,.05);flex-shrink:0}
.sbuser{display:flex;align-items:center;gap:9px}
.sbav{width:30px;height:30px;border-radius:50%;background:linear-gradient(135deg,var(--cr),var(--cr-d));display:flex;align-items:center;justify-content:center;font-family:var(--fd);font-size:12px;font-weight:700;color:#fff;flex-shrink:0}
.sbun{flex:1;font-size:13px;color:rgba(255,255,255,.48);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.sbact{background:none;border:none;color:rgba(255,255,255,.2);font-size:14px;padding:5px;border-radius:6px;transition:var(--tf);display:flex}
.sbact:hover{color:rgba(212,175,55,.7);background:var(--gold-f)}

/* ── MAIN ──────────────────────────────────────────────── */
.main{flex:1;display:flex;flex-direction:column;min-width:0;overflow:hidden;background:var(--bg)}
.tb{height:var(--th);min-height:var(--th);display:flex;align-items:center;gap:12px;padding:0 18px;background:var(--surf);border-bottom:1px solid var(--bdr);box-shadow:var(--sh);z-index:10;flex-shrink:0;transition:background .3s}
.tbt{width:34px;height:34px;display:flex;align-items:center;justify-content:center;background:none;border:1px solid var(--bdr);border-radius:8px;color:var(--txt3);font-size:16px;transition:var(--tf);flex-shrink:0}
.tbt:hover{background:var(--bg2);border-color:var(--gold-d);color:var(--cr)}
.tbtitle{flex:1;font-family:var(--fd);font-size:13px;font-weight:700;color:var(--txt2);letter-spacing:.05em;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
.tbr{display:flex;align-items:center;gap:7px;flex-shrink:0}
.badge{display:flex;align-items:center;gap:5px;padding:4px 10px;border:1px solid;border-radius:20px;font-family:var(--fm);font-size:10px;letter-spacing:.05em;white-space:nowrap}
.thbadge{display:flex;align-items:center;gap:5px;padding:4px 10px;border:1px solid rgba(212,175,55,.2);border-radius:20px;font-family:var(--fm);font-size:10px;color:var(--gold-d);background:var(--gold-f)}
.spin-i{animation:spin 1s linear infinite;display:inline-block}
.tmbtn{width:34px;height:34px;display:flex;align-items:center;justify-content:center;background:none;border:1px solid var(--bdr);border-radius:8px;color:var(--txt3);font-size:16px;transition:var(--tf)}
.tmbtn:hover{background:var(--bg2);border-color:var(--gold-d)}

/* ── CHAT AREA ─────────────────────────────────────────── */
.ca{flex:1;overflow-y:auto;padding:24px 0 8px;display:flex;flex-direction:column}
.ci{max-width:790px;width:100%;margin:0 auto;padding:0 22px;display:flex;flex-direction:column;gap:26px}
.wl{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:48px 28px;text-align:center;animation:fadeIn .5s ease}
.wdr{display:block;font-size:78px;margin-bottom:20px;animation:float 3.5s ease-in-out infinite,dragonGlow 3.5s ease-in-out infinite}
.wt{font-family:var(--fd);font-size:30px;font-weight:900;color:var(--cr-d);letter-spacing:.06em;margin-bottom:8px}
.ws{font-size:17px;color:var(--txt2);font-style:italic;margin-bottom:40px}
.wft{display:flex;flex-wrap:wrap;gap:10px;justify-content:center;max-width:620px}
.wfc{padding:10px 17px;background:var(--surf);border:1px solid var(--bdr);border-radius:22px;font-size:14px;color:var(--txt2);transition:var(--t)}
.wfc:hover{border-color:var(--gold-d);background:var(--bg2);color:var(--txt);transform:translateY(-2px);box-shadow:var(--sh)}

/* ── MESSAGES ──────────────────────────────────────────── */
.msg{display:flex;gap:13px;animation:slideUp .35s ease}
.mav{width:34px;height:34px;border-radius:50%;display:flex;align-items:center;justify-content:center;flex-shrink:0;margin-top:2px;font-size:15px}
.mav.u{background:linear-gradient(135deg,var(--cr),var(--cr-d));font-family:var(--fd);color:#fff;font-size:13px;font-weight:700}
.mav.a{background:linear-gradient(135deg,#120606,#220A0A);border:1px solid rgba(212,175,55,.2)}
.mbody{flex:1;min-width:0}
.mmeta{display:flex;align-items:center;gap:8px;margin-bottom:7px}
.mname{font-family:var(--fd);font-size:11px;font-weight:700;letter-spacing:.1em}
.mname.u{color:var(--cr)}.mname.a{color:var(--gold-d)}
.mbtag{font-family:var(--fm);font-size:9.5px;background:var(--bg3);color:var(--txt3);padding:2px 8px;border-radius:10px;letter-spacing:.04em}
.ubub{display:inline-block;background:var(--bg2);border:1px solid var(--bdr);border-radius:var(--rl) var(--rl) var(--r) var(--rl);padding:12px 17px;font-size:16px;line-height:1.65;color:var(--txt);max-width:100%;white-space:pre-wrap;word-break:break-word}

/* ── RESPONSE CARD ─────────────────────────────────────── */
.rc{background:var(--surf);border:1px solid var(--bdr);border-radius:var(--rl);overflow:hidden;box-shadow:var(--sh);transition:background .3s,border-color .3s}
.rc:hover{box-shadow:var(--shl)}
.rc.blk{background:linear-gradient(135deg,rgba(139,0,0,.05),rgba(139,0,0,.01));border-color:rgba(139,0,0,.15)}
.rsec{padding:15px 20px;border-bottom:1px solid var(--bg3)}
.rsec:last-of-type{border-bottom:none}
.rsl{display:flex;align-items:center;gap:7px;margin-bottom:8px;font-family:var(--fd);font-size:9px;letter-spacing:.17em;text-transform:uppercase;color:var(--txt3)}
.dot{width:6px;height:6px;border-radius:50%;flex-shrink:0}
.qa{font-size:17px;font-weight:600;color:var(--cr-d);line-height:1.55;font-family:var(--fb)}
.blk .qa{color:var(--cr)}
.expl{font-size:15.5px;color:var(--txt);line-height:1.75;font-family:var(--fb)}
.bklist{list-style:none;display:flex;flex-direction:column;gap:9px}
.bki{display:flex;gap:11px;align-items:flex-start;font-size:15px;color:var(--txt);line-height:1.6}
.bkn{width:22px;height:22px;min-width:22px;background:linear-gradient(135deg,var(--cr),var(--cr-d));color:#fff;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:10px;font-family:var(--fm);margin-top:2px}
.sc{display:inline-block;width:2px;height:1em;background:var(--cr);margin-left:2px;vertical-align:text-bottom;animation:blink .8s step-end infinite}
.twrap{overflow-x:auto;border-radius:6px}
.ct{width:100%;border-collapse:collapse;font-size:13.5px}
.ct th{padding:9px 14px;background:linear-gradient(135deg,var(--cr-d),var(--cr-m));color:#fff;text-align:left;font-family:var(--fd);font-size:9.5px;letter-spacing:.08em;white-space:nowrap}
.ct th:first-child{background:var(--sb);color:var(--gold);border-right:2px solid rgba(212,175,55,.14)}
.ct td{padding:9px 14px;border-bottom:1px solid var(--bg3);color:var(--txt);line-height:1.5;vertical-align:top}
.ct .asp{font-family:var(--fd);font-size:9.5px;letter-spacing:.06em;color:var(--txt2);font-weight:600;background:var(--bg);border-right:2px solid var(--bg3);white-space:nowrap}
.ct tr:nth-child(even) td:not(.asp){background:var(--bg)}.ct tr:last-child td{border-bottom:none}
.rfoot{display:flex;align-items:center;gap:6px;padding:7px 14px;background:var(--bg);border-top:1px solid var(--bg3);flex-wrap:wrap}
.rmeta{font-family:var(--fm);font-size:10px;color:var(--txt4);padding:2px 7px;background:var(--bg2);border:1px solid var(--bdr2);border-radius:8px}
.cpybtn{font-family:var(--fm);font-size:10px;color:var(--txt3);padding:2px 7px;background:none;border:1px solid var(--bdr2);border-radius:8px;transition:var(--tf);cursor:pointer;margin-left:auto}
.cpybtn:hover{background:var(--bg2);color:var(--cr);border-color:var(--cr)}
.ratebtn{font-size:15px;padding:2px 5px;background:none;border:1px solid transparent;border-radius:7px;transition:var(--tf)}
.ratebtn:hover{background:var(--bg2);border-color:var(--bdr)}
.ratebtn.aup{background:rgba(34,197,94,.1);border-color:rgba(34,197,94,.3)}
.ratebtn.adn{background:rgba(196,30,58,.1);border-color:rgba(196,30,58,.25)}
.fups{margin-top:12px;display:flex;flex-direction:column;gap:7px;animation:popIn .35s ease}
.fup-lb{font-family:var(--fd);font-size:9px;letter-spacing:.14em;color:var(--txt3);text-transform:uppercase;margin-bottom:2px}
.fup-chips{display:flex;flex-wrap:wrap;gap:7px}
.fup{padding:7px 14px;background:var(--surf);border:1px solid var(--bdr);border-radius:16px;font-size:13.5px;color:var(--txt2);transition:var(--t);font-family:var(--fb)}
.fup:hover{border-color:var(--cr);background:var(--cr-f);color:var(--cr-d);transform:translateY(-1px);box-shadow:var(--sh)}
.lddots{display:flex;gap:5px;padding:6px 0}
.lddots span{width:7px;height:7px;background:var(--cr);border-radius:50%;animation:pulse 1.3s ease-in-out infinite}
.lddots span:nth-child(2){animation-delay:.2s}.lddots span:nth-child(3){animation-delay:.4s}
.skel{height:17px;background:linear-gradient(90deg,var(--bg2) 25%,var(--bg3) 50%,var(--bg2) 75%);background-size:400px 100%;animation:shimmer 1.4s infinite;border-radius:6px;margin:10px 24px}

/* ── INPUT ─────────────────────────────────────────────── */
.inpa{border-top:1px solid var(--bdr);background:var(--surf);padding:12px 18px 16px;flex-shrink:0;transition:background .3s}
.inpi{max-width:790px;margin:0 auto}
.inpb{display:flex;align-items:flex-end;gap:10px;background:var(--bg2);border:1.5px solid var(--bdr);border-radius:var(--rl);padding:9px 11px 9px 17px;transition:var(--t)}
.inpb:focus-within{border-color:var(--gold-d);box-shadow:0 0 0 3px rgba(212,175,55,.1),var(--sh)}
.inpta{flex:1;background:none;border:none;outline:none;font-size:16px;color:var(--txt);resize:none;line-height:1.55;min-height:26px;max-height:200px;overflow-y:auto;padding:2px 0}
.inpta::placeholder{color:var(--txt4)}
.inpact{display:flex;align-items:center;gap:7px;flex-shrink:0;padding-bottom:2px}
.cc{font-family:var(--fm);font-size:10px;color:var(--txt3)}.co{color:var(--cr)!important;font-weight:600}
.voicebtn{width:34px;height:34px;border-radius:9px;border:1px solid var(--bdr);background:var(--bg2);color:var(--txt3);font-size:16px;display:flex;align-items:center;justify-content:center;transition:var(--tf)}
.voicebtn:hover{border-color:var(--cr);color:var(--cr);background:var(--cr-f)}
.voicebtn.listening{border-color:var(--cr);background:var(--cr);color:#fff;animation:pulse 1s ease-in-out infinite}
.sndbtn{width:38px;height:38px;border-radius:var(--r);background:linear-gradient(135deg,var(--cr),var(--cr-d));border:none;color:#fff;display:flex;align-items:center;justify-content:center;transition:var(--t);box-shadow:0 2px 10px rgba(196,30,58,.3);font-size:16px}
.sndbtn:hover:not(:disabled){transform:scale(1.07);box-shadow:0 4px 18px rgba(196,30,58,.52)}
.sndbtn:disabled{opacity:.4;cursor:not-allowed;transform:none}
.sndspin{width:15px;height:15px;border:2px solid rgba(255,255,255,.3);border-top-color:#fff;border-radius:50%;animation:spin .8s linear infinite}
.hint{text-align:center;font-family:var(--fm);font-size:10px;color:var(--txt4);margin-top:8px;letter-spacing:.03em}
.hint kbd{font-family:var(--fm);background:var(--bg3);border:1px solid var(--bdr);border-radius:4px;padding:1px 5px;font-size:9px;color:var(--txt3)}
.hgold{color:var(--gold-d)}
.toast{position:fixed;bottom:82px;left:50%;transform:translateX(-50%);background:var(--sb);color:rgba(255,255,255,.82);padding:9px 20px;border-radius:20px;border:1px solid rgba(212,175,55,.2);font-family:var(--fm);font-size:12.5px;z-index:1000;animation:slideUp .3s ease;white-space:nowrap;box-shadow:0 8px 32px rgba(0,0,0,.4)}
.app-footer{text-align:center;padding:6px 0 4px;font-family:var(--fm);font-size:10px;color:var(--txt4);flex-shrink:0}
.app-footer a{color:var(--txt4);text-decoration:none;cursor:pointer;transition:var(--tf)}
.app-footer a:hover{color:var(--gold-d)}
.app-footer span{color:var(--cr);opacity:.6}

/* ── PRIVACY MODAL ─────────────────────────────────────── */
.modal-overlay{position:fixed;inset:0;background:rgba(0,0,0,.72);z-index:100;display:flex;align-items:center;justify-content:center;padding:20px;backdrop-filter:blur(8px)}
.pp-modal{background:var(--surf);border-radius:var(--rxl);width:100%;max-width:700px;max-height:88vh;overflow-y:auto;animation:modalIn .4s cubic-bezier(.4,0,.2,1);border:1px solid var(--bdr);box-shadow:var(--shl)}
.pp-head{background:linear-gradient(135deg,var(--sb),var(--sb2));padding:30px 38px 22px;position:relative;text-align:center}
.pp-close{position:absolute;top:14px;right:14px;background:rgba(255,255,255,.08);border:none;color:rgba(255,255,255,.5);font-size:18px;width:32px;height:32px;border-radius:50%;display:flex;align-items:center;justify-content:center;transition:var(--tf)}
.pp-close:hover{background:rgba(255,255,255,.14);color:#fff}
.pp-title{font-family:var(--fd);font-size:20px;font-weight:700;color:var(--gold);letter-spacing:.1em;margin-bottom:4px}
.pp-sub{font-size:13px;color:rgba(255,255,255,.35);font-style:italic}
.pp-body{padding:30px 38px 34px}
.pp-sec{margin-bottom:26px}
.pp-sec h3{font-family:var(--fd);font-size:12px;letter-spacing:.1em;color:var(--cr-d);margin-bottom:9px;padding-bottom:6px;border-bottom:1px solid var(--bg3)}
.pp-sec p,.pp-sec li{font-size:15px;color:var(--txt2);line-height:1.75;margin-bottom:6px}
.pp-sec ul{padding-left:18px}
.pp-founder{margin-top:28px;padding:18px 22px;background:linear-gradient(135deg,var(--cr-f),var(--gold-f));border:1px solid rgba(196,30,58,.15);border-radius:var(--rl);text-align:center}
.pp-fname{font-family:var(--fd);font-size:15px;font-weight:700;color:var(--cr-d);letter-spacing:.08em;margin-bottom:2px}
.pp-frole{font-size:13px;color:var(--txt3);font-style:italic}
.pp-date{font-family:var(--fm);font-size:11px;color:var(--txt4);text-align:center;margin-top:18px}

@media(max-width:640px){:root{--sw:240px}.ci{padding:0 14px;gap:20px}.inpa{padding:10px 12px 14px}.wt{font-size:22px}.acard{width:calc(100vw - 28px);padding:36px 26px}}
</style>
</head>
<body>
<div id="root"></div>
<script type="text/babel">
const {useState,useEffect,useRef,useCallback} = React;
const TK='rdai_v1_tok', UK='rdai_v1_usr', THK='rdai_v1_theme';
const gTok=()=>localStorage.getItem(TK);
const gUsr=()=>{try{return JSON.parse(localStorage.getItem(UK)||'null')}catch{return null}};
const clrAuth=()=>{localStorage.removeItem(TK);localStorage.removeItem(UK)};

async function api(method,path,body,tok){
  const r=await fetch(path,{method,headers:{'Content-Type':'application/json',...(tok?{Authorization:'Bearer '+tok}:{})},body:body?JSON.stringify(body):undefined});
  const d=await r.json(); if(!r.ok) throw new Error(d.detail||'Request failed'); return d;
}
const BC={RESEARCH:'#4070B8',THINKER:'#7050A8',ANALYST:'#287850',CREATOR:'#A86020',PERFORMANCE:'#2878A0',DEFENDER:'#8B0000',ERROR:'#C41E3A'};

/* ── BABY DRAGON INTRO ───────────────────────── */
function BabyDragonIntro({onDone}){
  const [phase,setPhase]=useState(0);
  useEffect(()=>{
    const ts=[
      setTimeout(()=>setPhase(1),1400),
      setTimeout(()=>setPhase(2),3000),
      setTimeout(()=>setPhase(3),5200),
      setTimeout(()=>onDone(),5900),
    ];
    return()=>ts.forEach(clearTimeout);
  },[]);
  const stars=Array.from({length:60},(_,i)=>({id:i,x:Math.random()*100,y:Math.random()*100,size:Math.random()*2.5+.5,d:1.5+Math.random()*2,dl:Math.random()*3}));
  const particles=Array.from({length:16},(_,i)=>{const a=(i/16)*Math.PI*2;return{id:i,px:Math.cos(a)*70+'px',py:Math.sin(a)*70+'px',bg:i%3===0?'#D4AF37':i%3===1?'#C41E3A':'#FF8060'};});
  return(
    <div className={`intro${phase===3?' exit':''}`}>
      <div className="stars">{stars.map(s=><div key={s.id} className="star" style={{left:s.x+'%',top:s.y+'%',width:s.size+'px',height:s.size+'px','--d':s.d+'s',animationDelay:s.dl+'s',opacity:.3+Math.random()*.4}}/>)}</div>
      <div className="egg-wrap">
        <div className="egg-glow"/>
        <div style={{position:'absolute',inset:0}}>{[1,2,3,4].map(i=><div key={i} className="shell-piece"/>)}</div>
        {particles.map(p=><div key={p.id} className="particle" style={{position:'absolute',left:'50%',top:'40%',width:'6px',height:'6px',borderRadius:'50%','--px':p.px,'--py':p.py,'--pd':'.5s','--pd2':'3.0s',background:p.bg,opacity:0,animation:'particleFly .5s 3.0s ease-out forwards'}}/>)}
        <div className="egg" style={{opacity:phase>=2?0:1,transition:'opacity .3s .1s'}}>
          <div className="crack crack1"/><div className="crack crack2"/><div className="crack crack3"/><div className="crack crack4"/>
        </div>
        {phase>=2&&<div className="fire">🔥</div>}
        {phase>=2&&<div className="baby baby-bounce">🐲</div>}
      </div>
      <div className="intro-lines">
        <div className="intro-name">RED DRAGON AI</div>
        <div className="intro-sub">Eight minds. One answer. Zero compromise.</div>
        <div className="intro-bar-wrap"><div className="intro-bar"/></div>
        <div className="intro-by">by Kartik Bali</div>
      </div>
    </div>
  );
}
// inject particle keyframe
const pStyle=document.createElement('style');
pStyle.textContent='@keyframes particleFly{0%{opacity:1;transform:translate(0,0) scale(1)}100%{opacity:0;transform:translate(var(--px),var(--py)) scale(0)}}';
document.head.appendChild(pStyle);

/* ── PRIVACY POLICY ──────────────────────────── */
function Privacy({onClose}){
  return(
    <div className="modal-overlay" onClick={e=>{if(e.target===e.currentTarget)onClose()}}>
      <div className="pp-modal">
        <div className="pp-head">
          <button className="pp-close" onClick={onClose}>✕</button>
          <div className="pp-title">PRIVACY POLICY</div>
          <div className="pp-sub">Red Dragon AI V1 — Effective 2025</div>
        </div>
        <div className="pp-body">
          <div className="pp-sec"><h3>1. OVERVIEW</h3><p>Red Dragon AI is an AI-powered assistant platform founded and operated by <strong>Kartik Bali</strong>. This Privacy Policy explains what information we collect, how we use it, and your rights.</p></div>
          <div className="pp-sec"><h3>2. INFORMATION WE COLLECT</h3><ul>
            <li><strong>Account data:</strong> Username and email address provided at registration.</li>
            <li><strong>Conversation data:</strong> Messages and AI responses, stored to provide chat history.</li>
            <li><strong>Usage data:</strong> Message counts and session timestamps.</li>
          </ul></div>
          <div className="pp-sec"><h3>3. HOW WE USE YOUR DATA</h3><ul>
            <li>To provide, operate, and improve the Red Dragon AI service.</li>
            <li>To maintain your conversation history across sessions.</li>
            <li>We do <strong>not</strong> sell your data to third parties. Ever.</li>
          </ul></div>
          <div className="pp-sec"><h3>4. DATA SECURITY</h3><p>Passwords are hashed using bcrypt (12 rounds) and never stored in plain text. All API tokens expire after 24 hours. Your data is stored locally in a secured database file.</p></div>
          <div className="pp-sec"><h3>5. YOUR RIGHTS</h3><ul>
            <li>Access: Request a copy of your stored data at any time.</li>
            <li>Deletion: Request deletion of your account and all data.</li>
            <li>Export: Download your conversations using the built-in Export feature.</li>
          </ul></div>
          <div className="pp-sec"><h3>6. AI CONTENT POLICY</h3><p>All queries pass through the Defender brain before processing. Red Dragon AI does not engage with requests involving illegal activity, violence, exploitation, or harm. Your conversation content is not used to train any external AI models.</p></div>
          <div className="pp-sec"><h3>7. CONTACT</h3><p>For privacy-related questions or data requests, contact the founder through the platform's official support channel.</p></div>
          <div className="pp-founder"><div className="pp-fname">🐉 Kartik Bali</div><div className="pp-frole">Founder & Owner — Red Dragon AI</div></div>
          <div className="pp-date">Last updated: January 2025 · Red Dragon AI V1</div>
        </div>
      </div>
    </div>
  );
}

/* ── VOICE HOOK ──────────────────────────────── */
function useVoice(onResult){
  const [listening,setListening]=useState(false); const recRef=useRef(null);
  const supported=!!(window.SpeechRecognition||window.webkitSpeechRecognition);
  const toggle=useCallback(()=>{
    if(!supported) return;
    if(listening){recRef.current?.stop();return}
    const SR=window.SpeechRecognition||window.webkitSpeechRecognition; const rec=new SR();
    rec.lang='en-IN'; rec.interimResults=false;
    rec.onstart=()=>setListening(true); rec.onend=()=>setListening(false);
    rec.onresult=e=>onResult(e.results[0][0].transcript); rec.onerror=()=>setListening(false);
    recRef.current=rec; rec.start();
  },[listening,onResult,supported]);
  return{listening,toggle,supported};
}

/* ── AUTH PAGE ───────────────────────────────── */
function AuthPage({onLogin,onPrivacy}){
  const [tab,setTab]=useState('login'); const [f,setF]=useState({username:'',email:'',password:''});
  const [showPw,setShowPw]=useState(false); const [loading,setLoading]=useState(false); const [err,setErr]=useState('');
  const submit=async e=>{
    e.preventDefault(); setErr(''); setLoading(true);
    try{
      const body=tab==='login'?{username:f.username,password:f.password}:{username:f.username,email:f.email,password:f.password};
      const d=await api('POST',`/api/auth/${tab}`,body);
      localStorage.setItem(TK,d.access_token); localStorage.setItem(UK,JSON.stringify({id:d.user_id,username:d.username}));
      onLogin(d.access_token,d.username);
    }catch(e){setErr(e.message)}finally{setLoading(false)};
  };
  const ch=k=>e=>setF(p=>({...p,[k]:e.target.value}));
  return(
    <div className="aw"><div className="abg"/><div className="awm">🐉</div>
      <div className="acard">
        <div className="alogo"><span className="adragon">🐉</span><h1 className="atitle">RED DRAGON AI</h1><p className="asub">Eight minds. One answer. Zero compromise.</p></div>
        <div className="atabs">{['login','register'].map(t=><button key={t} className={`atab${tab===t?' on':''}`} onClick={()=>{setTab(t);setErr('')}}>{t==='login'?'LOGIN':'REGISTER'}</button>)}</div>
        <form onSubmit={submit} noValidate>
          <div className="afield"><label className="alabel">Username</label><input className="ainput" type="text" placeholder="dragonmaster" value={f.username} onChange={ch('username')} required minLength={3}/></div>
          {tab==='register'&&<div className="afield"><label className="alabel">Email</label><input className="ainput" type="email" placeholder="you@dragon.ai" value={f.email} onChange={ch('email')} required/></div>}
          <div className="afield"><label className="alabel">Password</label>
            <div className="apww"><input className="ainput apwi" type={showPw?'text':'password'} placeholder={tab==='register'?'Min 6 characters':'••••••••'} value={f.password} onChange={ch('password')} required minLength={6}/>
              <button type="button" className="apwt" onClick={()=>setShowPw(v=>!v)}>{showPw?'🙈':'👁'}</button></div></div>
          <button type="submit" className="abtn" disabled={loading||!f.username||!f.password||(tab==='register'&&!f.email)}>
            {loading?<span className="sndspin"/>:<>🔥 {tab==='login'?'ENTER THE LAIR':'JOIN THE LAIR'}</>}
          </button>
        </form>
        {err&&<div className="aerr">{err}</div>}
        <div className="afooter"><a onClick={onPrivacy}>Privacy Policy</a> · © 2025 Red Dragon AI<div className="afounder">Founded by Kartik Bali</div></div>
      </div>
    </div>
  );
}

/* ── RESPONSE CARD ───────────────────────────── */
function RCard({data,msgId,tok,onFollowup}){
  const {brain,response,defender_passed,ms,followups,streaming}=data; const blk=!defender_passed;
  const [rating,setRating]=useState(0); const [copied,setCopied]=useState('');
  const SC={qa:'#C41E3A',ex:'#A8892A',bk:'#2A7A4A',tb:'#2A4A8A'};
  const doRate=async r=>{const nr=rating===r?0:r;setRating(nr);if(msgId&&tok)try{await api('POST',`/api/chat/messages/${msgId}/rate`,{rating:nr},tok)}catch{}};
  const copy=async(text,key)=>{try{await navigator.clipboard.writeText(text);setCopied(key);setTimeout(()=>setCopied(''),2000)}catch{}};
  const full=[response.quick_answer,response.explanation,...(response.breakdown||[])].join('\n\n');
  return(
    <div className={`rc${blk?' blk':''}`}>
      <div className="rsec"><div className="rsl"><span className="dot" style={{background:SC.qa}}/>Quick Answer<button className="cpybtn" onClick={()=>copy(response.quick_answer,'qa')}>{copied==='qa'?'✓':'Copy'}</button></div>
        <p className="qa">{response.quick_answer}{streaming&&!response.explanation&&<span className="sc"/>}</p></div>
      {!blk&&<>
        {response.explanation&&<div className="rsec"><div className="rsl"><span className="dot" style={{background:SC.ex}}/>Explanation</div>
          <p className="expl">{response.explanation}{streaming&&response.explanation&&!(response.breakdown?.length)&&<span className="sc"/>}</p></div>}
        {response.breakdown?.length>0&&<div className="rsec"><div className="rsl"><span className="dot" style={{background:SC.bk}}/>Breakdown</div>
          <ol className="bklist">{response.breakdown.map((item,i)=><li key={i} className="bki"><span className="bkn">{i+1}</span><span>{item}{streaming&&i===response.breakdown.length-1&&!response.comparison_table&&<span className="sc"/>}</span></li>)}</ol></div>}
        {response.comparison_table?.length>0&&(()=>{const keys=Object.keys(response.comparison_table[0]);const[asp,...cols]=keys;return(
          <div className="rsec"><div className="rsl"><span className="dot" style={{background:SC.tb}}/>Comparison</div>
            <div className="twrap"><table className="ct"><thead><tr><th>Aspect</th>{cols.map(c=><th key={c}>{c}</th>)}</tr></thead>
              <tbody>{response.comparison_table.map((row,i)=><tr key={i}><td className="asp">{row[asp]}</td>{cols.map(c=><td key={c}>{row[c]}</td>)}</tr>)}</tbody>
            </table></div></div>);})()}
      </>}
      <div className="rfoot">
        <span className="rmeta">{brain}</span>{ms>0&&<span className="rmeta">{ms}ms</span>}
        {!streaming&&!blk&&<><button className={`ratebtn${rating===1?' aup':''}`} onClick={()=>doRate(1)}>👍</button><button className={`ratebtn${rating===-1?' adn':''}`} onClick={()=>doRate(-1)}>👎</button></>}
        {!streaming&&<button className="cpybtn" onClick={()=>copy(full,'all')}>{copied==='all'?'✓ Copied':'Copy all'}</button>}
      </div>
      {!streaming&&!blk&&followups?.length>0&&<div className="rsec"><div className="fups"><div className="fup-lb">💡 Ask next</div><div className="fup-chips">{followups.map((f,i)=><button key={i} className="fup" onClick={()=>onFollowup(f)}>{f}</button>)}</div></div></div>}
    </div>
  );
}

/* ── SIDEBAR ─────────────────────────────────── */
function Sidebar({open,onClose,convs,activeId,onSelect,onNew,onDelete,onPin,username,onLogout,onRename,onExport}){
  const [editing,setEditing]=useState(null); const [ev,setEv]=useState('');
  const pinned=convs.filter(c=>c.pinned), recent=convs.filter(c=>!c.pinned);
  const startEdit=(e,c)=>{e.stopPropagation();setEditing(c.id);setEv(c.title)};
  const saveEdit=id=>{if(ev.trim())onRename(id,ev.trim());setEditing(null)};
  const Item=({c})=>(
    <div className={`cv${activeId===c.id?' on':''}`} onClick={()=>onSelect(c.id)} role="button" tabIndex={0}>
      {editing===c.id?<input className="cvedit" value={ev} autoFocus onChange={e=>setEv(e.target.value)} onClick={e=>e.stopPropagation()} onBlur={()=>saveEdit(c.id)} onKeyDown={e=>{if(e.key==='Enter')saveEdit(c.id);if(e.key==='Escape')setEditing(null)}}/>
      :<><div className="cvt">{c.title}</div><div className="cvm">{new Date(c.updated_at).toLocaleDateString()}</div>
        <div className="cva">
          <button className="cvab" onClick={e=>{e.stopPropagation();onPin(c.id,!c.pinned)}}>{c.pinned?'📌':'📍'}</button>
          <button className="cvab" onClick={e=>startEdit(e,c)}>✏️</button>
          <button className="cvab" onClick={e=>{e.stopPropagation();onExport(c.id)}}>⬇️</button>
          <button className="cvab del" onClick={e=>{e.stopPropagation();onDelete(c.id)}}>🗑</button>
        </div></>}
    </div>
  );
  return(
    <aside className={`sb${open?'':' closed'}`}>
      <div className="sbh"><div className="sbbrand"><span style={{fontSize:20}}>🐉</span><span className="sbname">RED DRAGON</span></div>
        <button className="sbbtn" onClick={onNew}>＋</button><button className="sbbtn sbclose" onClick={onClose}>◀</button></div>
      <div className="sblist">
        {pinned.length>0&&<><div className="sbsec">📌 Pinned</div>{pinned.map(c=><Item key={c.id} c={c}/>)}{recent.length>0&&<div className="sbdiv"/>}</>}
        {recent.length>0&&<><div className="sbsec">Recent</div>{recent.map(c=><Item key={c.id} c={c}/>)}</>}
        {convs.length===0&&<div className="sbempty"><span style={{fontSize:26,opacity:.2}}>💬</span><span>No conversations yet</span><span>Press ＋ to start</span></div>}
      </div>
      <div className="sbfoot"><div className="sbuser">
        <div className="sbav">{username?.charAt(0).toUpperCase()}</div>
        <span className="sbun">{username}</span>
        <button className="sbact" onClick={onLogout} title="Logout">⏻</button>
      </div></div>
    </aside>
  );
}

/* ── MESSAGE ─────────────────────────────────── */
function Msg({m,username,tok,onFollowup}){
  const isU=m.role==='user'; let data=null;
  if(!isU&&m.content!=='__loading__'&&!m.streaming){try{data=JSON.parse(m.content)}catch{}}
  if(m.loading) return(<div className="msg"><div className="mav a">🐉</div><div className="mbody"><div className="mmeta"><span className="mname a">RED DRAGON</span></div><div className="lddots"><span/><span/><span/></div></div></div>);
  if(m.streaming&&m.streamData) data={...m.streamData,streaming:true};
  return(
    <div className="msg" style={{opacity:m.optimistic?.6:1}}>
      <div className={`mav ${isU?'u':'a'}`}>{isU?username.charAt(0).toUpperCase():'🐉'}</div>
      <div className="mbody">
        <div className="mmeta"><span className={`mname ${isU?'u':'a'}`}>{isU?username.toUpperCase():'RED DRAGON'}</span>{m.brain&&!isU&&<span className="mbtag">{m.brain}</span>}</div>
        {isU?<div className="ubub">{m.content}</div>:data?<RCard data={data} msgId={m.id} tok={tok} onFollowup={onFollowup}/>:<div className="ubub">{m.content}</div>}
      </div>
    </div>
  );
}

/* ── MAIN APP ────────────────────────────────── */
const PROMPTS=['Explain machine learning in simple terms','Python vs JavaScript — compare them','How does the internet actually work?','Write a short story about a lone astronaut','Analyze pros and cons of remote work','Kya hai artificial intelligence, samjhao'];

function App(){
  const [introShown,setIntroShown]=useState(!sessionStorage.getItem('rdai_v1_intro'));
  const [theme,setTheme]=useState(()=>localStorage.getItem(THK)||'light');
  useEffect(()=>{document.documentElement.setAttribute('data-theme',theme);localStorage.setItem(THK,theme)},[theme]);
  const [tok,setTok]=useState(gTok()||''); const [username,setUname]=useState(gUsr()?.username||'');
  const [sbOpen,setSbOpen]=useState(true); const [convs,setConvs]=useState([]); const [activeId,setActiveId]=useState(null);
  const [msgs,setMsgs]=useState([]); const [input,setInput]=useState('');
  const [sending,setSending]=useState(false); const [loadMsgs,setLoadMsgs]=useState(false);
  const [lastBrain,setLastBrain]=useState(null); const [toast,setToast]=useState(''); const [showPrivacy,setShowPrivacy]=useState(false);
  const bottomRef=useRef(null); const taRef=useRef(null); const MAX=4000;

  const showToast=(m,ms=2200)=>{setToast(m);setTimeout(()=>setToast(''),ms)};
  const onDone=()=>{sessionStorage.setItem('rdai_v1_intro','1');setIntroShown(false)};
  const onLogin=(t,u)=>{setTok(t);setUname(u)};
  const onLogout=()=>{clrAuth();setTok('');setUname('');setConvs([]);setMsgs([]);setActiveId(null)};

  useEffect(()=>{if(tok)loadConvs()},[tok]);
  const loadConvs=async()=>{try{const d=await api('GET','/api/chat/conversations',null,tok);setConvs(d)}catch{}};
  const selConv=async id=>{
    setActiveId(id);setLoadMsgs(true);setMsgs([]);
    try{const d=await api('GET',`/api/chat/conversations/${id}/messages`,null,tok);setMsgs(d.map(r=>({...r,brain:r.brain||null})));
      const last=[...d].reverse().find(r=>r.role==='assistant');
      if(last){try{setLastBrain(JSON.parse(last.content).brain)}catch{}}
    }catch{}finally{setLoadMsgs(false)};
  };
  const newConv=()=>{setActiveId(null);setMsgs([]);setLastBrain(null)};
  useEffect(()=>{bottomRef.current?.scrollIntoView({behavior:'smooth'})},[msgs]);
  useEffect(()=>{const h=e=>{setInput(e.detail);taRef.current?.focus()};window.addEventListener('rdai:chip',h);return()=>window.removeEventListener('rdai:chip',h)},[]);
  useEffect(()=>{const el=taRef.current;if(!el)return;el.style.height='auto';el.style.height=Math.min(el.scrollHeight,200)+'px'},[input]);

  const sendStreaming=async(content,convId)=>{
    const sid='s'+Date.now();
    const empty={brain:'...',language:'english',type:'loading',defender_passed:true,ms:0,followups:[],response:{quick_answer:'',explanation:'',breakdown:[],comparison_table:null}};
    setMsgs(p=>[...p,{id:sid,role:'assistant',content:'__streaming__',brain:null,streaming:true,streamData:empty}]);
    try{
      const resp=await fetch('/api/chat/stream',{method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer '+tok},body:JSON.stringify({content,conversation_id:convId||null})});
      if(!resp.ok){const e=await resp.json();throw new Error(e.detail||'Failed');}
      const reader=resp.body.getReader(); const dec=new TextDecoder(); let buf='';
      let cur={...empty}; let finalConvId=convId; let finalMid=sid;
      while(true){
        const{done,value}=await reader.read(); if(done)break;
        buf+=dec.decode(value,{stream:true}); const lines=buf.split('\n'); buf=lines.pop()||'';
        for(const line of lines){
          if(!line.startsWith('data:')) continue; const raw=line.slice(5).trim(); if(!raw) continue;
          try{const ev=JSON.parse(raw);
            if(ev.event==='meta') cur={...cur,brain:ev.brain,language:ev.language,defender_passed:ev.defender_passed};
            else if(ev.event==='qa_chunk') cur={...cur,response:{...cur.response,quick_answer:cur.response.quick_answer+ev.text}};
            else if(ev.event==='expl_chunk') cur={...cur,response:{...cur.response,explanation:cur.response.explanation+ev.text}};
            else if(ev.event==='bk_item'){const bk=[...cur.response.breakdown];bk[ev.index]=ev.text;cur={...cur,response:{...cur.response,breakdown:bk}};}
            else if(ev.event==='table') cur={...cur,response:{...cur.response,comparison_table:ev.data}};
            else if(ev.event==='done'){cur={...cur,ms:ev.ms,followups:ev.followups};}
            else if(ev.event==='saved'){finalConvId=ev.conversation_id;finalMid=ev.message_id;}
            setMsgs(p=>p.map(m=>m.id===sid?{...m,brain:cur.brain,streamData:{...cur}}:m));
          }catch{}
        }
      }
      const fc=JSON.stringify({...cur,streaming:false});
      setMsgs(p=>p.map(m=>m.id===sid?{...m,id:finalMid,content:fc,brain:cur.brain,streaming:false,streamData:null}:m));
      setLastBrain(cur.brain); if(!activeId)setActiveId(finalConvId); loadConvs();
    }catch(e){
      setMsgs(p=>p.filter(m=>m.id!==sid));
      showToast('⚠ Connection error — is reddragon_v1.py running?',3500);
    }
  };

  const send=async()=>{
    const content=input.trim(); if(!content||sending) return;
    setInput(''); setSending(true);
    setMsgs(p=>[...p,{id:Date.now(),role:'user',content,brain:null,optimistic:true}]);
    try{await sendStreaming(content,activeId||null)}finally{setSending(false)};
  };
  const onFollowup=q=>{setInput(q);taRef.current?.focus()};
  const keyDown=e=>{if(e.key==='Enter'&&!e.shiftKey){e.preventDefault();send()}};
  const delConv=async id=>{try{await api('DELETE',`/api/chat/conversations/${id}`,null,tok);setConvs(p=>p.filter(c=>c.id!==id));if(activeId===id)newConv();showToast('🗑 Deleted')}catch{}};
  const pinConv=async(id,pinned)=>{try{await api('PATCH',`/api/chat/conversations/${id}`,{pinned},tok);loadConvs()}catch{}};
  const renConv=async(id,title)=>{try{await api('PATCH',`/api/chat/conversations/${id}`,{title},tok);loadConvs()}catch{}};
  const expConv=id=>window.open(`/api/chat/conversations/${id}/export`,'_blank');
  const{listening,toggle:toggleVoice,supported:voiceOk}=useVoice(t=>setInput(p=>p?p+' '+t:t));
  const charsLeft=MAX-input.length; const overLimit=charsLeft<0; const nearLimit=charsLeft<200;
  const bColor=lastBrain&&(BC[lastBrain]||'#888');
  const activeConv=convs.find(c=>c.id===activeId);

  if(introShown) return <BabyDragonIntro onDone={onDone}/>;
  if(!tok) return <>{<AuthPage onLogin={onLogin} onPrivacy={()=>setShowPrivacy(true)}/>}{showPrivacy&&<div className="modal-overlay" onClick={()=>setShowPrivacy(false)}><Privacy onClose={()=>setShowPrivacy(false)}/></div>}</>;

  return(
    <div className="shell">
      <Sidebar open={sbOpen} onClose={()=>setSbOpen(false)} convs={convs} activeId={activeId}
        onSelect={selConv} onNew={newConv} onDelete={delConv} onPin={pinConv}
        onRename={renConv} onExport={expConv} username={username} onLogout={onLogout}/>
      <div className="main">
        <div className="tb">
          {!sbOpen&&<button className="tbt" onClick={()=>setSbOpen(true)}>☰</button>}
          <span className="tbtitle">{activeConv?activeConv.title:'Red Dragon AI'}</span>
          <div className="tbr">
            {sending&&<span className="thbadge"><span className="spin-i">⚙</span> Thinking…</span>}
            {lastBrain&&!sending&&<span className="badge" style={{borderColor:`${bColor}44`,color:bColor}}>⚡ {lastBrain}</span>}
            <button className="tmbtn" onClick={()=>setTheme(t=>t==='dark'?'light':'dark')}>{theme==='dark'?'☀️':'🌙'}</button>
          </div>
        </div>
        <div className="ca">
          {msgs.length===0&&!loadMsgs?(
            <div className="wl">
              <span className="wdr">🐉</span>
              <h2 className="wt">RED DRAGON AI</h2>
              <p className="ws">What shall the eight minds answer today?</p>
              <div className="wft">{PROMPTS.map(p=><button key={p} className="wfc" onClick={()=>window.dispatchEvent(new CustomEvent('rdai:chip',{detail:p}))}>{p}</button>)}</div>
            </div>
          ):loadMsgs?(
            <div><div className="skel" style={{width:'70%'}}/><div className="skel" style={{width:'90%'}}/><div className="skel" style={{width:'55%'}}/></div>
          ):(
            <div className="ci">{msgs.map(m=><Msg key={m.id} m={m} username={username} tok={tok} onFollowup={onFollowup}/>)}<div ref={bottomRef}/></div>
          )}
        </div>
        <div className="inpa"><div className="inpi">
          <div className="inpb">
            <textarea ref={taRef} className="inpta" rows={1} placeholder="Ask the Dragon anything… (Shift+Enter for new line)"
              value={input} onChange={e=>setInput(e.target.value)} onKeyDown={keyDown} disabled={sending} maxLength={MAX+50}/>
            <div className="inpact">
              {nearLimit&&<span className={`cc${overLimit?' co':''}`}>{charsLeft}</span>}
              {voiceOk&&<button className={`voicebtn${listening?' listening':''}`} onClick={toggleVoice} title={listening?'Stop':'Voice'}>{listening?'🔴':'🎤'}</button>}
              <button className="sndbtn" onClick={send} disabled={sending||!input.trim()||overLimit}>{sending?<span className="sndspin"/>:'🐉'}</button>
            </div>
          </div>
          <p className="hint"><kbd>Enter</kbd> send · <kbd>Shift+Enter</kbd> new line · <span className="hgold">AUTO brain active</span></p>
        </div></div>
        <div className="app-footer">
          <a onClick={()=>setShowPrivacy(true)}>Privacy Policy</a> · © 2025 Red Dragon AI · <span>Founded by Kartik Bali</span>
        </div>
      </div>
      {showPrivacy&&<div className="modal-overlay" onClick={()=>setShowPrivacy(false)}><Privacy onClose={()=>setShowPrivacy(false)}/></div>}
      {toast&&<div className="toast">{toast}</div>}
    </div>
  );
}
ReactDOM.createRoot(document.getElementById('root')).render(<App/>);
</script>
</body>
</html>"""

# ─────────────────────────────────────────────────────────────────
#  FASTAPI APP
# ─────────────────────────────────────────────────────────────────
@asynccontextmanager
async def _lifespan(app):
    _init_db()
    print("━" * 52)
    print("  🐉 RED DRAGON AI  —  V1")
    print("  Founder: Kartik Bali")
    print(f"  → http://localhost:{PORT}")
    print("  8 brains · streaming · voice · dark mode")
    print("━" * 52)
    yield

app = FastAPI(title="Red Dragon AI V1", version="1.0.0",
              lifespan=_lifespan, docs_url="/api/docs")

app.add_middleware(CORSMiddleware, allow_origins=["*"],
                   allow_methods=["*"], allow_headers=["*"],
                   allow_credentials=True)

# ── Serve frontend ────────────────────────────────────────────────
@app.get("/", include_in_schema=False)
def _index():
    return HTMLResponse(content=_HTML)

@app.get("/health")
def _health():
    return {"status": "healthy", "dragon": "awake 🐉", "version": "1.0.0"}

# ── AUTH ──────────────────────────────────────────────────────────
@app.post("/api/auth/register", status_code=201)
def _register(body: _Register):
    con = _db()
    if con.execute("SELECT id FROM users WHERE username=? OR email=?",
                   (body.username, body.email)).fetchone():
        raise HTTPException(400, "Username or email already taken")
    con.execute("INSERT INTO users(username,email,password_hash) VALUES(?,?,?)",
                (body.username, body.email, _hash(body.password)))
    con.commit()
    uid = con.execute("SELECT id FROM users WHERE username=?", (body.username,)).fetchone()["id"]
    con.close()
    return {"access_token": _make_token(uid, body.username),
            "username": body.username, "user_id": uid}

@app.post("/api/auth/login")
def _login(body: _Login):
    con = _db()
    u = con.execute("SELECT * FROM users WHERE username=?", (body.username,)).fetchone()
    con.close()
    if not u or not _verify(body.password, u["password_hash"]):
        raise HTTPException(401, "Invalid username or password")
    return {"access_token": _make_token(u["id"], u["username"]),
            "username": u["username"], "user_id": u["id"]}

@app.get("/api/auth/me")
def _me(user=Depends(_current_user)):
    con = _db()
    u = con.execute("SELECT id,username,email,created_at,total_msgs FROM users WHERE id=?",
                    (int(user["sub"]),)).fetchone()
    con.close()
    if not u: raise HTTPException(404, "User not found")
    return dict(u)

# ── CONVERSATIONS ─────────────────────────────────────────────────
@app.get("/api/chat/conversations")
def _list_convs(user=Depends(_current_user)):
    con = _db()
    rows = con.execute(
        "SELECT * FROM conversations WHERE user_id=? ORDER BY pinned DESC,updated_at DESC LIMIT 100",
        (int(user["sub"]),)).fetchall()
    con.close()
    return [dict(r) for r in rows]

@app.post("/api/chat/conversations", status_code=201)
def _new_conv(user=Depends(_current_user)):
    con = _db(); cur = con.cursor()
    cur.execute("INSERT INTO conversations(user_id,title) VALUES(?,?)", (int(user["sub"]), "New Chat"))
    con.commit()
    row = con.execute("SELECT * FROM conversations WHERE id=?", (cur.lastrowid,)).fetchone()
    con.close()
    return dict(row)

@app.patch("/api/chat/conversations/{cid}")
def _update_conv(cid: int, body: _ConvUpdate, user=Depends(_current_user)):
    con = _db()
    if not con.execute("SELECT id FROM conversations WHERE id=? AND user_id=?",
                       (cid, int(user["sub"]))).fetchone():
        raise HTTPException(404, "Not found")
    if body.title  is not None: con.execute("UPDATE conversations SET title=? WHERE id=?",  (body.title[:80], cid))
    if body.pinned is not None: con.execute("UPDATE conversations SET pinned=? WHERE id=?", (int(body.pinned), cid))
    con.commit(); con.close()
    return {"ok": True}

@app.delete("/api/chat/conversations/{cid}", status_code=204)
def _del_conv(cid: int, user=Depends(_current_user)):
    con = _db()
    if not con.execute("SELECT id FROM conversations WHERE id=? AND user_id=?",
                       (cid, int(user["sub"]))).fetchone():
        raise HTTPException(404, "Not found")
    con.execute("DELETE FROM messages WHERE conv_id=?", (cid,))
    con.execute("DELETE FROM conversations WHERE id=?", (cid,))
    con.commit(); con.close()

@app.get("/api/chat/conversations/{cid}/messages")
def _get_msgs(cid: int, user=Depends(_current_user)):
    con = _db()
    if not con.execute("SELECT id FROM conversations WHERE id=? AND user_id=?",
                       (cid, int(user["sub"]))).fetchone():
        raise HTTPException(404, "Not found")
    rows = con.execute("SELECT * FROM messages WHERE conv_id=? ORDER BY created_at ASC", (cid,)).fetchall()
    con.close()
    return [dict(r) for r in rows]

@app.get("/api/chat/conversations/{cid}/export")
def _export_conv(cid: int, user=Depends(_current_user)):
    con = _db()
    conv = con.execute("SELECT * FROM conversations WHERE id=? AND user_id=?",
                       (cid, int(user["sub"]))).fetchone()
    if not conv: raise HTTPException(404, "Not found")
    rows = con.execute("SELECT * FROM messages WHERE conv_id=? ORDER BY created_at ASC", (cid,)).fetchall()
    con.close()
    lines = ["🐉 RED DRAGON AI — Chat Export", f"Title: {conv['title']}", f"Date: {conv['created_at']}", "=" * 56, ""]
    for r in rows:
        role = "You" if r["role"] == "user" else "Red Dragon AI"
        lines.append(f"[{role}]")
        if r["role"] == "user":
            lines.append(r["content"])
        else:
            try:
                d = json.loads(r["content"]); resp = d["response"]
                lines.append(f"Quick Answer: {resp['quick_answer']}")
                lines.append(f"Explanation:  {resp['explanation']}")
                lines.append("Breakdown:")
                for i, b in enumerate(resp["breakdown"], 1): lines.append(f"  {i}. {b}")
            except: lines.append(r["content"])
        lines.append("")
    return StreamingResponse(iter(["\n".join(lines)]), media_type="text/plain",
        headers={"Content-Disposition": f'attachment; filename="rdai-chat-{cid}.txt"'})

# ── SEND MESSAGE ──────────────────────────────────────────────────
@app.post("/api/chat/message")
def _send_msg(body: _MsgReq, user=Depends(_current_user)):
    uid = int(user["sub"])
    con = _db(); cur = con.cursor()
    if body.conversation_id:
        c = con.execute("SELECT id,title FROM conversations WHERE id=? AND user_id=?",
                        (body.conversation_id, uid)).fetchone()
        if not c: raise HTTPException(404, "Conversation not found")
        cid, ctitle = c["id"], c["title"]
    else:
        title = body.content[:55] + ("…" if len(body.content) > 55 else "")
        cur.execute("INSERT INTO conversations(user_id,title) VALUES(?,?)", (uid, title))
        con.commit(); cid = cur.lastrowid; ctitle = title
    cur.execute("INSERT INTO messages(conv_id,role,content) VALUES(?,?,?)", (cid, "user", body.content))
    result = _process(body.content)
    cur.execute("INSERT INTO messages(conv_id,role,content,brain,lang,ms) VALUES(?,?,?,?,?,?)",
                (cid, "assistant", json.dumps(result), result["brain"], result["language"], result["ms"]))
    nt = body.content[:55] if ctitle == "New Chat" else ctitle
    con.execute("UPDATE conversations SET updated_at=datetime('now'),msg_count=msg_count+2,title=? WHERE id=?", (nt, cid))
    con.execute("UPDATE users SET total_msgs=total_msgs+1 WHERE id=?", (uid,))
    con.commit(); mid = cur.lastrowid; con.close()
    return {"conversation_id": cid, "message_id": mid, **result}

# ── STREAM MESSAGE (SSE) ──────────────────────────────────────────
@app.post("/api/chat/stream")
async def _stream_msg(body: _MsgReq, user=Depends(_current_user)):
    uid = int(user["sub"])
    con = _db(); cur = con.cursor()
    if body.conversation_id:
        c = con.execute("SELECT id,title FROM conversations WHERE id=? AND user_id=?",
                        (body.conversation_id, uid)).fetchone()
        if not c: raise HTTPException(404, "Conversation not found")
        cid, ctitle = c["id"], c["title"]
    else:
        title = body.content[:55] + ("…" if len(body.content) > 55 else "")
        cur.execute("INSERT INTO conversations(user_id,title) VALUES(?,?)", (uid, title))
        con.commit(); cid = cur.lastrowid; ctitle = title
    cur.execute("INSERT INTO messages(conv_id,role,content) VALUES(?,?,?)", (cid, "user", body.content))
    con.commit()
    result = _process(body.content)

    async def _gen():
        async for chunk in _stream(result, STREAM_SPEED):
            yield chunk
        # Persist after stream ends
        c2 = _db(); c2cur = c2.cursor()
        c2cur.execute("INSERT INTO messages(conv_id,role,content,brain,lang,ms) VALUES(?,?,?,?,?,?)",
                      (cid, "assistant", json.dumps(result), result["brain"], result["language"], result["ms"]))
        nt = body.content[:55] if ctitle == "New Chat" else ctitle
        c2.execute("UPDATE conversations SET updated_at=datetime('now'),msg_count=msg_count+2,title=? WHERE id=?", (nt, cid))
        c2.execute("UPDATE users SET total_msgs=total_msgs+1 WHERE id=?", (uid,))
        c2.commit()
        mid = c2cur.lastrowid; c2.close()
        import json as _json
        yield f"data: {_json.dumps({'event':'saved','conversation_id':cid,'message_id':mid})}\n\n"

    con.close()
    return StreamingResponse(_gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

# ── RATE MESSAGE ──────────────────────────────────────────────────
@app.post("/api/chat/messages/{mid}/rate")
def _rate(mid: int, body: _RateReq, user=Depends(_current_user)):
    con = _db()
    row = con.execute(
        "SELECT m.id FROM messages m JOIN conversations c ON m.conv_id=c.id "
        "WHERE m.id=? AND c.user_id=? AND m.role='assistant'",
        (mid, int(user["sub"]))).fetchone()
    if not row: raise HTTPException(404, "Message not found")
    con.execute("UPDATE messages SET rating=? WHERE id=?", (body.rating, mid))
    con.commit(); con.close()
    return {"ok": True}

# ─────────────────────────────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import uvicorn

    if SECRET_KEY == "red-dragon-v1-change-before-deploy-2025" or len(SECRET_KEY) < 24:
        print("⚠  Weak SECRET_KEY detected. Generate one:")
        print('   python3 -c "import secrets; print(secrets.token_hex(48))"')
        print()

    uvicorn.run("__main__:app", host="0.0.0.0", port=PORT,
                reload=False, log_level="warning",
                server_header=False, date_header=False)
