"""
TG Auto Control — v2.0 (Single Campaign Model)
One campaign. Set once. START → runs forever → STOP.
Auto-syncs groups. Sends to ALL groups every X minutes.
"""
import os, asyncio, logging, secrets, hashlib, hmac, base64, time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional, List, Dict
from collections import defaultdict

from fastapi import FastAPI, Depends, HTTPException, Request, Response, WebSocket, WebSocketDisconnect, Cookie
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy import (Column, Integer, String, Text, Boolean, DateTime,
                        ForeignKey, select, func, and_, desc, text as sa_text)
from sqlalchemy.orm import declarative_base
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from passlib.context import CryptContext
from cryptography.fernet import Fernet

try:
    from telethon import TelegramClient, events, Button
    from telethon.sessions import StringSession
    from telethon.errors import FloodWaitError, SessionPasswordNeededError
    TELETHON_OK = True
except ImportError:
    TELETHON_OK = False

logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(name)s: %(message)s')
log = logging.getLogger("tgac")

API_ID = int(os.getenv("TELEGRAM_API_ID", "0") or "0")
API_HASH = os.getenv("TELEGRAM_API_HASH", "")
BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "HR1904")
ADMIN_TG_IDS = [int(x) for x in os.getenv("ADMIN_TELEGRAM_IDS", "").split(",") if x.strip()]
SESSION_SECRET = os.getenv("SESSION_SECRET", "tgac-" + secrets.token_hex(24))
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite+aiosqlite:///./tgac.db")
HOST = os.getenv("HOST", "0.0.0.0")
PORT = int(os.getenv("PORT", "8000"))
MIN_INTERVAL = 30              # minimum seconds between sends
AUTO_SYNC_INTERVAL = int(os.getenv("AUTO_SYNC_INTERVAL", "300"))
APP_START = datetime.utcnow()
ACCOUNT_TAG = "@iRelatable"

# ─── Crypto ───────────────────────────────────────────────────────────
pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")
_key = base64.urlsafe_b64encode(hashlib.sha256(SESSION_SECRET.encode()).digest())
FERNET = Fernet(_key)

def enc(s: str) -> str:
    if not s: return ""
    try: return FERNET.encrypt(s.encode()).decode()
    except Exception: return s

def dec(s: str) -> str:
    if not s: return ""
    try: return FERNET.decrypt(s.encode()).decode()
    except Exception: return s

def with_tag(name: str) -> str:
    name = (name or '').strip()[:100]
    if not name: return name
    if name.endswith(ACCOUNT_TAG): return name
    return f"{name} {ACCOUNT_TAG}"

# ─── Models ───────────────────────────────────────────────────────────
Base = declarative_base()

class AdminUser(Base):
    __tablename__ = "admin_users"
    id = Column(Integer, primary_key=True)
    username = Column(String(64), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(32), default="admin")
    created_at = Column(DateTime, default=datetime.utcnow)

class TelegramAccount(Base):
    __tablename__ = "telegram_accounts"
    id = Column(Integer, primary_key=True)
    name = Column(String(128), nullable=False)
    phone = Column(String(32))
    session_string = Column(Text)
    api_id = Column(Integer)
    api_hash = Column(Text)
    is_active = Column(Boolean, default=False)
    is_authorized = Column(Boolean, default=False)
    connected_at = Column(DateTime)
    last_error = Column(Text)

class TelegramGroup(Base):
    __tablename__ = "telegram_groups"
    id = Column(Integer, primary_key=True)
    account_id = Column(Integer, ForeignKey("telegram_accounts.id"))
    group_id = Column(String(64), nullable=False)
    title = Column(String(255))
    username = Column(String(128))
    can_post = Column(Boolean, default=False)
    is_active = Column(Boolean, default=True)
    last_activity = Column(DateTime)
    created_at = Column(DateTime, default=datetime.utcnow)

class Campaign(Base):
    """Single campaign. Always id=1."""
    __tablename__ = "campaign"
    id = Column(Integer, primary_key=True)
    account_id = Column(Integer, ForeignKey("telegram_accounts.id"), nullable=True)
    message_text = Column(Text, default="")
    interval_seconds = Column(Integer, default=120)     # 2 minutes default
    status = Column(String(32), default="stopped")      # running / stopped
    next_send_at = Column(DateTime, nullable=True)
    last_send_at = Column(DateTime, nullable=True)
    started_at = Column(DateTime, nullable=True)
    total_sent = Column(Integer, default=0)
    total_failed = Column(Integer, default=0)
    last_error = Column(Text, nullable=True)

class MessageDeliveryLog(Base):
    __tablename__ = "message_delivery_logs"
    id = Column(Integer, primary_key=True)
    account_id = Column(Integer, nullable=True)
    group_id = Column(Integer, nullable=True)
    group_title = Column(String(255))
    message_preview = Column(Text)
    result = Column(String(32))
    error = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)

engine = create_async_engine(DATABASE_URL, echo=False, future=True)
AsyncSessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

async def get_db():
    async with AsyncSessionLocal() as s:
        yield s

async def init_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with AsyncSessionLocal() as db:
        res = await db.execute(select(AdminUser).where(AdminUser.username == ADMIN_USERNAME))
        if not res.scalar_one_or_none():
            db.add(AdminUser(username=ADMIN_USERNAME, password_hash=pwd_ctx.hash(ADMIN_PASSWORD)))
            await db.commit()
            log.info(f"Admin user '{ADMIN_USERNAME}' created")
        # ensure campaign row exists
        camp = await db.get(Campaign, 1)
        if not camp:
            db.add(Campaign(id=1, status="stopped", interval_seconds=120))
            await db.commit()
            log.info("Campaign row (id=1) created")

# ─── Auth ─────────────────────────────────────────────────────────────
def sign_token(username: str) -> str:
    payload = f"{username}:{int(time.time())}"
    sig = hmac.new(SESSION_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(f"{payload}:{sig}".encode()).decode()

def verify_token(token: str) -> Optional[str]:
    try:
        dec_tok = base64.urlsafe_b64decode(token.encode()).decode()
        parts = dec_tok.split(":")
        if len(parts) != 3: return None
        username, ts, sig = parts
        expected = hmac.new(SESSION_SECRET.encode(), f"{username}:{ts}".encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected): return None
        if time.time() - int(ts) > 7 * 24 * 3600: return None
        return username
    except Exception:
        return None

async def get_current_user(request: Request,
                            session_token: Optional[str] = Cookie(None),
                            db: AsyncSession = Depends(get_db)) -> AdminUser:
    if not session_token: raise HTTPException(401, "Not authenticated")
    username = verify_token(session_token)
    if not username: raise HTTPException(401, "Invalid session")
    res = await db.execute(select(AdminUser).where(AdminUser.username == username))
    user = res.scalar_one_or_none()
    if not user: raise HTTPException(401, "User not found")
    return user

login_attempts: Dict[str, List[float]] = defaultdict(list)

def rate_ok(ip: str) -> bool:
    now = time.time()
    attempts = [t for t in login_attempts[ip] if now - t < 300]
    login_attempts[ip] = attempts
    if len(attempts) >= 10: return False
    attempts.append(now)
    return True

# ─── Telegram Manager ─────────────────────────────────────────────────
class TelegramManager:
    def __init__(self):
        self.clients: Dict[int, "TelegramClient"] = {}

    async def connect_account(self, account_id: int) -> bool:
        if not TELETHON_OK: return False
        async with AsyncSessionLocal() as db:
            acc = await db.get(TelegramAccount, account_id)
            if not acc: return False
            try:
                if account_id in self.clients and self.clients[account_id].is_connected():
                    return True
                session = dec(acc.session_string)
                api_hash = dec(acc.api_hash)
                if not (session and acc.api_id and api_hash):
                    acc.last_error = "Missing session/API credentials"
                    acc.is_active = False; await db.commit(); return False
                client = TelegramClient(StringSession(session), acc.api_id, api_hash)
                await client.connect()
                if await client.is_user_authorized():
                    self.clients[account_id] = client
                    acc.is_active = True; acc.is_authorized = True
                    acc.connected_at = datetime.utcnow(); acc.last_error = None
                    await db.commit()
                    log.info(f"Account connected: {acc.name}")
                    return True
                else:
                    await client.disconnect()
                    acc.is_active = False; acc.is_authorized = False
                    acc.last_error = "Session not authorized"
                    await db.commit(); return False
            except Exception as e:
                log.exception(f"connect_account({account_id}) failed")
                acc.last_error = str(e)[:500]; acc.is_active = False
                await db.commit(); return False

    async def disconnect(self, account_id: int):
        client = self.clients.pop(account_id, None)
        if client:
            try: await client.disconnect()
            except Exception: pass

    async def send(self, account_id: int, group_id: str, text: str):
        client = self.clients.get(account_id)
        if not client: raise RuntimeError("Account not connected")
        target = int(group_id) if str(group_id).lstrip('-').isdigit() else group_id
        entity = await client.get_entity(target)
        await client.send_message(entity, text)

    async def dialogs(self, account_id: int) -> List[dict]:
        client = self.clients.get(account_id)
        if not client: return []
        out = []
        try:
            async for d in client.iter_dialogs():
                if d.is_group or d.is_channel:
                    e = d.entity
                    can_post = True
                    if getattr(e, 'broadcast', False):
                        can_post = bool(getattr(e, 'admin_rights', None))
                    out.append({"group_id": str(d.id), "title": d.name or "Unknown",
                                "username": getattr(e, 'username', None), "can_post": can_post})
        except Exception as e:
            log.error(f"iter_dialogs error: {e}")
        return out

tg_manager = TelegramManager()

# ─── WS Manager ───────────────────────────────────────────────────────
class WSManager:
    def __init__(self): self.conns: List[WebSocket] = []
    async def connect(self, ws: WebSocket):
        await ws.accept(); self.conns.append(ws)
    def disconnect(self, ws: WebSocket):
        if ws in self.conns: self.conns.remove(ws)
    async def broadcast(self, msg: dict):
        dead = []
        for ws in self.conns:
            try: await ws.send_json(msg)
            except Exception: dead.append(ws)
        for ws in dead: self.disconnect(ws)

ws_manager = WSManager()

# ─── Scheduler (campaign runner) ──────────────────────────────────────
class Scheduler:
    def __init__(self):
        self.task: Optional[asyncio.Task] = None
        self.running = False
        self.last_sync_at: Optional[datetime] = None
        self._sending = False    # lock: prevents overlapping ticks

    def start(self):
        if not self.task:
            self.running = True
            self.task = asyncio.create_task(self._loop())
            log.info(f"Scheduler started (auto-sync={AUTO_SYNC_INTERVAL}s)")

    async def stop(self):
        self.running = False
        if self.task:
            self.task.cancel()
            try: await self.task
            except asyncio.CancelledError: pass
            self.task = None

    async def _loop(self):
        while self.running:
            try:
                await self._tick_campaign()
                await self._maybe_auto_sync()
            except Exception:
                log.exception("Scheduler tick error")
            await asyncio.sleep(3)

    # ── Auto-sync groups ─────────────────────────────────────────
    async def _maybe_auto_sync(self):
        now = datetime.utcnow()
        if self.last_sync_at and (now - self.last_sync_at).total_seconds() < AUTO_SYNC_INTERVAL:
            return
        self.last_sync_at = now
        await self._auto_sync_groups()

    async def _auto_sync_groups(self):
        async with AsyncSessionLocal() as db:
            res = await db.execute(select(TelegramAccount).where(
                TelegramAccount.is_active == True))
            accs = res.scalars().all()
            total = 0; added = 0
            for acc in accs:
                if acc.id not in tg_manager.clients: continue
                try:
                    dialogs = await tg_manager.dialogs(acc.id)
                except Exception as e:
                    log.error(f"Auto-sync failed acc={acc.id}: {e}"); continue
                for d in dialogs:
                    r2 = await db.execute(select(TelegramGroup).where(
                        and_(TelegramGroup.account_id == acc.id,
                             TelegramGroup.group_id == d["group_id"])))
                    ex = r2.scalar_one_or_none()
                    if ex:
                        ex.title = d["title"]; ex.can_post = d["can_post"]
                        ex.username = d["username"]; ex.is_active = True
                    else:
                        db.add(TelegramGroup(
                            account_id=acc.id, group_id=d["group_id"],
                            title=d["title"], username=d["username"],
                            can_post=d["can_post"], is_active=True))
                        added += 1
                    total += 1
            await db.commit()
            if added:
                log.info(f"Auto-sync: +{added} new (total={total})")
                await ws_manager.broadcast(
                    {"type": "groups_synced", "added": added, "total": total})

    # ── Campaign runner ──────────────────────────────────────────
    async def _tick_campaign(self):
        if self._sending: return    # already sending, skip
        async with AsyncSessionLocal() as db:
            camp = await db.get(Campaign, 1)
            if not camp or camp.status != "running": return
            now = datetime.utcnow()
            if not camp.next_send_at or camp.next_send_at > now: return
            self._sending = True
        try:
            await self._run_campaign_send()
        finally:
            self._sending = False

    async def _run_campaign_send(self):
        """Send campaign message to ALL active postable groups."""
        async with AsyncSessionLocal() as db:
            camp = await db.get(Campaign, 1)
            if not camp or camp.status != "running": return
            now = datetime.utcnow()

            acc = await db.get(TelegramAccount, camp.account_id) if camp.account_id else None
            if not acc or not acc.is_active or camp.account_id not in tg_manager.clients:
                camp.last_error = "Account not connected"
                camp.next_send_at = now + timedelta(seconds=camp.interval_seconds)
                await db.commit()
                log.warning("Campaign: account offline")
                await ws_manager.broadcast({"type": "campaign_tick", "error": "Account not connected"})
                return

            text = (camp.message_text or "").strip()
            if not text:
                camp.status = "stopped"; camp.next_send_at = None
                await db.commit()
                return

            gres = await db.execute(select(TelegramGroup).where(
                and_(TelegramGroup.is_active == True, TelegramGroup.can_post == True)))
            groups = list(gres.scalars().all())

            if not groups:
                camp.last_error = "No postable groups"
                camp.next_send_at = now + timedelta(seconds=camp.interval_seconds)
                await db.commit()
                log.warning("Campaign: no groups")
                await ws_manager.broadcast({"type": "campaign_tick", "error": "No postable groups"})
                return

            sent_ok = 0; sent_fail = 0
            for group in groups:
                try:
                    await tg_manager.send(camp.account_id, group.group_id, text)
                    db.add(MessageDeliveryLog(
                        account_id=camp.account_id,
                        group_id=group.id, group_title=group.title,
                        message_preview=text[:200], result="success"))
                    group.last_activity = now
                    sent_ok += 1
                except FloodWaitError as e:
                    db.add(MessageDeliveryLog(
                        account_id=camp.account_id,
                        group_id=group.id, group_title=group.title,
                        message_preview=text[:200], result="failed",
                        error=f"FloodWait {e.seconds}s"))
                    sent_fail += 1
                    log.warning(f"FloodWait {e.seconds}s on {group.title}")
                except Exception as e:
                    db.add(MessageDeliveryLog(
                        account_id=camp.account_id,
                        group_id=group.id, group_title=group.title,
                        message_preview=text[:200], result="failed",
                        error=str(e)[:500]))
                    sent_fail += 1

            camp.total_sent += sent_ok
            camp.total_failed += sent_fail
            camp.last_send_at = now
            camp.last_error = None
            camp.next_send_at = now + timedelta(seconds=camp.interval_seconds)
            await db.commit()

            log.info(f"Campaign tick: {sent_ok}/{len(groups)} OK ({sent_fail} failed)")
            await ws_manager.broadcast({
                "type": "campaign_tick",
                "sent": sent_ok, "failed": sent_fail,
                "total_groups": len(groups),
                "next_send_at": camp.next_send_at.isoformat(),
            })

scheduler = Scheduler()

# ─── Control Bot ──────────────────────────────────────────────────────
class ControlBot:
    def __init__(self):
        self.client = None
        self.pending_login: Dict[int, dict] = {}

    def is_admin(self, uid: int) -> bool:
        return (not ADMIN_TG_IDS) or (uid in ADMIN_TG_IDS)

    def kb(self):
        return [
            [Button.inline("📊 Status", b"status")],
            [Button.inline("▶️ Start Ads", b"start"), Button.inline("⏹ Stop Ads", b"stop")],
            [Button.inline("➕ Add Account", b"addaccount"), Button.inline("🔄 Sync Groups", b"syncgroups")],
        ]

    async def _reply(self, event, text, buttons=None):
        try:
            if hasattr(event, 'respond'):
                await event.respond(text, buttons=buttons, parse_mode='html')
            else:
                await event.reply(text, buttons=buttons, parse_mode='html')
        except Exception as e:
            log.error(f"bot reply failed: {e}")

    async def _cleanup(self, uid: int):
        p = self.pending_login.pop(uid, None)
        if p and 'client' in p:
            try: await p['client'].disconnect()
            except Exception: pass

    async def _status(self, event):
        await self._cleanup(event.sender_id)
        async with AsyncSessionLocal() as db:
            camp = await db.get(Campaign, 1)
            gcres = await db.execute(select(func.count(TelegramGroup.id)).where(
                and_(TelegramGroup.is_active == True, TelegramGroup.can_post == True)))
            group_count = gcres.scalar() or 0
        if not camp:
            await self._reply(event, "No campaign.", self.kb()); return
        mins = camp.interval_seconds // 60
        secs = camp.interval_seconds % 60
        interval_str = f"{mins}m {secs}s" if mins else f"{secs}s"
        status_emoji = "🟢 RUNNING" if camp.status == "running" else "🔴 STOPPED"
        lines = [
            f"<b>📊 Campaign Status</b>\n",
            f"Status: <b>{status_emoji}</b>",
            f"Interval: <b>{interval_str}</b>",
            f"Target groups: <b>{group_count}</b>",
            f"Total sent: <b>{camp.total_sent}</b>",
            f"Total failed: <b>{camp.total_failed}</b>",
        ]
        if camp.status == "running" and camp.next_send_at:
            left = int((camp.next_send_at - datetime.utcnow()).total_seconds())
            lines.append(f"Next send in: <b>{max(0,left)}s</b>")
        await self._reply(event, "\n".join(lines), self.kb())

    async def _start(self, event):
        await self._cleanup(event.sender_id)
        async with AsyncSessionLocal() as db:
            camp = await db.get(Campaign, 1)
            if not camp or not camp.message_text or not camp.account_id:
                await self._reply(event,
                    "❌ Campaign not configured!\n"
                    "Set message and account in the dashboard first.", self.kb())
                return
            if not camp.account_id or camp.account_id not in tg_manager.clients:
                await self._reply(event, "❌ Account not connected.", self.kb()); return
            camp.status = "running"
            camp.started_at = datetime.utcnow()
            camp.next_send_at = datetime.utcnow()
            await db.commit()
        await self._reply(event, "✅ <b>Ads campaign started!</b>\nSending to ALL groups every interval.", self.kb())

    async def _stop(self, event):
        await self._cleanup(event.sender_id)
        async with AsyncSessionLocal() as db:
            camp = await db.get(Campaign, 1)
            if camp:
                camp.status = "stopped"
                camp.next_send_at = None
                await db.commit()
        await self._reply(event, "⏹ <b>Campaign stopped.</b>", self.kb())

    async def _add_account_start(self, event):
        uid = event.sender_id
        await self._cleanup(uid)
        self.pending_login[uid] = {'step': 'phone'}
        await self._reply(event,
            "➕ <b>Add Account</b>\n\n"
            "Send phone with country code.\n"
            "Example: <code>+919876543210</code>\n\n/cancel to abort.")

    async def _add_account_phone(self, event, phone: str):
        uid = event.sender_id
        phone = phone.replace(' ', '').replace('-', '').strip()
        if not phone.startswith('+') or len(phone) < 8 or not phone[1:].isdigit():
            await self._reply(event, "❌ Invalid format."); return
        try:
            client = TelegramClient(StringSession(), API_ID, API_HASH)
            await client.connect()
            sent = await client.send_code_request(phone)
            self.pending_login[uid] = {
                'step': 'code', 'client': client, 'phone': phone,
                'phone_code_hash': sent.phone_code_hash,
            }
            await self._reply(event,
                f"📲 <b>Code sent</b> to <code>{phone}</code>\n\nSend the code. /cancel to abort.")
        except FloodWaitError as e:
            await self._reply(event, f"⏳ Wait <b>{e.seconds}s</b>")
            await self._cleanup(uid)
        except Exception as e:
            await self._reply(event, f"❌ {str(e)[:200]}")
            await self._cleanup(uid)

    async def _add_account_code(self, event, code: str):
        uid = event.sender_id
        p = self.pending_login.get(uid)
        if not p or p['step'] != 'code': return
        code = code.replace(' ', '').strip()
        if not code.isdigit():
            await self._reply(event, "Digits only."); return
        try:
            await p['client'].sign_in(p['phone'], code, phone_code_hash=p['phone_code_hash'])
            p['session'] = p['client'].session.save()
            p['step'] = 'name'
            await self._reply(event,
                f"✅ <b>Login OK!</b>\n\nSend account <b>name</b> (e.g. <code>Main</code>)\n"
                f"<i>{ACCOUNT_TAG} automatically added</i>")
        except SessionPasswordNeededError:
            p['step'] = 'password'
            await self._reply(event, "🔒 <b>2FA required</b>\n\nSend password. /cancel to abort.")
        except Exception as e:
            await self._reply(event, f"❌ {str(e)[:200]}")
            await self._cleanup(uid)

    async def _add_account_password(self, event, password: str):
        uid = event.sender_id
        p = self.pending_login.get(uid)
        if not p or p['step'] != 'password': return
        try:
            await p['client'].sign_in(password=password)
            p['session'] = p['client'].session.save()
            p['step'] = 'name'
            await self._reply(event, f"✅ 2FA OK!\nSend account <b>name</b>:")
        except Exception as e:
            await self._reply(event, f"❌ Wrong password: {str(e)[:200]}")

    async def _add_account_name(self, event, name: str):
        uid = event.sender_id
        p = self.pending_login.get(uid)
        if not p or p['step'] != 'name': return
        raw = name.strip()[:100] or f"Account {p.get('phone','')[-4:]}"
        name = with_tag(raw)
        try:
            async with AsyncSessionLocal() as db:
                acc = TelegramAccount(
                    name=name, phone=p.get('phone'),
                    session_string=enc(p['session']),
                    api_id=API_ID, api_hash=enc(API_HASH))
                db.add(acc); await db.commit(); await db.refresh(acc)
                aid = acc.id
            try: await p['client'].disconnect()
            except Exception: pass
            self.pending_login.pop(uid, None)
            asyncio.create_task(tg_manager.connect_account(aid))
            await self._reply(event,
                f"✅ <b>Account added!</b>\nName: <b>{name}</b>\n"
                f"Groups auto-sync ~{AUTO_SYNC_INTERVAL}s me hoga.", self.kb())
        except Exception as e:
            await self._reply(event, f"❌ {str(e)[:200]}")
            await self._cleanup(uid)

    async def _sync_groups(self, event):
        await self._cleanup(event.sender_id)
        async with AsyncSessionLocal() as db:
            res = await db.execute(select(TelegramAccount).where(
                TelegramAccount.is_active == True))
            total = 0; added = 0
            for acc in res.scalars().all():
                if acc.id not in tg_manager.clients: continue
                dialogs = await tg_manager.dialogs(acc.id)
                for d in dialogs:
                    r2 = await db.execute(select(TelegramGroup).where(
                        and_(TelegramGroup.account_id == acc.id,
                             TelegramGroup.group_id == d['group_id'])))
                    ex = r2.scalar_one_or_none()
                    if ex:
                        ex.title = d['title']; ex.can_post = d['can_post']; ex.username = d['username']
                    else:
                        db.add(TelegramGroup(account_id=acc.id, group_id=d['group_id'],
                                             title=d['title'], username=d['username'],
                                             can_post=d['can_post']))
                        added += 1
                    total += 1
            await db.commit()
        await self._reply(event,
            f"🔄 <b>Sync done</b>\nTotal: <b>{total}</b>\nNew: <b>{added}</b>", self.kb())

    async def start(self):
        if not (TELETHON_OK and BOT_TOKEN and API_ID):
            log.warning("Control bot not started (missing token)"); return
        try:
            self.client = TelegramClient("bot_session", API_ID, API_HASH)
            await self.client.start(bot_token=BOT_TOKEN)
            self._wire()
            log.info("Control bot started")
        except Exception:
            log.exception("Control bot start failed")

    def _wire(self):
        c = self.client

        @c.on(events.NewMessage(pattern='/start'))
        async def _s(ev):
            if not self.is_admin(ev.sender_id): return
            await self._cleanup(ev.sender_id)
            await ev.reply(
                "🚀 <b>TG Auto Control</b>\n\n"
                "Main menu:", buttons=self.kb(), parse_mode='html')

        @c.on(events.NewMessage(pattern='/status'))
        async def _st(ev):
            if self.is_admin(ev.sender_id): await self._status(ev)

        @c.on(events.NewMessage(pattern='/startauto'))
        async def _sa(ev):
            if self.is_admin(ev.sender_id): await self._start(ev)

        @c.on(events.NewMessage(pattern='/stop'))
        async def _stp(ev):
            if self.is_admin(ev.sender_id): await self._stop(ev)

        @c.on(events.NewMessage(pattern='/addaccount'))
        async def _aa(ev):
            if self.is_admin(ev.sender_id): await self._add_account_start(ev)

        @c.on(events.NewMessage(pattern='/syncgroups'))
        async def _sg(ev):
            if self.is_admin(ev.sender_id): await self._sync_groups(ev)

        @c.on(events.NewMessage(pattern='/cancel'))
        async def _cancel(ev):
            if not self.is_admin(ev.sender_id): return
            await self._cleanup(ev.sender_id)
            await ev.reply("⏹ Cancelled.", parse_mode='html')

        @c.on(events.CallbackQuery())
        async def _cb(ev):
            if not self.is_admin(ev.sender_id):
                await ev.answer("Not authorized", alert=True); return
            data = ev.data.decode()
            if data == "status": await self._status(ev)
            elif data == "start": await self._start(ev)
            elif data == "stop": await self._stop(ev)
            elif data == "addaccount": await self._add_account_start(ev)
            elif data == "syncgroups": await self._sync_groups(ev)
            await ev.answer()

        @c.on(events.NewMessage())
        async def _msg(ev):
            if not self.is_admin(ev.sender_id): return
            text = (ev.text or '').strip()
            if not text or text.startswith('/'): return
            p = self.pending_login.get(ev.sender_id)
            if p:
                step = p.get('step')
                if step == 'phone': await self._add_account_phone(ev, text); return
                elif step == 'code': await self._add_account_code(ev, text); return
                elif step == 'password': await self._add_account_password(ev, text); return
                elif step == 'name': await self._add_account_name(ev, text); return

control_bot = ControlBot()

# ─── FastAPI App ──────────────────────────────────────────────────────
app = FastAPI(title="TG Auto Control", version="2.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"],
                   allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

HTML_PATH = Path(__file__).parent / "index.html"

class LoginIn(BaseModel):
    username: str
    password: str

class AccountIn(BaseModel):
    name: str
    phone: str = ""
    session_string: str
    api_id: int
    api_hash: str

class CampaignStartIn(BaseModel):
    account_id: int
    message: str
    interval_seconds: int = 120

@app.on_event("startup")
async def _startup():
    await init_db()
    async with AsyncSessionLocal() as db:
        res = await db.execute(select(TelegramAccount).where(
            TelegramAccount.is_active == True))
        ids = [a.id for a in res.scalars().all()]
    for aid in ids:
        asyncio.create_task(tg_manager.connect_account(aid))
    scheduler.start()
    asyncio.create_task(control_bot.start())

@app.on_event("shutdown")
async def _shutdown():
    await scheduler.stop()
    for aid in list(tg_manager.clients.keys()):
        await tg_manager.disconnect(aid)
    if control_bot.client:
        try: await control_bot.client.disconnect()
        except Exception: pass

@app.get("/")
async def root():
    if HTML_PATH.exists(): return FileResponse(HTML_PATH)
    return HTMLResponse("<h1>index.html not found</h1>")

@app.post("/api/login")
async def login(data: LoginIn, request: Request, response: Response,
                db: AsyncSession = Depends(get_db)):
    ip = request.client.host if request.client else "unknown"
    if not rate_ok(ip): raise HTTPException(429, "Too many attempts")
    res = await db.execute(select(AdminUser).where(AdminUser.username == data.username))
    user = res.scalar_one_or_none()
    if not user or not pwd_ctx.verify(data.password, user.password_hash):
        raise HTTPException(401, "Invalid credentials")
    token = sign_token(user.username)
    response.set_cookie("session_token", token, httponly=True, samesite="lax", max_age=7*24*3600)
    return {"ok": True, "user": {"username": user.username, "role": user.role}}

@app.post("/api/logout")
async def logout(response: Response):
    response.delete_cookie("session_token"); return {"ok": True}

@app.get("/api/me")
async def me(user: AdminUser = Depends(get_current_user)):
    return {"username": user.username, "role": user.role}

# ─── CAMPAIGN ─────────────────────────────────────────────────────────
@app.get("/api/campaign")
async def get_campaign(user: AdminUser = Depends(get_current_user),
                       db: AsyncSession = Depends(get_db)):
    camp = await db.get(Campaign, 1)
    if not camp:
        return {"status": "stopped", "account_id": None, "message_text": "",
                "interval_seconds": 120, "next_send_at": None, "last_send_at": None,
                "total_sent": 0, "total_failed": 0, "seconds_left": None,
                "last_error": None, "started_at": None}

    gcres = await db.execute(select(func.count(TelegramGroup.id)).where(
        and_(TelegramGroup.is_active == True, TelegramGroup.can_post == True)))
    group_count = gcres.scalar() or 0

    seconds_left = None
    if camp.status == "running" and camp.next_send_at:
        seconds_left = max(0, int((camp.next_send_at - datetime.utcnow()).total_seconds()))

    return {
        "status": camp.status,
        "account_id": camp.account_id,
        "message_text": camp.message_text or "",
        "interval_seconds": camp.interval_seconds,
        "next_send_at": camp.next_send_at.isoformat() if camp.next_send_at else None,
        "last_send_at": camp.last_send_at.isoformat() if camp.last_send_at else None,
        "started_at": camp.started_at.isoformat() if camp.started_at else None,
        "total_sent": camp.total_sent,
        "total_failed": camp.total_failed,
        "seconds_left": seconds_left,
        "last_error": camp.last_error,
        "target_groups": group_count,
    }

@app.post("/api/campaign/start")
async def start_campaign(data: CampaignStartIn,
                         user: AdminUser = Depends(get_current_user),
                         db: AsyncSession = Depends(get_db)):
    if data.interval_seconds < MIN_INTERVAL:
        raise HTTPException(400, f"Interval must be ≥ {MIN_INTERVAL}s")
    msg = (data.message or "").strip()
    if not msg:
        raise HTTPException(400, "Message required")

    acc = await db.get(TelegramAccount, data.account_id)
    if not acc or not acc.is_active:
        raise HTTPException(400, "Account not connected")
    if data.account_id not in tg_manager.clients:
        raise HTTPException(400, "Account client not available")

    gres = await db.execute(select(func.count(TelegramGroup.id)).where(
        and_(TelegramGroup.is_active == True, TelegramGroup.can_post == True)))
    if (gres.scalar() or 0) == 0:
        raise HTTPException(400, "No postable groups. Sync groups first.")

    camp = await db.get(Campaign, 1)
    if not camp:
        camp = Campaign(id=1)
        db.add(camp)

    was_running = camp.status == "running"

    camp.account_id = data.account_id
    camp.message_text = msg
    camp.interval_seconds = data.interval_seconds

    if not was_running:
        # fresh start — reset counters, send immediately
        camp.status = "running"
        camp.started_at = datetime.utcnow()
        camp.next_send_at = datetime.utcnow()
        camp.total_sent = 0
        camp.total_failed = 0
        camp.last_error = None
        log.info(f"Campaign STARTED — interval={data.interval_seconds}s")
    else:
        # already running — just updated settings, keep counters & schedule
        log.info(f"Campaign UPDATED — interval={data.interval_seconds}s")

    await db.commit()
    await ws_manager.broadcast({"type": "campaign_update", "status": "running"})
    return {"ok": True, "was_running": was_running}

@app.post("/api/campaign/stop")
async def stop_campaign(user: AdminUser = Depends(get_current_user),
                        db: AsyncSession = Depends(get_db)):
    camp = await db.get(Campaign, 1)
    if camp:
        camp.status = "stopped"
        camp.next_send_at = None
        await db.commit()
        log.info("Campaign STOPPED")
    await ws_manager.broadcast({"type": "campaign_update", "status": "stopped"})
    return {"ok": True}

@app.post("/api/campaign/send-once")
async def campaign_send_once(user: AdminUser = Depends(get_current_user),
                              db: AsyncSession = Depends(get_db)):
    """Send one campaign message RIGHT NOW to all groups (doesn't touch schedule)."""
    camp = await db.get(Campaign, 1)
    if not camp or not camp.account_id or not camp.message_text:
        raise HTTPException(400, "Campaign not configured")
    if camp.account_id not in tg_manager.clients:
        raise HTTPException(400, "Account not connected")
    # run send now
    asyncio.create_task(scheduler._run_campaign_send())
    return {"ok": True}

# ─── Accounts ─────────────────────────────────────────────────────────
@app.get("/api/accounts")
async def list_accounts(user: AdminUser = Depends(get_current_user),
                        db: AsyncSession = Depends(get_db)):
    res = await db.execute(select(TelegramAccount))
    return [{"id": a.id, "name": a.name, "phone": a.phone,
             "is_active": a.is_active, "is_authorized": a.is_authorized,
             "connected_at": a.connected_at.isoformat() if a.connected_at else None,
             "last_error": a.last_error} for a in res.scalars().all()]

@app.post("/api/accounts")
async def create_account(data: AccountIn, user: AdminUser = Depends(get_current_user),
                         db: AsyncSession = Depends(get_db)):
    name = with_tag(data.name)
    acc = TelegramAccount(name=name, phone=data.phone,
                          session_string=enc(data.session_string),
                          api_id=data.api_id, api_hash=enc(data.api_hash))
    db.add(acc); await db.commit(); await db.refresh(acc)
    aid = acc.id
    asyncio.create_task(tg_manager.connect_account(aid))
    return {"id": aid, "name": acc.name}

@app.delete("/api/accounts/{aid}")
async def delete_account(aid: int, user: AdminUser = Depends(get_current_user),
                         db: AsyncSession = Depends(get_db)):
    acc = await db.get(TelegramAccount, aid)
    if not acc: raise HTTPException(404, "Not found")
    await tg_manager.disconnect(aid)
    await db.delete(acc); await db.commit(); return {"ok": True}

# ─── Groups ───────────────────────────────────────────────────────────
@app.get("/api/groups")
async def list_groups(user: AdminUser = Depends(get_current_user),
                      db: AsyncSession = Depends(get_db)):
    res = await db.execute(select(TelegramGroup))
    groups = res.scalars().all()
    ares = await db.execute(select(TelegramAccount))
    amap = {a.id: a.name for a in ares.scalars().all()}
    return [{"id": g.id, "group_id": g.group_id, "title": g.title,
             "username": g.username, "can_post": g.can_post, "is_active": g.is_active,
             "account_id": g.account_id, "account_name": amap.get(g.account_id, "Unknown"),
             "last_activity": g.last_activity.isoformat() if g.last_activity else None}
            for g in groups]

@app.delete("/api/groups/{gid}")
async def delete_group(gid: int, user: AdminUser = Depends(get_current_user),
                       db: AsyncSession = Depends(get_db)):
    g = await db.get(TelegramGroup, gid)
    if not g: raise HTTPException(404, "Not found")
    await db.delete(g); await db.commit(); return {"ok": True}

@app.post("/api/groups/sync-all")
async def sync_all_groups(user: AdminUser = Depends(get_current_user),
                          db: AsyncSession = Depends(get_db)):
    res = await db.execute(select(TelegramAccount).where(
        TelegramAccount.is_active == True))
    total = 0; added = 0
    for acc in res.scalars().all():
        if acc.id not in tg_manager.clients: continue
        dialogs = await tg_manager.dialogs(acc.id)
        for d in dialogs:
            r2 = await db.execute(select(TelegramGroup).where(
                and_(TelegramGroup.account_id == acc.id,
                     TelegramGroup.group_id == d["group_id"])))
            ex = r2.scalar_one_or_none()
            if ex:
                ex.title = d["title"]; ex.can_post = d["can_post"]; ex.username = d["username"]
            else:
                db.add(TelegramGroup(account_id=acc.id, group_id=d["group_id"],
                                     title=d["title"], username=d["username"],
                                     can_post=d["can_post"]))
                added += 1
            total += 1
    await db.commit()
    await ws_manager.broadcast({"type": "groups_synced", "added": added, "total": total})
    return {"ok": True, "total": total, "added": added}

# ─── Logs ─────────────────────────────────────────────────────────────
@app.get("/api/logs")
async def list_logs(user: AdminUser = Depends(get_current_user),
                    db: AsyncSession = Depends(get_db),
                    limit: int = 200, search: Optional[str] = None,
                    result: Optional[str] = None):
    q = select(MessageDeliveryLog).order_by(desc(MessageDeliveryLog.created_at))
    if result: q = q.where(MessageDeliveryLog.result == result)
    if search: q = q.where(MessageDeliveryLog.message_preview.ilike(f"%{search}%"))
    q = q.limit(limit)
    res = await db.execute(q)
    return [{"id": l.id, "account_id": l.account_id,
             "group_id": l.group_id, "group_title": l.group_title,
             "message_preview": l.message_preview, "result": l.result,
             "error": l.error,
             "created_at": l.created_at.isoformat() if l.created_at else None}
            for l in res.scalars().all()]

@app.get("/api/stats")
async def stats(user: AdminUser = Depends(get_current_user),
                db: AsyncSession = Depends(get_db)):
    total = (await db.execute(select(func.count(MessageDeliveryLog.id)))).scalar() or 0
    succ = (await db.execute(select(func.count(MessageDeliveryLog.id)).where(
        MessageDeliveryLog.result == "success"))).scalar() or 0
    fail = (await db.execute(select(func.count(MessageDeliveryLog.id)).where(
        MessageDeliveryLog.result == "failed"))).scalar() or 0
    accs = (await db.execute(select(func.count(TelegramAccount.id)).where(
        TelegramAccount.is_active == True))).scalar() or 0
    grps = (await db.execute(select(func.count(TelegramGroup.id)).where(
        and_(TelegramGroup.is_active == True, TelegramGroup.can_post == True)))).scalar() or 0
    return {"total_messages": total, "success": succ, "failed": fail,
            "connected_accounts": accs, "postable_groups": grps,
            "uptime_seconds": int((datetime.utcnow() - APP_START).total_seconds())}

@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket, session_token: Optional[str] = Cookie(None)):
    if not session_token or not verify_token(session_token):
        await ws.close(code=1008); return
    await ws_manager.connect(ws)
    try:
        while True: await ws.receive_text()
    except WebSocketDisconnect: ws_manager.disconnect(ws)
    except Exception: ws_manager.disconnect(ws)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=HOST, port=PORT)
