"""
TG Auto Control — Complete Backend (v1.1)
FastAPI + Telethon + Async SQLAlchemy + Scheduler + Control Bot + WebSocket
+ Auto-sync groups + broadcast_all (ek schedule = saare groups)
"""
import os, json, asyncio, logging, secrets, hashlib, hmac, base64, time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional, List, Dict
from collections import defaultdict

from fastapi import FastAPI, Depends, HTTPException, Request, Response, WebSocket, WebSocketDisconnect, Cookie
from fastapi.responses import FileResponse, JSONResponse, HTMLResponse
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
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "admin123")
ADMIN_TG_IDS = [int(x) for x in os.getenv("ADMIN_TELEGRAM_IDS", "").split(",") if x.strip()]
SESSION_SECRET = os.getenv("SESSION_SECRET", "tgac-" + secrets.token_hex(24))
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite+aiosqlite:///./tgac.db")
HOST = os.getenv("HOST", "0.0.0.0")
PORT = int(os.getenv("PORT", "8000"))
MIN_INTERVAL = 60
AUTO_SYNC_INTERVAL = int(os.getenv("AUTO_SYNC_INTERVAL", "300"))  # 5 min default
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

# ─── Premium Emoji helpers ────────────────────────────────────────────
def esc_html(s: str) -> str:
    return str(s or '').replace('&','&amp;').replace('<','&lt;').replace('>','&gt;')

EM = {
    'sparkle': '5143297927657031854',
    'status':  '5143592446449419900',
    'check':   '5132137111540991571',
    'rocket':  '5132243192938235635',
    'star':    '5143153616755885682',
    'fire':    '5143202536433386993',
    'bolt':    '5048727218860066837',
    'shield':  '5141270582834235142',
    'msg':     '5129690358866773961',
    'group':   '5132334611317131089',
    'clock':   '5048692107502421956',
    'chart':   '5078161583222294579',
    'add':     '5118660350274701026',
    'phone':   '5131854970844350666',
    'code':    '5141229956738582587',
    'lock':    '5154412117608105538',
    'ok':      '5055719301063902777',
    'play':    '5091739125896185909',
    'pause':   '5100606627044657195',
    'stop':    '5086924519096977641',
    'sync':    '5078163928274437625',
    'settings':'5075702048725403760',
    'list':    '5076053097877341928',
    'send':    '5087244124793341368',
    'home':    '5049000503334143822',
}

def E(name: str) -> str:
    d = EM.get(name, '5143297927657031854')
    return f'<emoji document_id="{d}">✨</emoji>'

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

class MessageTemplate(Base):
    __tablename__ = "message_templates"
    id = Column(Integer, primary_key=True)
    name = Column(String(128))
    content = Column(Text)
    is_draft = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class AutomationSchedule(Base):
    __tablename__ = "automation_schedules"
    id = Column(Integer, primary_key=True)
    name = Column(String(128), nullable=False)
    account_id = Column(Integer, ForeignKey("telegram_accounts.id"))
    group_id = Column(Integer, ForeignKey("telegram_groups.id"), nullable=True)
    template_id = Column(Integer, ForeignKey("message_templates.id"), nullable=True)
    message_text = Column(Text)
    interval_seconds = Column(Integer, default=60)
    start_date = Column(DateTime, nullable=True)
    end_date = Column(DateTime, nullable=True)
    timezone = Column(String(64), default="UTC")
    status = Column(String(32), default="stopped")
    next_run_at = Column(DateTime, nullable=True)
    last_run_at = Column(DateTime, nullable=True)
    broadcast_all = Column(Boolean, default=True)   # default: saare groups me bheje
    created_at = Column(DateTime, default=datetime.utcnow)

class MessageDeliveryLog(Base):
    __tablename__ = "message_delivery_logs"
    id = Column(Integer, primary_key=True)
    schedule_id = Column(Integer, nullable=True)
    account_id = Column(Integer, nullable=True)
    group_id = Column(Integer, nullable=True)
    group_title = Column(String(255))
    message_preview = Column(Text)
    result = Column(String(32))
    error = Column(Text, nullable=True)
    retry_count = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)

class SystemSetting(Base):
    __tablename__ = "system_settings"
    key = Column(String(64), primary_key=True)
    value = Column(Text)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, nullable=True)
    username = Column(String(64))
    action = Column(String(128))
    detail = Column(Text)
    ip = Column(String(64))
    created_at = Column(DateTime, default=datetime.utcnow)

engine = create_async_engine(DATABASE_URL, echo=False, future=True)
AsyncSessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

async def get_db():
    async with AsyncSessionLocal() as s:
        yield s

async def init_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        # Auto-migrate: broadcast_all column for existing DBs
        try:
            await conn.execute(sa_text(
                "ALTER TABLE automation_schedules ADD COLUMN broadcast_all BOOLEAN DEFAULT 1"
            ))
            log.info("Migrated: added broadcast_all column")
        except Exception:
            pass  # already exists

    async with AsyncSessionLocal() as db:
        res = await db.execute(select(AdminUser).where(AdminUser.username == ADMIN_USERNAME))
        if not res.scalar_one_or_none():
            db.add(AdminUser(username=ADMIN_USERNAME, password_hash=pwd_ctx.hash(ADMIN_PASSWORD)))
            await db.commit()
            log.info(f"Created admin user '{ADMIN_USERNAME}'")

        res = await db.execute(select(AutomationSchedule).where(
            and_(AutomationSchedule.status == "running",
                 AutomationSchedule.next_run_at == None)))  # noqa: E711
        for s in res.scalars().all():
            s.next_run_at = datetime.utcnow() + timedelta(
                seconds=max(s.interval_seconds or MIN_INTERVAL, MIN_INTERVAL))
        await db.commit()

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
                    acc.last_error = "Missing session or API credentials"
                    acc.is_active = False
                    await db.commit(); return False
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

    def get_client(self, account_id: int): return self.clients.get(account_id)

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

# ─── Scheduler ────────────────────────────────────────────────────────
class Scheduler:
    def __init__(self):
        self.task: Optional[asyncio.Task] = None
        self.running = False
        self.emergency_stop = False
        self.last_sync_at: Optional[datetime] = None

    def start(self):
        if not self.task:
            self.running = True
            self.task = asyncio.create_task(self._loop())
            log.info(f"Scheduler loop started (auto-sync every {AUTO_SYNC_INTERVAL}s)")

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
                await self._tick()
                await self._maybe_auto_sync()
            except Exception:
                log.exception("Scheduler tick error")
            await asyncio.sleep(5)

    # ─── AUTO-SYNC GROUPS ────────────────────────────────────────
    async def _maybe_auto_sync(self):
        if self.emergency_stop: return
        now = datetime.utcnow()
        if self.last_sync_at and (now - self.last_sync_at).total_seconds() < AUTO_SYNC_INTERVAL:
            return
        self.last_sync_at = now
        await self._auto_sync_groups()

    async def _auto_sync_groups(self):
        async with AsyncSessionLocal() as db:
            res = await db.execute(select(TelegramAccount).where(
                TelegramAccount.is_active == True))  # noqa: E712
            accs = res.scalars().all()
            total = 0; added = 0
            for acc in accs:
                if acc.id not in tg_manager.clients:
                    continue
                try:
                    dialogs = await tg_manager.dialogs(acc.id)
                except Exception as e:
                    log.error(f"Auto-sync failed acc={acc.id}: {e}")
                    continue
                for d in dialogs:
                    r2 = await db.execute(select(TelegramGroup).where(
                        and_(TelegramGroup.account_id == acc.id,
                             TelegramGroup.group_id == d["group_id"])))
                    ex = r2.scalar_one_or_none()
                    if ex:
                        ex.title = d["title"]
                        ex.can_post = d["can_post"]
                        ex.username = d["username"]
                        ex.is_active = True
                    else:
                        db.add(TelegramGroup(
                            account_id=acc.id, group_id=d["group_id"],
                            title=d["title"], username=d["username"],
                            can_post=d["can_post"], is_active=True))
                        added += 1
                    total += 1
            await db.commit()
            if added:
                log.info(f"Auto-sync: +{added} new groups (total={total})")
                await ws_manager.broadcast(
                    {"type": "groups_synced", "added": added, "total": total})
            else:
                log.debug(f"Auto-sync done: total={total}, no new")

    # ─── TICK / EXECUTE ──────────────────────────────────────────
    async def _tick(self):
        if self.emergency_stop: return
        async with AsyncSessionLocal() as db:
            now = datetime.utcnow()
            res = await db.execute(select(AutomationSchedule).where(
                and_(AutomationSchedule.status == "running",
                     AutomationSchedule.next_run_at != None,      # noqa: E711
                     AutomationSchedule.next_run_at <= now)))
            for s in res.scalars().all():
                await self._execute(s, db)

    async def _execute(self, sched: AutomationSchedule, db: AsyncSession):
        now = datetime.utcnow()
        if sched.end_date and now > sched.end_date:
            sched.status = "stopped"; sched.next_run_at = None
            await db.commit(); return
        if sched.start_date and now < sched.start_date:
            sched.next_run_at = now + timedelta(
                seconds=max(sched.interval_seconds, MIN_INTERVAL))
            await db.commit(); return

        # resolve message text
        text = sched.message_text
        if not text and sched.template_id:
            tpl = await db.get(MessageTemplate, sched.template_id)
            if tpl: text = tpl.content
        if not text:
            sched.status = "paused"; await db.commit()
            log.warning(f"Schedule {sched.id}: no message text"); return

        # account check
        acc = await db.get(TelegramAccount, sched.account_id) if sched.account_id else None
        if not acc or not acc.is_active or sched.account_id not in tg_manager.clients:
            db.add(MessageDeliveryLog(
                schedule_id=sched.id, account_id=sched.account_id,
                group_id=0, group_title="(account offline)",
                message_preview=text[:200], result="failed",
                error="Account not connected"))
            sched.next_run_at = now + timedelta(
                seconds=max(sched.interval_seconds, MIN_INTERVAL))
            await db.commit()
            await ws_manager.broadcast(
                {"type": "delivery", "result": "failed",
                 "error": "Account not connected"})
            return

        # ── TARGET GROUPS ────────────────────────────────────────
        if sched.broadcast_all:
            gres = await db.execute(select(TelegramGroup).where(
                and_(TelegramGroup.is_active == True,      # noqa: E712
                     TelegramGroup.can_post == True)))     # noqa: E712
            groups = list(gres.scalars().all())
        else:
            grp = await db.get(TelegramGroup, sched.group_id) if sched.group_id else None
            groups = [grp] if grp else []

        if not groups:
            sched.status = "paused"; await db.commit()
            log.warning(f"Schedule {sched.id}: no target groups"); return

        sent_ok = 0; sent_fail = 0
        for group in groups:
            try:
                await tg_manager.send(sched.account_id, group.group_id, text)
                db.add(MessageDeliveryLog(
                    schedule_id=sched.id, account_id=sched.account_id,
                    group_id=group.id, group_title=group.title,
                    message_preview=text[:200], result="success"))
                group.last_activity = now
                sent_ok += 1
            except Exception as e:
                err = str(e)[:500]
                db.add(MessageDeliveryLog(
                    schedule_id=sched.id, account_id=sched.account_id,
                    group_id=group.id, group_title=group.title,
                    message_preview=text[:200], result="failed", error=err))
                sent_fail += 1
                log.error(f"Sched {sched.id} -> {group.title}: {err}")

        sched.last_run_at = now
        sched.next_run_at = now + timedelta(
            seconds=max(sched.interval_seconds, MIN_INTERVAL))
        await db.commit()
        await ws_manager.broadcast({
            "type": "delivery",
            "schedule_id": sched.id,
            "sent": sent_ok, "failed": sent_fail,
            "total_groups": len(groups),
        })
        log.info(f"Sched {sched.id}: {sent_ok}/{len(groups)} groups OK")

scheduler = Scheduler()

# ─── Control Bot ──────────────────────────────────────────────────────
class ControlBot:
    def __init__(self):
        self.client = None
        self.state: Dict[int, dict] = {}
        self.pending_login: Dict[int, dict] = {}

    def is_admin(self, uid: int) -> bool:
        return (not ADMIN_TG_IDS) or (uid in ADMIN_TG_IDS)

    def kb(self):
        return [
            [Button.inline("📊 Status", b"status"), Button.inline("📈 Stats", b"stats")],
            [Button.inline("✏️ Message", b"setmsg"), Button.inline("👥 Group", b"setgroup")],
            [Button.inline("⏰ Interval", b"setinterval")],
            [Button.inline("➕ Add Account", b"addaccount"), Button.inline("🔄 Sync Groups", b"syncgroups")],
            [Button.inline("▶️ Start", b"startauto"), Button.inline("⏸ Pause", b"pause")],
            [Button.inline("⏯ Resume", b"resume"), Button.inline("⏹ Stop", b"stop")],
        ]

    async def _reply(self, event, text, buttons=None):
        try:
            if hasattr(event, 'respond'):
                await event.respond(text, buttons=buttons, parse_mode='html')
            else:
                await event.reply(text, buttons=buttons, parse_mode='html')
        except Exception as e:
            log.error(f"bot reply failed: {e}")

    async def _cleanup_pending(self, uid: int):
        p = self.pending_login.pop(uid, None)
        if p and 'client' in p:
            try: await p['client'].disconnect()
            except Exception: pass

    async def _status(self, event):
        await self._cleanup_pending(event.sender_id)
        async with AsyncSessionLocal() as db:
            res = await db.execute(select(AutomationSchedule))
            scheds = res.scalars().all()
            gcres = await db.execute(select(func.count(TelegramGroup.id)).where(
                and_(TelegramGroup.is_active == True, TelegramGroup.can_post == True)))  # noqa: E712
            group_count = gcres.scalar() or 0
        if not scheds:
            await self._reply(event, f"{E('status')} <b>No schedules configured.</b>", self.kb()); return
        lines = [f"{E('status')} <b>Automation Status</b>\n",
                 f"{E('group')} Active target groups: <b>{group_count}</b>\n"]
        for s in scheds[:8]:
            mode = "ALL" if s.broadcast_all else "single"
            lines.append(f"• <b>{esc_html(s.name)}</b> — <code>{s.status}</code> "
                         f"({s.interval_seconds}s, {mode})")
        await self._reply(event, "\n".join(lines), self.kb())

    async def _stats(self, event):
        await self._cleanup_pending(event.sender_id)
        async with AsyncSessionLocal() as db:
            total = (await db.execute(select(func.count(MessageDeliveryLog.id)))).scalar() or 0
            succ = (await db.execute(select(func.count(MessageDeliveryLog.id)).where(
                MessageDeliveryLog.result == "success"))).scalar() or 0
            fail = (await db.execute(select(func.count(MessageDeliveryLog.id)).where(
                MessageDeliveryLog.result == "failed"))).scalar() or 0
        txt = (f"{E('chart')} <b>Statistics</b>\n\n"
               f"{E('send')} Total: <b>{total}</b>\n"
               f"{E('check')} Success: <b>{succ}</b>\n"
               f"{E('stop')} Failed: <b>{fail}</b>")
        await self._reply(event, txt, self.kb())

    async def _start_auto(self, event):
        await self._cleanup_pending(event.sender_id)
        async with AsyncSessionLocal() as db:
            res = await db.execute(select(AutomationSchedule).where(
                AutomationSchedule.status != "running"))
            scheds = res.scalars().all()
            for s in scheds:
                s.status = "running"
                s.next_run_at = datetime.utcnow() + timedelta(
                    seconds=max(s.interval_seconds or MIN_INTERVAL, MIN_INTERVAL))
            await db.commit()
        await self._reply(event, f"{E('rocket')} Started <b>{len(scheds)}</b> schedule(s).", self.kb())

    async def _pause(self, event):
        await self._cleanup_pending(event.sender_id)
        async with AsyncSessionLocal() as db:
            res = await db.execute(select(AutomationSchedule).where(
                AutomationSchedule.status == "running"))
            scheds = res.scalars().all()
            for s in scheds: s.status = "paused"
            await db.commit()
        await self._reply(event, f"{E('pause')} Paused <b>{len(scheds)}</b> schedule(s).", self.kb())

    async def _resume(self, event):
        await self._cleanup_pending(event.sender_id)
        async with AsyncSessionLocal() as db:
            res = await db.execute(select(AutomationSchedule).where(
                AutomationSchedule.status == "paused"))
            scheds = res.scalars().all()
            for s in scheds:
                s.status = "running"
                s.next_run_at = datetime.utcnow() + timedelta(
                    seconds=max(s.interval_seconds or MIN_INTERVAL, MIN_INTERVAL))
            await db.commit()
        await self._reply(event, f"{E('play')} Resumed <b>{len(scheds)}</b> schedule(s).", self.kb())

    async def _stop(self, event):
        await self._cleanup_pending(event.sender_id)
        async with AsyncSessionLocal() as db:
            res = await db.execute(select(AutomationSchedule).where(
                AutomationSchedule.status != "stopped"))
            scheds = res.scalars().all()
            for s in scheds:
                s.status = "stopped"; s.next_run_at = None
            await db.commit()
        await self._reply(event, f"{E('stop')} Stopped <b>{len(scheds)}</b> schedule(s).", self.kb())

    async def _show_groups(self, event):
        await self._cleanup_pending(event.sender_id)
        async with AsyncSessionLocal() as db:
            res = await db.execute(select(TelegramGroup).where(
                TelegramGroup.is_active == True))  # noqa: E712
            groups = res.scalars().all()
        if not groups:
            await self._reply(event, f"{E('group')} No groups configured. Add groups from dashboard first.")
            return
        rows = [[Button.inline(f"📢 {g.title}", f"grp_{g.id}".encode())] for g in groups[:12]]
        await self._reply(event, f"{E('group')} <b>Select a group:</b>", rows)

    # ── Add Account flow ───────────────────────────────────────────
    async def _add_account_start(self, event):
        uid = event.sender_id
        await self._cleanup_pending(uid)
        self.state.pop(uid, None)
        self.pending_login[uid] = {'step': 'phone'}
        await self._reply(event,
            f"{E('add')} <b>Add Telegram Account</b>\n\n"
            f"{E('phone')} Send the <b>phone number with country code</b>\n"
            f"Example: <code>+919876543210</code>\n\n"
            f"Send /cancel to abort.")

    async def _add_account_phone(self, event, phone: str):
        uid = event.sender_id
        phone = phone.replace(' ', '').replace('-', '').strip()
        if not phone.startswith('+') or len(phone) < 8 or not phone[1:].isdigit():
            await self._reply(event,
                f"{E('lock')} Invalid format. Must start with <b>+</b> and digits only.\n"
                f"Example: <code>+919876543210</code>")
            return
        try:
            client = TelegramClient(StringSession(), API_ID, API_HASH)
            await client.connect()
            sent = await client.send_code_request(phone)
            self.pending_login[uid] = {
                'step': 'code', 'client': client, 'phone': phone,
                'phone_code_hash': sent.phone_code_hash,
            }
            await self._reply(event,
                f"{E('code')} <b>Code sent to</b> <code>{esc_html(phone)}</code>\n\n"
                f"{E('msg')} Send the code you received on Telegram.\n\n"
                f"Send /cancel to abort.")
        except FloodWaitError as e:
            await self._reply(event, f"{E('stop')} Too many requests. Try again after <b>{e.seconds}s</b>.")
            await self._cleanup_pending(uid)
        except Exception as e:
            await self._reply(event, f"{E('lock')} <b>Failed:</b> {esc_html(str(e)[:200])}")
            await self._cleanup_pending(uid)

    async def _add_account_code(self, event, code: str):
        uid = event.sender_id
        p = self.pending_login.get(uid)
        if not p or p['step'] != 'code': return
        code = code.replace(' ', '').replace('-', '').strip()
        if not code.isdigit():
            await self._reply(event, f"{E('lock')} Code must be digits only."); return
        try:
            await p['client'].sign_in(p['phone'], code, phone_code_hash=p['phone_code_hash'])
            p['session'] = p['client'].session.save()
            p['step'] = 'name'
            await self._reply(event,
                f"{E('check')} <b>Login successful!</b>\n\n"
                f"{E('star')} Send a <b>name</b> for this account\n"
                f"Example: <code>Main</code>\n\n"
                f"<i>Note: {ACCOUNT_TAG} will be added automatically</i>")
        except SessionPasswordNeededError:
            p['step'] = 'password'
            await self._reply(event,
                f"{E('lock')} <b>2FA password required</b>\n\n"
                f"{E('msg')} Send your two-factor password.\n\n"
                f"Send /cancel to abort.")
        except Exception as e:
            await self._reply(event, f"{E('lock')} <b>Login failed:</b> {esc_html(str(e)[:200])}")
            await self._cleanup_pending(uid)

    async def _add_account_password(self, event, password: str):
        uid = event.sender_id
        p = self.pending_login.get(uid)
        if not p or p['step'] != 'password': return
        try:
            await p['client'].sign_in(password=password)
            p['session'] = p['client'].session.save()
            p['step'] = 'name'
            await self._reply(event,
                f"{E('check')} <b>2FA verified!</b>\n\n"
                f"{E('star')} Send a <b>name</b> for this account:\n"
                f"<i>Note: {ACCOUNT_TAG} will be added automatically</i>")
        except Exception as e:
            await self._reply(event, f"{E('lock')} <b>Wrong password:</b> {esc_html(str(e)[:200])}")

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
                f"{E('check')} <b>Account added!</b>\n\n"
                f"{E('star')} Name: <b>{esc_html(name)}</b>\n"
                f"{E('sync')} Connecting... groups auto-sync hoga ~{AUTO_SYNC_INTERVAL}s me\n\n"
                f"Open the dashboard to create a schedule.", self.kb())
        except Exception as e:
            await self._reply(event, f"{E('lock')} <b>Save failed:</b> {esc_html(str(e)[:200])}")
            await self._cleanup_pending(uid)

    async def _sync_groups(self, event):
        await self._cleanup_pending(event.sender_id)
        async with AsyncSessionLocal() as db:
            res = await db.execute(select(TelegramAccount).where(
                TelegramAccount.is_active == True))  # noqa: E712
            accs = res.scalars().all()
            total = 0; added = 0
            for acc in accs:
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
            f"{E('sync')} <b>Sync complete</b>\n\n"
            f"{E('group')} Total: <b>{total}</b>\n"
            f"{E('add')} New: <b>{added}</b>", self.kb())

    # ── Bot startup ────────────────────────────────────────────────
    async def start(self):
        if not (TELETHON_OK and BOT_TOKEN and API_ID):
            log.warning("Control bot not started (missing TELEGRAM_BOT_TOKEN or API_ID)")
            return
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
            await self._cleanup_pending(ev.sender_id)
            self.state.pop(ev.sender_id, None)
            await ev.reply(
                f"{E('sparkle')} <b>TG Auto Control</b>\n"
                f"{E('shield')} <i>Premium Telegram Automation</i>\n\n"
                f"Choose an action below:", buttons=self.kb(), parse_mode='html')

        @c.on(events.NewMessage(pattern='/status'))
        async def _st(ev):
            if self.is_admin(ev.sender_id): await self._status(ev)

        @c.on(events.NewMessage(pattern='/stats'))
        async def _s2(ev):
            if self.is_admin(ev.sender_id): await self._stats(ev)

        @c.on(events.NewMessage(pattern='/startauto'))
        async def _sa(ev):
            if self.is_admin(ev.sender_id): await self._start_auto(ev)

        @c.on(events.NewMessage(pattern='/pause'))
        async def _p(ev):
            if self.is_admin(ev.sender_id): await self._pause(ev)

        @c.on(events.NewMessage(pattern='/resume'))
        async def _r(ev):
            if self.is_admin(ev.sender_id): await self._resume(ev)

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
            await self._cleanup_pending(ev.sender_id)
            self.state.pop(ev.sender_id, None)
            await ev.reply(f"{E('stop')} Cancelled.", parse_mode='html')

        @c.on(events.NewMessage(pattern='/setmessage'))
        async def _sm(ev):
            if not self.is_admin(ev.sender_id): return
            await self._cleanup_pending(ev.sender_id)
            self.state[ev.sender_id] = {"action": "setmsg"}
            await ev.reply(f"{E('msg')} Send me the announcement message text.", parse_mode='html')

        @c.on(events.NewMessage(pattern='/setinterval'))
        async def _si(ev):
            if not self.is_admin(ev.sender_id): return
            await self._cleanup_pending(ev.sender_id)
            self.state[ev.sender_id] = {"action": "setinterval"}
            await ev.reply(f"{E('clock')} Send interval in seconds (min {MIN_INTERVAL}).", parse_mode='html')

        @c.on(events.NewMessage(pattern='/setgroup'))
        async def _sg2(ev):
            if self.is_admin(ev.sender_id): await self._show_groups(ev)

        @c.on(events.CallbackQuery())
        async def _cb(ev):
            if not self.is_admin(ev.sender_id):
                await ev.answer("Not authorized", alert=True); return
            data = ev.data.decode()
            if data == "status": await self._status(ev)
            elif data == "stats": await self._stats(ev)
            elif data == "startauto": await self._start_auto(ev)
            elif data == "pause": await self._pause(ev)
            elif data == "resume": await self._resume(ev)
            elif data == "stop": await self._stop(ev)
            elif data == "addaccount": await self._add_account_start(ev)
            elif data == "syncgroups": await self._sync_groups(ev)
            elif data == "setmsg":
                await self._cleanup_pending(ev.sender_id)
                self.state[ev.sender_id] = {"action": "setmsg"}
                await ev.respond(f"{E('msg')} Send me the announcement message text.", parse_mode='html')
            elif data == "setinterval":
                await self._cleanup_pending(ev.sender_id)
                self.state[ev.sender_id] = {"action": "setinterval"}
                await ev.respond(f"{E('clock')} Send interval in seconds (min {MIN_INTERVAL}).", parse_mode='html')
            elif data == "setgroup": await self._show_groups(ev)
            elif data.startswith("grp_"):
                gid = int(data.split("_", 1)[1])
                self.state[ev.sender_id] = {"action": "setgroup_done", "group_id": gid}
                await ev.respond(f"{E('check')} Group selected. Use the dashboard to bind it to a schedule.", parse_mode='html')
            await ev.answer()

        @c.on(events.NewMessage())
        async def _msg(ev):
            if not self.is_admin(ev.sender_id): return
            text = (ev.text or '').strip()
            if not text: return
            if text.startswith('/'): return

            p = self.pending_login.get(ev.sender_id)
            if p:
                step = p.get('step')
                if step == 'phone': await self._add_account_phone(ev, text); return
                elif step == 'code': await self._add_account_code(ev, text); return
                elif step == 'password': await self._add_account_password(ev, text); return
                elif step == 'name': await self._add_account_name(ev, text); return

            st = self.state.pop(ev.sender_id, None)
            if not st: return
            if st['action'] == 'setmsg':
                async with AsyncSessionLocal() as db:
                    tpl = MessageTemplate(name="Bot-configured", content=text)
                    db.add(tpl); await db.commit()
                await ev.reply(f"{E('check')} Message saved ({len(text)} chars).", parse_mode='html')
            elif st['action'] == 'setinterval':
                try:
                    n = int(text.strip())
                    if n < MIN_INTERVAL:
                        await ev.reply(f"{E('lock')} Minimum interval is {MIN_INTERVAL}s.", parse_mode='html')
                    else:
                        await ev.reply(f"{E('check')} Interval recorded as {n}s. Apply via dashboard.", parse_mode='html')
                except ValueError:
                    await ev.reply(f"{E('lock')} Not a number.", parse_mode='html')

control_bot = ControlBot()

# ─── FastAPI App ──────────────────────────────────────────────────────
app = FastAPI(title="TG Auto Control", version="1.1.0")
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

class GroupIn(BaseModel):
    account_id: int
    group_id: str
    title: str
    username: Optional[str] = None

class TemplateIn(BaseModel):
    name: str
    content: str
    is_draft: bool = False

class ScheduleIn(BaseModel):
    name: str
    account_id: int
    group_id: Optional[int] = None          # optional (broadcast_all=True me null ho sakta)
    template_id: Optional[int] = None
    message_text: Optional[str] = None
    interval_seconds: int = 60
    start_date: Optional[str] = None
    end_date: Optional[str] = None
    timezone: str = "UTC"
    broadcast_all: bool = True              # default: saare groups

@app.on_event("startup")
async def _startup():
    await init_db()
    async with AsyncSessionLocal() as db:
        res = await db.execute(select(TelegramAccount).where(
            TelegramAccount.is_active == True))  # noqa: E712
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
    if not rate_ok(ip): raise HTTPException(429, "Too many attempts. Try later.")
    res = await db.execute(select(AdminUser).where(AdminUser.username == data.username))
    user = res.scalar_one_or_none()
    if not user or not pwd_ctx.verify(data.password, user.password_hash):
        raise HTTPException(401, "Invalid credentials")
    token = sign_token(user.username)
    response.set_cookie("session_token", token, httponly=True, samesite="lax", max_age=7*24*3600)
    db.add(AuditLog(user_id=user.id, username=user.username, action="login", ip=ip))
    await db.commit()
    return {"ok": True, "user": {"username": user.username, "role": user.role}}

@app.post("/api/logout")
async def logout(response: Response):
    response.delete_cookie("session_token"); return {"ok": True}

@app.get("/api/me")
async def me(user: AdminUser = Depends(get_current_user)):
    return {"username": user.username, "role": user.role}

@app.get("/api/stats")
async def stats(user: AdminUser = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    total = (await db.execute(select(func.count(MessageDeliveryLog.id)))).scalar() or 0
    succ = (await db.execute(select(func.count(MessageDeliveryLog.id)).where(
        MessageDeliveryLog.result == "success"))).scalar() or 0
    fail = (await db.execute(select(func.count(MessageDeliveryLog.id)).where(
        MessageDeliveryLog.result == "failed"))).scalar() or 0
    act = (await db.execute(select(func.count(AutomationSchedule.id)).where(
        AutomationSchedule.status == "running"))).scalar() or 0
    paused = (await db.execute(select(func.count(AutomationSchedule.id)).where(
        AutomationSchedule.status == "paused"))).scalar() or 0
    stopped = (await db.execute(select(func.count(AutomationSchedule.id)).where(
        AutomationSchedule.status == "stopped"))).scalar() or 0
    total_sched = (await db.execute(select(func.count(AutomationSchedule.id)))).scalar() or 0
    accs = (await db.execute(select(func.count(TelegramAccount.id)).where(
        TelegramAccount.is_active == True))).scalar() or 0   # noqa: E712
    grps = (await db.execute(select(func.count(TelegramGroup.id)).where(
        TelegramGroup.is_active == True))).scalar() or 0     # noqa: E712
    grps_postable = (await db.execute(select(func.count(TelegramGroup.id)).where(
        and_(TelegramGroup.is_active == True, TelegramGroup.can_post == True)))).scalar() or 0  # noqa: E712
    return {"total_messages": total, "success": succ, "failed": fail,
            "active_schedules": act, "paused_schedules": paused,
            "stopped_schedules": stopped, "total_schedules": total_sched,
            "connected_accounts": accs, "total_groups": grps,
            "postable_groups": grps_postable,
            "uptime_seconds": int((datetime.utcnow() - APP_START).total_seconds()),
            "emergency_stop": scheduler.emergency_stop,
            "auto_sync_interval": AUTO_SYNC_INTERVAL}

@app.get("/api/accounts")
async def list_accounts(user: AdminUser = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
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

@app.get("/api/groups")
async def list_groups(user: AdminUser = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    res = await db.execute(select(TelegramGroup))
    groups = res.scalars().all()
    ares = await db.execute(select(TelegramAccount))
    amap = {a.id: a.name for a in ares.scalars().all()}
    return [{"id": g.id, "group_id": g.group_id, "title": g.title,
             "username": g.username, "can_post": g.can_post, "is_active": g.is_active,
             "account_id": g.account_id, "account_name": amap.get(g.account_id, "Unknown"),
             "last_activity": g.last_activity.isoformat() if g.last_activity else None} for g in groups]

@app.post("/api/groups")
async def create_group(data: GroupIn, user: AdminUser = Depends(get_current_user),
                       db: AsyncSession = Depends(get_db)):
    g = TelegramGroup(account_id=data.account_id, group_id=data.group_id,
                      title=data.title, username=data.username, can_post=True)
    db.add(g); await db.commit(); await db.refresh(g)
    return {"id": g.id}

@app.delete("/api/groups/{gid}")
async def delete_group(gid: int, user: AdminUser = Depends(get_current_user),
                       db: AsyncSession = Depends(get_db)):
    g = await db.get(TelegramGroup, gid)
    if not g: raise HTTPException(404, "Not found")
    await db.delete(g); await db.commit(); return {"ok": True}

@app.post("/api/groups/sync/{aid}")
async def sync_groups(aid: int, user: AdminUser = Depends(get_current_user),
                      db: AsyncSession = Depends(get_db)):
    if aid not in tg_manager.clients: raise HTTPException(400, "Account not connected")
    dialogs = await tg_manager.dialogs(aid)
    added = 0
    for d in dialogs:
        res = await db.execute(select(TelegramGroup).where(
            and_(TelegramGroup.account_id == aid, TelegramGroup.group_id == d["group_id"])))
        ex = res.scalar_one_or_none()
        if ex:
            ex.title = d["title"]; ex.can_post = d["can_post"]; ex.username = d["username"]
        else:
            db.add(TelegramGroup(account_id=aid, group_id=d["group_id"],
                                 title=d["title"], username=d["username"], can_post=d["can_post"]))
            added += 1
    await db.commit()
    return {"ok": True, "total": len(dialogs), "added": added}

@app.post("/api/groups/sync-all")
async def sync_all_groups(user: AdminUser = Depends(get_current_user),
                          db: AsyncSession = Depends(get_db)):
    """Manual trigger to sync groups of all active accounts."""
    res = await db.execute(select(TelegramAccount).where(
        TelegramAccount.is_active == True))  # noqa: E712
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

@app.get("/api/templates")
async def list_templates(user: AdminUser = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    res = await db.execute(select(MessageTemplate).order_by(desc(MessageTemplate.updated_at)))
    return [{"id": t.id, "name": t.name, "content": t.content, "is_draft": t.is_draft,
             "created_at": t.created_at.isoformat() if t.created_at else None,
             "updated_at": t.updated_at.isoformat() if t.updated_at else None} for t in res.scalars().all()]

@app.post("/api/templates")
async def create_template(data: TemplateIn, user: AdminUser = Depends(get_current_user),
                          db: AsyncSession = Depends(get_db)):
    t = MessageTemplate(name=data.name, content=data.content, is_draft=data.is_draft)
    db.add(t); await db.commit(); await db.refresh(t)
    return {"id": t.id}

@app.put("/api/templates/{tid}")
async def update_template(tid: int, data: TemplateIn,
                          user: AdminUser = Depends(get_current_user),
                          db: AsyncSession = Depends(get_db)):
    t = await db.get(MessageTemplate, tid)
    if not t: raise HTTPException(404, "Not found")
    t.name = data.name; t.content = data.content; t.is_draft = data.is_draft
    await db.commit(); return {"ok": True}

@app.delete("/api/templates/{tid}")
async def delete_template(tid: int, user: AdminUser = Depends(get_current_user),
                          db: AsyncSession = Depends(get_db)):
    t = await db.get(MessageTemplate, tid)
    if not t: raise HTTPException(404, "Not found")
    await db.delete(t); await db.commit(); return {"ok": True}

def _sdict(s, group_title=None):
    return {"id": s.id, "name": s.name, "account_id": s.account_id,
            "group_id": s.group_id, "template_id": s.template_id,
            "group_title": group_title, "message_text": s.message_text,
            "interval_seconds": s.interval_seconds,
            "start_date": s.start_date.isoformat() if s.start_date else None,
            "end_date": s.end_date.isoformat() if s.end_date else None,
            "timezone": s.timezone, "status": s.status,
            "broadcast_all": bool(s.broadcast_all),
            "next_run_at": s.next_run_at.isoformat() if s.next_run_at else None,
            "last_run_at": s.last_run_at.isoformat() if s.last_run_at else None,
            "created_at": s.created_at.isoformat() if s.created_at else None}

@app.get("/api/schedules")
async def list_schedules(user: AdminUser = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    res = await db.execute(select(AutomationSchedule).order_by(desc(AutomationSchedule.created_at)))
    scheds = res.scalars().all()
    gres = await db.execute(select(TelegramGroup))
    gmap = {g.id: g.title for g in gres.scalars().all()}
    return [_sdict(s, gmap.get(s.group_id)) for s in scheds]

@app.post("/api/schedules")
async def create_schedule(data: ScheduleIn, user: AdminUser = Depends(get_current_user),
                          db: AsyncSession = Depends(get_db)):
    if data.interval_seconds < MIN_INTERVAL:
        raise HTTPException(400, f"Interval must be ≥ {MIN_INTERVAL}s")
    s = AutomationSchedule(
        name=data.name, account_id=data.account_id, group_id=data.group_id,
        template_id=data.template_id, message_text=data.message_text,
        interval_seconds=max(data.interval_seconds, MIN_INTERVAL),
        start_date=datetime.fromisoformat(data.start_date) if data.start_date else None,
        end_date=datetime.fromisoformat(data.end_date) if data.end_date else None,
        timezone=data.timezone,
        broadcast_all=data.broadcast_all)
    db.add(s); await db.commit(); await db.refresh(s)
    return _sdict(s)

@app.put("/api/schedules/{sid}")
async def update_schedule(sid: int, data: ScheduleIn,
                          user: AdminUser = Depends(get_current_user),
                          db: AsyncSession = Depends(get_db)):
    s = await db.get(AutomationSchedule, sid)
    if not s: raise HTTPException(404, "Not found")
    if data.interval_seconds < MIN_INTERVAL:
        raise HTTPException(400, f"Interval must be ≥ {MIN_INTERVAL}s")
    s.name = data.name; s.account_id = data.account_id; s.group_id = data.group_id
    s.template_id = data.template_id; s.message_text = data.message_text
    s.interval_seconds = max(data.interval_seconds, MIN_INTERVAL)
    s.start_date = datetime.fromisoformat(data.start_date) if data.start_date else None
    s.end_date = datetime.fromisoformat(data.end_date) if data.end_date else None
    s.timezone = data.timezone
    s.broadcast_all = data.broadcast_all
    await db.commit(); return _sdict(s)

@app.delete("/api/schedules/{sid}")
async def delete_schedule(sid: int, user: AdminUser = Depends(get_current_user),
                          db: AsyncSession = Depends(get_db)):
    s = await db.get(AutomationSchedule, sid)
    if not s: raise HTTPException(404, "Not found")
    await db.delete(s); await db.commit(); return {"ok": True}

@app.post("/api/schedules/{sid}/{action}")
async def schedule_action(sid: int, action: str,
                          user: AdminUser = Depends(get_current_user),
                          db: AsyncSession = Depends(get_db)):
    s = await db.get(AutomationSchedule, sid)
    if not s: raise HTTPException(404, "Not found")
    if action == "start":
        if scheduler.emergency_stop: raise HTTPException(400, "Emergency stop active")
        acc = await db.get(TelegramAccount, s.account_id) if s.account_id else None
        if not acc or not acc.is_active:
            raise HTTPException(400, "Account not connected")
        text = s.message_text
        if not text and s.template_id:
            tpl = await db.get(MessageTemplate, s.template_id)
            if tpl: text = tpl.content
        if not text: raise HTTPException(400, "Message empty")

        if s.broadcast_all:
            cres = await db.execute(select(func.count(TelegramGroup.id)).where(
                and_(TelegramGroup.is_active == True, TelegramGroup.can_post == True)))  # noqa: E712
            if (cres.scalar() or 0) == 0:
                raise HTTPException(400, "No active postable groups. Run sync first.")
        else:
            grp = await db.get(TelegramGroup, s.group_id) if s.group_id else None
            if not grp: raise HTTPException(400, "Group not configured")

        s.status = "running"
        s.next_run_at = datetime.utcnow() + timedelta(
            seconds=max(s.interval_seconds, MIN_INTERVAL))
    elif action == "pause": s.status = "paused"
    elif action == "resume":
        s.status = "running"
        s.next_run_at = datetime.utcnow() + timedelta(
            seconds=max(s.interval_seconds, MIN_INTERVAL))
    elif action == "stop":
        s.status = "stopped"; s.next_run_at = None
    else: raise HTTPException(400, "Invalid action")
    await db.commit()
    await ws_manager.broadcast({"type": "schedule_update", "id": s.id, "status": s.status})
    return _sdict(s)

# ─── Global Start All / Stop All ──────────────────────────────────────
@app.post("/api/automation/start-all")
async def automation_start_all(user: AdminUser = Depends(get_current_user),
                                db: AsyncSession = Depends(get_db)):
    if scheduler.emergency_stop:
        raise HTTPException(400, "Emergency stop is active. Clear it first.")

    cres = await db.execute(select(func.count(TelegramGroup.id)).where(
        and_(TelegramGroup.is_active == True, TelegramGroup.can_post == True)))  # noqa: E712
    active_groups = cres.scalar() or 0

    res = await db.execute(select(AutomationSchedule).where(
        AutomationSchedule.status != "running"))
    scheds = res.scalars().all()
    started = 0; skipped = 0
    for s in scheds:
        acc = await db.get(TelegramAccount, s.account_id) if s.account_id else None
        text = s.message_text
        if not text and s.template_id:
            tpl = await db.get(MessageTemplate, s.template_id)
            if tpl: text = tpl.content
        if not acc or not acc.is_active or not text:
            skipped += 1; continue
        if s.broadcast_all and active_groups == 0:
            skipped += 1; continue
        if not s.broadcast_all:
            grp = await db.get(TelegramGroup, s.group_id) if s.group_id else None
            if not grp:
                skipped += 1; continue
        s.status = "running"
        s.next_run_at = datetime.utcnow() + timedelta(
            seconds=max(s.interval_seconds, MIN_INTERVAL))
        started += 1
    await db.commit()
    await ws_manager.broadcast({"type": "bulk_update", "action": "start", "count": started})
    return {"ok": True, "started": started, "skipped": skipped,
            "total": len(scheds), "active_groups": active_groups}

@app.post("/api/automation/stop-all")
async def automation_stop_all(user: AdminUser = Depends(get_current_user),
                               db: AsyncSession = Depends(get_db)):
    res = await db.execute(select(AutomationSchedule).where(
        AutomationSchedule.status != "stopped"))
    scheds = res.scalars().all()
    stopped = 0
    for s in scheds:
        s.status = "stopped"; s.next_run_at = None
        stopped += 1
    await db.commit()
    await ws_manager.broadcast({"type": "bulk_update", "action": "stop", "count": stopped})
    return {"ok": True, "stopped": stopped, "total": len(scheds)}

@app.get("/api/logs")
async def list_logs(user: AdminUser = Depends(get_current_user),
                    db: AsyncSession = Depends(get_db),
                    limit: int = 200, search: Optional[str] = None,
                    result: Optional[str] = None, days: Optional[int] = None):
    q = select(MessageDeliveryLog).order_by(desc(MessageDeliveryLog.created_at))
    if result: q = q.where(MessageDeliveryLog.result == result)
    if search: q = q.where(MessageDeliveryLog.message_preview.ilike(f"%{search}%"))
    if days: q = q.where(MessageDeliveryLog.created_at >= datetime.utcnow() - timedelta(days=days))
    q = q.limit(limit)
    res = await db.execute(q)
    return [{"id": l.id, "schedule_id": l.schedule_id, "account_id": l.account_id,
             "group_id": l.group_id, "group_title": l.group_title,
             "message_preview": l.message_preview, "result": l.result,
             "error": l.error, "retry_count": l.retry_count,
             "created_at": l.created_at.isoformat() if l.created_at else None}
            for l in res.scalars().all()]

@app.get("/api/analytics")
async def analytics(days: int = 7, user: AdminUser = Depends(get_current_user),
                    db: AsyncSession = Depends(get_db)):
    since = datetime.utcnow() - timedelta(days=days)
    res = await db.execute(select(MessageDeliveryLog).where(
        MessageDeliveryLog.created_at >= since))
    logs = res.scalars().all()
    by_day = {}
    for l in logs:
        key = l.created_at.strftime("%Y-%m-%d")
        b = by_day.setdefault(key, {"date": key, "success": 0, "failed": 0})
        if l.result == "success": b["success"] += 1
        else: b["failed"] += 1
    daily = sorted(by_day.values(), key=lambda x: x["date"])
    hour_ago = datetime.utcnow() - timedelta(hours=24)
    hourly = []
    for h in range(24):
        start = hour_ago + timedelta(hours=h)
        end = start + timedelta(hours=1)
        cnt = sum(1 for l in logs if start <= l.created_at < end)
        hourly.append({"hour": start.strftime("%H:00"), "count": cnt})
    return {"daily": daily, "hourly": hourly}

@app.get("/api/settings")
async def get_settings(user: AdminUser = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    res = await db.execute(select(SystemSetting))
    return {s.key: s.value for s in res.scalars().all()}

@app.put("/api/settings")
async def update_settings(data: dict, user: AdminUser = Depends(get_current_user),
                          db: AsyncSession = Depends(get_db)):
    for k, v in data.items():
        res = await db.execute(select(SystemSetting).where(SystemSetting.key == k))
        s = res.scalar_one_or_none()
        if s: s.value = str(v)
        else: db.add(SystemSetting(key=k, value=str(v)))
    await db.commit(); return {"ok": True}

@app.post("/api/emergency-stop")
async def emergency_stop(activate: bool = True,
                         user: AdminUser = Depends(get_current_user),
                         db: AsyncSession = Depends(get_db)):
    scheduler.emergency_stop = activate
    if activate:
        res = await db.execute(select(AutomationSchedule).where(
            AutomationSchedule.status == "running"))
        for s in res.scalars().all(): s.status = "paused"
        await db.commit()
    await ws_manager.broadcast({"type": "emergency_stop", "active": activate})
    return {"ok": True, "emergency_stop": activate}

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
