"""Windows VMware 호스트에서 실행하는 VMGuard Discord 알림 및 복원 승인 봇."""
import argparse
import asyncio
import json
import logging
from logging.handlers import RotatingFileHandler
import re
import time
from pathlib import Path

import discord
import pyotp

from vmguard import HERE, Guard, file_lock, load_config

log = logging.getLogger("vmguard.discord")
RETRY = "VMGuard 작업이 진행 중입니다. 잠시 후 다시 시도하세요."
EXPIRED = "이 복원 요청은 현재 유효하지 않습니다."


class Recovery:
    def __init__(self, guard, authenticators, clock=time.time):
        self.guard = guard
        self.authenticators = authenticators
        self.clock = clock

    def current(self, message_id):
        incident = self.guard.state["incident"]
        if (self.guard.state["locked"] or self.guard.state["pending"] or not incident
                or incident["status"] != "pending" or incident["message_id"] != message_id
                or not incident["target"]):
            return None
        return incident

    def approve(self, message_id, incident_id, admin_id, code):
        authenticator = self.authenticators.get(admin_id)
        if authenticator is None:
            return "복원 권한이 없습니다."
        try:
            with file_lock(self.guard.data / "op.lock"):
                return self.approve_locked(message_id, incident_id, admin_id, authenticator, code)
        except TimeoutError:
            return RETRY

    def approve_locked(self, message_id, incident_id, admin_id, authenticator, code):
        guard = self.guard
        guard.load_state()
        incident = self.current(message_id)
        if not incident or incident["id"] != incident_id:
            return EXPIRED

        now = int(self.clock())
        admin = str(admin_id)
        attempts = [t for t in guard.state["otp_attempts"].get(admin, []) if t > now - 300]
        if len(attempts) >= 5:
            return "입력 횟수를 초과했습니다. 5분 후 다시 시도하세요."
        guard.state["otp_attempts"][admin] = attempts + [now]
        guard.save_state()

        step = now // 30
        if (not re.fullmatch(r"[0-9]{6}", code)
                or step <= guard.state["otp_steps"].get(admin, -1)
                or not authenticator.verify(code, for_time=now)):
            return "OTP가 유효하지 않거나 이미 사용되었습니다."

        target = incident["target"]
        snapshots = dict(guard.backups())
        if target not in snapshots or snapshots[target] > incident["onset"]:
            return "승인한 백업을 확인할 수 없습니다. Windows 호스트에서 사건을 확인하세요."
        guard.state["otp_steps"][admin] = step
        incident.update(status="restoring", approved_by=admin, approved_at=now)
        guard.save_state()
        log.warning("복원 승인: 사건 %s, 관리자 %s", incident_id, admin)
        try:
            guard.restore_to(target)
        except Exception as exc:
            incident["status"] = "failed"
            guard.save_state()
            log.error("복원 실패: 사건 %s (%s)", incident_id, type(exc).__name__)
            return "복원에 실패했습니다. Windows 호스트에서 VM 상태와 사건을 확인하세요."
        incident["status"] = "restored"
        guard.save_state()
        log.warning("복원 성공: 사건 %s", incident_id)
        return "승인한 스냅샷으로 복원을 완료했습니다."


class RecoveryModal(discord.ui.Modal, title="VMGuard 복원 승인"):
    otp = discord.ui.Label(
        text="Google Authenticator 6자리 코드",
        component=discord.ui.TextInput(min_length=6, max_length=6),
    )

    def __init__(self, bot, message_id, incident_id, admin_id):
        super().__init__(timeout=120)
        self.bot, self.message_id, self.incident_id, self.admin_id = bot, message_id, incident_id, admin_id

    async def on_submit(self, interaction):
        if not self.bot.is_admin(interaction) or interaction.user.id != self.admin_id:
            await interaction.response.send_message("복원 권한이 없습니다.", ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        try:
            result = await asyncio.to_thread(
                self.bot.recovery.approve, self.message_id, self.incident_id,
                self.admin_id, self.otp.component.value,
            )
        except Exception as exc:
            log.error("승인 처리 오류 (%s)", type(exc).__name__)
            result = "승인 결과를 확인할 수 없습니다. 호스트에서 사건 상태를 확인하세요."
        await interaction.followup.send(result, ephemeral=True)


class RecoveryView(discord.ui.View):
    def __init__(self, bot):
        super().__init__(timeout=None)
        self.bot = bot

    @discord.ui.button(label="복원 승인", style=discord.ButtonStyle.danger, custom_id="vmguard:approve:v1")
    async def approve(self, interaction, button):
        if not self.bot.is_admin(interaction):
            await interaction.response.send_message("복원 권한이 없습니다.", ephemeral=True)
            return
        try:
            incident = await asyncio.to_thread(self.bot.read_incident, interaction.message.id)
        except TimeoutError:
            await interaction.response.send_message(RETRY, ephemeral=True)
            return
        if not incident:
            await interaction.response.send_message(EXPIRED, ephemeral=True)
            return
        await interaction.response.send_modal(
            RecoveryModal(self.bot, interaction.message.id, incident["id"], interaction.user.id)
        )


class RecoveryBot(discord.Client):
    def __init__(self, recovery, guild_id, channel_id):
        super().__init__(intents=discord.Intents.none(), allowed_mentions=discord.AllowedMentions.none())
        self.recovery, self.guild_id, self.channel_id = recovery, guild_id, channel_id
        self.guard = recovery.guard
        self.notification_task = None

    async def setup_hook(self):
        self.add_view(RecoveryView(self))
        self.notification_task = asyncio.create_task(self.notify_loop())

    async def close(self):
        if self.notification_task is not None:
            self.notification_task.cancel()
            await asyncio.gather(self.notification_task, return_exceptions=True)
        await super().close()

    def is_admin(self, interaction):
        return (interaction.guild_id == self.guild_id and interaction.channel_id == self.channel_id
                and interaction.user.id in self.recovery.authenticators)

    def read_incident(self, message_id):
        with file_lock(self.guard.data / "op.lock"):
            self.guard.load_state()
            return self.recovery.current(message_id)

    def pending_notice(self):
        with file_lock(self.guard.data / "op.lock"):
            self.guard.load_state()
            incident = self.guard.state["incident"]
            if incident and incident["status"] == "pending" and incident["message_id"] is None:
                return "incident", incident
            for warning in self.guard.state["discord_warnings"]:
                if not warning["sent"]:
                    return "warning", warning
        return None

    def mark_sent(self, kind, notice_id, message_id):
        with file_lock(self.guard.data / "op.lock"):
            self.guard.load_state()
            if kind == "incident":
                incident = self.guard.state["incident"]
                if incident and incident["id"] == notice_id:
                    incident["message_id"] = message_id
            else:
                for warning in self.guard.state["discord_warnings"]:
                    if warning["id"] == notice_id:
                        warning["sent"] = True
                        break
            self.guard.save_state()

    async def notify_loop(self):
        await self.wait_until_ready()
        delivery = None
        while True:
            delay = 3
            try:
                if delivery:
                    await asyncio.to_thread(self.mark_sent, *delivery)
                    delivery = None
                pending = await asyncio.to_thread(self.pending_notice)
                if pending:
                    kind, notice = pending
                    channel = await self.fetch_channel(self.channel_id)
                    if not isinstance(channel, discord.TextChannel) or channel.guild.id != self.guild_id:
                        raise ValueError("Discord 채널 설정을 확인하세요.")
                    message = await self.send_notice(channel, kind, notice)
                    delivery = kind, notice["id"], message.id
                    await asyncio.to_thread(self.mark_sent, *delivery)
                    delivery = None
            except TimeoutError:
                pass
            except Exception as exc:
                log.error("Discord 알림 처리 오류 (%s)", type(exc).__name__)
                delay = 15
            await asyncio.sleep(delay)

    async def send_notice(self, channel, kind, notice):
        if kind == "warning":
            return await channel.send(f"⚠️ VMGuard 보안 경고 · {notice['label']}")
        text = (f"🚨 **VMGuard 보안 이슈 · {notice['label']}**\n"
                f"사건 `{notice['id']}` · 감지 <t:{notice['detected_at']}:F>\n"
                "검토 중에는 자동 백업 교체가 보류됩니다.\n")
        target = notice["target"]
        if target is None:
            return await channel.send(text + "침입 추정 시점 이전의 복원 후보가 없습니다. 호스트에서 확인하세요.")
        target = discord.utils.escape_markdown(target, ignore_links=False)
        return await channel.send(
            text + f"복원 후보 **{target}**\n복원하면 이 시점 이후 VM 변경 사항이 사라집니다.",
            view=RecoveryView(self),
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=HERE / "config.json")
    parser.add_argument("--discord-config", type=Path, default=HERE / "discord-secret.json")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("discord").setLevel(logging.WARNING)
    cfg = load_config(args.config)
    if not cfg["discord_approval"]:
        raise SystemExit("VMGuard에서 discord_approval을 활성화하세요.")
    try:
        settings = json.loads(args.discord_config.read_text(encoding="utf-8-sig"))
        token = settings["token"]
        guild_id, channel_id = int(settings["guild_id"]), int(settings["channel_id"])
        keys = {int(user): key for user, key in settings["admin_totp"].items()}
        if (not isinstance(token, str) or not token.strip() or min(guild_id, channel_id) <= 0 or not keys
                or min(keys) <= 0 or not all(re.fullmatch(r"[A-Z2-7]{32}", key) for key in keys.values())
                or len(set(keys.values())) != len(keys)):
            raise ValueError
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        raise SystemExit("Discord 설정 파일의 토큰, 서버·채널 ID, 관리자 ID와 개별 OTP 키를 확인하세요.") from None
    guard = Guard(cfg)
    recovery = Recovery(guard, {user: pyotp.TOTP(key) for user, key in keys.items()})
    try:
        with file_lock(guard.data / "discord.lock"):
            handler = RotatingFileHandler(guard.data / "discord-recovery.log", maxBytes=2_000_000,
                                          backupCount=3, encoding="utf-8")
            handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
            log.addHandler(handler)
            RecoveryBot(recovery, guild_id, channel_id).run(token, log_handler=None)
    except TimeoutError:
        raise SystemExit("이 VMGuard의 Discord 봇이 이미 실행 중입니다.") from None
    except discord.LoginFailure:
        raise SystemExit("Discord 봇 토큰으로 로그인할 수 없습니다.") from None


if __name__ == "__main__":
    main()
