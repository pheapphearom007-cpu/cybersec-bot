import logging
from typing import Optional
from telegram.error import BadRequest

logger = logging.getLogger("CyberSecBot")

MAX_MESSAGE_LENGTH = 4000


def truncate_message(text: str, limit: int = MAX_MESSAGE_LENGTH) -> str:
    """Truncate text to fit safely within Telegram's 4096-character limit."""
    if len(text) <= limit:
        return text
    suffix = "\n\n(Message truncated)"
    return text[: limit - len(suffix)] + suffix


def escape_code(text: str) -> str:
    """Make dynamic text safe inside Telegram Markdown inline code spans (`...`)."""
    return str(text).replace("`", "'")


def _is_parse_error(exc: BadRequest) -> bool:
    msg = str(exc).lower()
    return "can't parse entities" in msg or "parse entities" in msg or "entity" in msg


async def safe_reply(target, text: str, parse_mode: Optional[str] = "Markdown", **kwargs):
    """Reply to a Message with truncation and plain-text fallback on Markdown errors."""
    text = truncate_message(text)
    if not parse_mode:
        return await target.reply_text(text, **kwargs)
    try:
        return await target.reply_text(text, parse_mode=parse_mode, **kwargs)
    except BadRequest as exc:
        if _is_parse_error(exc):
            logger.warning("Markdown parse failed in reply_text, retrying as plain text: %s", exc)
            return await target.reply_text(text, **kwargs)
        raise


async def safe_edit(message, text: str, parse_mode: Optional[str] = "Markdown", **kwargs):
    """Edit a Message with truncation and plain-text fallback on Markdown errors."""
    text = truncate_message(text)
    if not parse_mode:
        try:
            return await message.edit_text(text, **kwargs)
        except BadRequest as exc:
            if "message is not modified" in str(exc).lower():
                return message
            raise
    try:
        return await message.edit_text(text, parse_mode=parse_mode, **kwargs)
    except BadRequest as exc:
        msg = str(exc).lower()
        if "message is not modified" in msg:
            return message
        if _is_parse_error(exc):
            logger.warning("Markdown parse failed in edit_text, retrying as plain text: %s", exc)
            return await message.edit_text(text, **kwargs)
        raise


async def safe_send(bot, chat_id: int, text: str, parse_mode: Optional[str] = "Markdown", **kwargs):
    """Send a message via Bot with truncation and plain-text fallback on Markdown errors."""
    text = truncate_message(text)
    if not parse_mode:
        return await bot.send_message(chat_id=chat_id, text=text, **kwargs)
    try:
        return await bot.send_message(chat_id=chat_id, text=text, parse_mode=parse_mode, **kwargs)
    except BadRequest as exc:
        if _is_parse_error(exc):
            logger.warning("Markdown parse failed in send_message, retrying as plain text: %s", exc)
            return await bot.send_message(chat_id=chat_id, text=text, **kwargs)
        raise
