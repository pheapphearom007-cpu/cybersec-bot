import asyncio
from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import ContextTypes
from handlers.telegram_utils import safe_reply, safe_edit, escape_code

from services.news_service import get_latest_news
from services.cve_service import lookup_cve
from services.ip_service import lookup_ip
from services.ai_service import ask_cyber_ai
from services.crypto_service import (
    generate_password,
    check_password_strength,
    compute_hashes,
    encode_text,
    decode_text,
)
from services.network_tools_service import (
    check_ssl,
    check_headers,
    query_dns,
    calculate_cidr,
    port_info,
)
from services.cheatsheet_service import get_cheatsheet
from services.osint_service import (
    lookup_whois,
    find_subdomains,
    lookup_mac,
    check_breach,
    parse_useragent,
)
from services.ctf_service import (
    rot13,
    caesar_cipher,
    defang_indicator,
    refang_indicator,
    get_random_quiz,
)
from services.threat_service import (
    check_email_security,
    expand_short_url,
    get_cisa_zero_days,
    analyze_ioc,
    convert_epoch,
)
from services.career_service import (
    get_random_interview,
    get_roadmap,
)
from services.subscription_service import (
    subscribe_chat,
    unsubscribe_chat,
    build_daily_briefing,
)

async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Send welcome message and interactive menu."""
    welcome_text = (
        "🛡️ *Welcome to CyberSec Bot* (@phirom007\\_bot)\n"
        "Your Swiss Army Knife for Cybersecurity, Recon & Intelligence.\n\n"
        "🗂️ *Commands by Category:*\n\n"
        "🚨 *Threat Intel & Zero-Days:*\n"
        "• `/news` - Latest security news\n"
        "• `/cisa` - CISA actively exploited zero-days\n"
        "• `/cve <ID>` - Lookup CVE vulnerability\n"
        "• `/ioc <target>` - Universal IoC reputation check\n"
        "• `/pwned <email>` - Check data breaches\n\n"
        "📧 *Phishing & Email Defense:*\n"
        "• `/dmarc <domain>` - Email spoofing & SPF/DMARC audit\n"
        "• `/expand <url>` - Unshorten redirect links (bit.ly...)\n"
        "• `/defang <link>` - Sanitize malicious links\n"
        "• `/refang <link>` - Restore defanged links\n\n"
        "🌐 *Recon & Network OSINT:*\n"
        "• `/whois <domain>` - Domain registration & expiry\n"
        "• `/subdomains <domain>` - Find active subdomains\n"
        "• `/ip <target>` - IP threat info, ISP & ASN\n"
        "• `/ssl <domain>` - SSL/TLS certificate expiry\n"
        "• `/headers <url>` - Security headers audit\n"
        "• `/dns <domain>` - DNS-over-HTTPS records\n"
        "• `/port <number>` - Port & exploit reference\n"
        "• `/cidr <subnet>` - Subnet calculator\n"
        "• `/mac <address>` - Hardware vendor lookup\n"
        "• `/useragent <str>` - User-Agent analyzer\n\n"
        "🕵️ *SOC & Incident Response:*\n"
        "• `/epoch <ts>` - Convert Unix timestamp to UTC\n"
        "• _Send Any File:_ Bot calculates MD5 & SHA-256!\n\n"
        "🔐 *Cryptography & Passwords:*\n"
        "• `/genpass [len]` - Generate secure password\n"
        "• `/checkpass <pwd>` - Password strength analyzer\n"
        "• `/hash <text>` - MD5, SHA-1, SHA-256, SHA-512\n"
        "• `/encode` & `/decode` - Base64, URL, Hex\n"
        "• `/rot13` & `/caesar` - CTF ciphers\n\n"
        "💼 *Career, Quiz & Automated Alerts:*\n"
        "• `/interview [role]` - Technical interview questions\n"
        "• `/roadmap [path]` - Career guides (soc/pentest/cloud)\n"
        "• `/quiz` - Test your cybersecurity knowledge\n"
        "• `/subscribe` - Receive daily morning threat briefing\n"
        "• `/unsubscribe` - Stop daily briefings\n"
        "• `/cheat [topic]` - Cheatsheets (nmap, linux, owasp)\n"
        "• `/ask <question>` - Ask CyberSec AI\n"
    )

    keyboard = [
        [
            InlineKeyboardButton("🚨 CISA Zero-Days", callback_data="btn_cisa"),
            InlineKeyboardButton("📰 Top News", callback_data="btn_news"),
        ],
        [
            InlineKeyboardButton("🎯 Quick Quiz", callback_data="btn_quiz"),
            InlineKeyboardButton("💼 Mock Interview", callback_data="btn_interview"),
        ],
        [
            InlineKeyboardButton("🔐 Gen Password", callback_data="btn_genpass"),
            InlineKeyboardButton("🛡️ OWASP Top 10", callback_data="btn_owasp"),
        ],
    ]
    reply_markup = InlineKeyboardMarkup(keyboard)

    if update.message:
        await safe_reply(update.message, welcome_text, parse_mode="Markdown", reply_markup=reply_markup)
    elif update.callback_query and update.callback_query.message:
        await safe_reply(update.callback_query.message, welcome_text, parse_mode="Markdown", reply_markup=reply_markup)

async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await start_command(update, context)

# --- Threat Intel & Zero-Days ---
async def news_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    source = "thn"
    if context.args and "bleep" in context.args[0].lower():
        source = "bleeping"
    status_msg = await update.message.reply_text("🔄 Fetching latest security news...")
    news_text = await asyncio.to_thread(get_latest_news, source=source)
    await safe_edit(status_msg, news_text, parse_mode="Markdown", disable_web_page_preview=True)

async def cisa_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    status_msg = await update.message.reply_text("🚨 Fetching CISA Known Exploited Vulnerabilities...")
    result = await asyncio.to_thread(get_cisa_zero_days)
    await safe_edit(status_msg, result, parse_mode="Markdown", disable_web_page_preview=True)

async def cve_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/cve <CVE-ID>`\nExample: `/cve CVE-2024-3094`")
        return
    cve_id = context.args[0]
    status_msg = await safe_reply(update.message, f"🔍 Searching CVE database for `{escape_code(cve_id)}`...")
    result = await asyncio.to_thread(lookup_cve, cve_id)
    await safe_edit(status_msg, result, parse_mode="Markdown", disable_web_page_preview=True)

async def ioc_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/ioc <hash_ip_or_domain>`\nExample: `/ioc 1.1.1.1` or `/ioc 44d88612fea8a8f36de82e1278abb02f`")
        return
    result = await asyncio.to_thread(analyze_ioc, context.args[0])
    await safe_reply(update.message, result, parse_mode="Markdown", disable_web_page_preview=True)

async def pwned_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/pwned <email>`\nExample: `/pwned test@example.com`")
        return
    status_msg = await update.message.reply_text("🔎 Checking breach database...")
    result = await asyncio.to_thread(check_breach, context.args[0])
    await safe_edit(status_msg, result, parse_mode="Markdown")

# --- Phishing & Email Defense ---
async def dmarc_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/dmarc <domain>`\nExample: `/dmarc paypal.com`")
        return
    status_msg = await safe_reply(update.message, f"📧 Auditing SPF/DMARC records for `{escape_code(context.args[0])}`...")
    result = await asyncio.to_thread(check_email_security, context.args[0])
    await safe_edit(status_msg, result, parse_mode="Markdown")

async def expand_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/expand <short_url>`\nExample: `/expand https://bit.ly/3xyz`")
        return
    status_msg = await update.message.reply_text("🔗 Tracing HTTP redirects...")
    result = await asyncio.to_thread(expand_short_url, context.args[0])
    await safe_edit(status_msg, result, parse_mode="Markdown", disable_web_page_preview=True)

async def epoch_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    ts = context.args[0] if context.args else "now"
    result = convert_epoch(ts)
    await safe_reply(update.message, result, parse_mode="Markdown")

# --- Career & Interview ---
# In-memory store for active interview answers
INTERVIEW_ANSWERS = {}

async def send_interview_question(chat_target, role="soc", is_callback=False):
    item = get_random_interview(role)
    q_id = str(hash(item["q"]) % 1000000)
    INTERVIEW_ANSWERS[q_id] = item["a"]

    text = f"💼 *Cybersecurity Technical Interview ({escape_code(role.upper())})*\n━━━━━━━━━━━━━━━━━━\n\n*{item['q']}*"
    keyboard = [[InlineKeyboardButton("👁️ Reveal Answer", callback_data=f"ans_{q_id}")]]
    reply_markup = InlineKeyboardMarkup(keyboard)

    target = chat_target.message if is_callback else chat_target
    if target:
        await safe_reply(target, text, parse_mode="Markdown", reply_markup=reply_markup)

async def interview_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    role = context.args[0].lower() if context.args else "soc"
    await send_interview_question(update.message, role=role, is_callback=False)

async def roadmap_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    path = context.args[0].lower() if context.args else "soc"
    result = get_roadmap(path)
    await safe_reply(update.message, result, parse_mode="Markdown")

# --- Subscriptions & Briefings ---
async def subscribe_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    chat_id = update.effective_chat.id
    result = subscribe_chat(chat_id)
    await safe_reply(update.message, result, parse_mode="Markdown")

async def unsubscribe_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    chat_id = update.effective_chat.id
    result = unsubscribe_chat(chat_id)
    await safe_reply(update.message, result, parse_mode="Markdown")

async def briefing_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    status_msg = await update.message.reply_text("🔄 Generating threat briefing...")
    result = await asyncio.to_thread(build_daily_briefing)
    await safe_edit(status_msg, result, parse_mode="Markdown", disable_web_page_preview=True)

# --- OSINT & Network Recon ---
async def whois_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/whois <domain>`\nExample: `/whois github.com`")
        return
    domain = context.args[0]
    status_msg = await safe_reply(update.message, f"📋 Looking up WHOIS/RDAP for `{escape_code(domain)}`...")
    result = await asyncio.to_thread(lookup_whois, domain)
    await safe_edit(status_msg, result, parse_mode="Markdown")

async def subdomains_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/subdomains <domain>`\nExample: `/subdomains github.com`")
        return
    domain = context.args[0]
    status_msg = await safe_reply(update.message, f"🔎 Enumerating subdomains for `{escape_code(domain)}`...")
    result = await asyncio.to_thread(find_subdomains, domain)
    await safe_edit(status_msg, result, parse_mode="Markdown")

async def ip_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/ip <target>`\nExample: `/ip 8.8.8.8`")
        return
    target = context.args[0]
    status_msg = await safe_reply(update.message, f"🌐 Querying network intelligence for `{escape_code(target)}`...")
    result = await asyncio.to_thread(lookup_ip, target)
    await safe_edit(status_msg, result, parse_mode="Markdown", disable_web_page_preview=True)

async def ssl_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/ssl <domain>`\nExample: `/ssl github.com`")
        return
    domain = context.args[0]
    status_msg = await safe_reply(update.message, f"🔒 Checking SSL certificate for `{escape_code(domain)}`...")
    result = await asyncio.to_thread(check_ssl, domain)
    await safe_edit(status_msg, result, parse_mode="Markdown")

async def headers_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/headers <url>`\nExample: `/headers google.com`")
        return
    target_url = context.args[0]
    status_msg = await safe_reply(update.message, f"🛡️ Auditing security headers for `{escape_code(target_url)}`...")
    result = await asyncio.to_thread(check_headers, target_url)
    await safe_edit(status_msg, result, parse_mode="Markdown")

async def dns_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/dns <domain>`\nExample: `/dns cloudflare.com`")
        return
    domain = context.args[0]
    status_msg = await safe_reply(update.message, f"🌐 Querying DNS records for `{escape_code(domain)}`...")
    result = await asyncio.to_thread(query_dns, domain)
    await safe_edit(status_msg, result, parse_mode="Markdown")

async def port_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/port <number>`\nExample: `/port 445`")
        return
    result = port_info(context.args[0])
    await safe_reply(update.message, result, parse_mode="Markdown")

async def cidr_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/cidr <subnet>`\nExample: `/cidr 192.168.1.0/24`")
        return
    result = calculate_cidr(context.args[0])
    await safe_reply(update.message, result, parse_mode="Markdown")

async def mac_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/mac <address>`\nExample: `/mac 00:1A:2B:3C:4D:5E`")
        return
    result = await asyncio.to_thread(lookup_mac, context.args[0])
    await safe_reply(update.message, result, parse_mode="Markdown")

async def useragent_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/useragent <string>`")
        return
    result = parse_useragent(" ".join(context.args))
    await safe_reply(update.message, result, parse_mode="Markdown")

# --- Crypto & Utilities ---
async def genpass_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    length = 16
    if context.args:
        try: length = int(context.args[0])
        except ValueError: pass
    result = generate_password(length)
    await safe_reply(update.message, result, parse_mode="Markdown")

async def checkpass_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/checkpass <password>`\nExample: `/checkpass Tr0ub4dor&3`")
        return
    result = check_password_strength(" ".join(context.args))
    await safe_reply(update.message, result, parse_mode="Markdown")

async def hash_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/hash <text>`\nExample: `/hash admin123`")
        return
    result = compute_hashes(" ".join(context.args))
    await safe_reply(update.message, result, parse_mode="Markdown")

async def encode_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if len(context.args) < 2:
        await safe_reply(update.message, "⚠️ Usage: `/encode <base64|url|hex> <text>`")
        return
    result = encode_text(context.args[0], " ".join(context.args[1:]))
    await safe_reply(update.message, result, parse_mode="Markdown")

async def decode_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if len(context.args) < 2:
        await safe_reply(update.message, "⚠️ Usage: `/decode <base64|url|hex> <text>`")
        return
    result = decode_text(context.args[0], " ".join(context.args[1:]))
    await safe_reply(update.message, result, parse_mode="Markdown")

async def defang_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/defang <url_or_ip>`\nExample: `/defang https://malicious-site.com`")
        return
    result = defang_indicator(context.args[0])
    await safe_reply(update.message, result, parse_mode="Markdown")

async def refang_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/refang <indicator>`\nExample: `/refang hxxps[://]evil[.]com`")
        return
    result = refang_indicator(context.args[0])
    await safe_reply(update.message, result, parse_mode="Markdown")

async def rot13_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/rot13 <text>`\nExample: `/rot13 cvat`")
        return
    result = rot13(" ".join(context.args))
    await safe_reply(update.message, result, parse_mode="Markdown")

async def caesar_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if len(context.args) < 2:
        await safe_reply(update.message, "⚠️ Usage: `/caesar <shift> <text>`\nExample: `/caesar 3 Attack at dawn`")
        return
    try: shift = int(context.args[0])
    except ValueError:
        await safe_reply(update.message, "⚠️ Shift must be a number! Example: `/caesar 3 hello`")
        return
    result = caesar_cipher(" ".join(context.args[1:]), shift)
    await safe_reply(update.message, result, parse_mode="Markdown")

async def cheat_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    result = get_cheatsheet(context.args[0] if context.args else "")
    await safe_reply(update.message, result, parse_mode="Markdown")

async def ask_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await safe_reply(update.message, "⚠️ Usage: `/ask <Question>`")
        return
    status_msg = await update.message.reply_text("🤖 Consulting CyberSec AI...")
    answer = await asyncio.to_thread(ask_cyber_ai, " ".join(context.args))
    await safe_edit(status_msg, answer, parse_mode="Markdown")

# --- Quiz ---
async def send_quiz(chat_target, is_callback=False):
    q_data = get_random_quiz()
    question = q_data["q"]
    options = q_data["options"]
    correct_idx = q_data["correct"]

    text = f"🎯 *CyberSecurity Quiz*\n━━━━━━━━━━━━━━━━━━\n\n*{question}*"
    buttons = []
    for idx, opt in enumerate(options):
        is_correct = 1 if idx == correct_idx else 0
        buttons.append([InlineKeyboardButton(f"{chr(65+idx)}. {opt}", callback_data=f"qz_{is_correct}_{correct_idx}")])

    reply_markup = InlineKeyboardMarkup(buttons)
    target = chat_target.message if is_callback else chat_target
    if target:
        await safe_reply(target, text, parse_mode="Markdown", reply_markup=reply_markup)

async def quiz_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await send_quiz(update.message, is_callback=False)

# --- Callbacks ---
async def button_callback_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    if not query:
        return
    await query.answer()
    if not query.message:
        return
    data = query.data or ""

    if data == "btn_news":
        news_text = await asyncio.to_thread(get_latest_news, source="thn")
        await safe_reply(query.message, news_text, parse_mode="Markdown", disable_web_page_preview=True)
    elif data == "btn_cisa":
        cisa_text = await asyncio.to_thread(get_cisa_zero_days)
        await safe_reply(query.message, cisa_text, parse_mode="Markdown", disable_web_page_preview=True)
    elif data == "btn_genpass":
        res = generate_password(16)
        await safe_reply(query.message, res, parse_mode="Markdown")
    elif data == "btn_owasp":
        res = get_cheatsheet("owasp")
        await safe_reply(query.message, res, parse_mode="Markdown")
    elif data == "btn_quiz":
        await send_quiz(query, is_callback=True)
    elif data == "btn_interview":
        await send_interview_question(query, role="soc", is_callback=True)
    elif data.startswith("ans_"):
        q_id = data.split("_", 1)[1]
        model_answer = INTERVIEW_ANSWERS.get(q_id, "Answer record expired.")
        await safe_reply(query.message, model_answer, parse_mode="Markdown")
    elif data.startswith("qz_"):
        parts = data.split("_")
        if len(parts) < 3:
            return
        is_correct = parts[1] == "1"
        try:
            correct_idx = int(parts[2])
        except ValueError:
            return
        letter = chr(65 + correct_idx)
        if is_correct:
            result_text = f"🎉 *Correct!* You nailed it! Option *{letter}* is the right answer."
        else:
            result_text = f"❌ *Incorrect.* The correct answer was *{letter}*."
        keyboard = [[InlineKeyboardButton("Next Question ➡️", callback_data="btn_quiz")]]
        await safe_reply(query.message, result_text, parse_mode="Markdown", reply_markup=InlineKeyboardMarkup(keyboard))
