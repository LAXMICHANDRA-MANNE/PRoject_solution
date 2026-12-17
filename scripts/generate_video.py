"""
Render a 1080p animated cinematic explainer video for the BFSI-01 Smart Data Masking System.

Outputs: media/saffron_masking_explainer.mp4
Pipeline:
  1. Generate per-scene voiceover clips via macOS `say` and measure exact durations.
  2. Synthesize a subtle ambient synth chord bed via NumPy and mix with narration.
  3. Render 1920x1080 @ 30fps frames with smooth cubic easing, animated pipeline diagrams,
     live SQL transformation, 3-role comparison cards, and benchmark visualizations.
  4. Pipe raw RGB frames directly into FFmpeg H.264 + AAC muxer.
"""

from __future__ import annotations

import math
import shutil
import subprocess
import sys
import wave
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Tuple

import numpy as np
from PIL import Image, ImageDraw, ImageFont

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MEDIA_DIR = PROJECT_ROOT / "media"
OUTPUT_MP4 = MEDIA_DIR / "saffron_masking_explainer.mp4"
TMP_DIR = Path("/tmp/saffron_video_tmp")

WIDTH, HEIGHT = 1920, 1080
FPS = 30

FONT_BOLD = "/Library/Fonts/Inter_FXH-Bold.ttf"
FONT_REG = "/Library/Fonts/Inter_FXH-Regular.ttf"
FONT_MONO = "/System/Library/Fonts/SFNSMono.ttf"

# Color palette (RGB)
BG_DARK = (7, 11, 20)
SURFACE = (15, 23, 42)
SURFACE_ALT = (22, 33, 58)
BORDER = (40, 56, 88)
TEXT_PRIMARY = (248, 250, 252)
TEXT_MUTED = (148, 163, 184)
CYAN = (56, 189, 248)
INDIGO = (129, 140, 248)
EMERALD = (52, 211, 153)
AMBER = (251, 191, 36)
CRIMSON = (244, 63, 94)


def ease_out_cubic(t: float) -> float:
    t = max(0.0, min(1.0, t))
    return 1.0 - (1.0 - t) ** 3


def ease_in_out(t: float) -> float:
    t = max(0.0, min(1.0, t))
    return 3 * t * t - 2 * t * t * t


def lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * max(0.0, min(1.0, t))


def lerp_color(c1: Tuple[int, int, int], c2: Tuple[int, int, int], t: float) -> Tuple[int, int, int]:
    t = max(0.0, min(1.0, t))
    return (
        int(c1[0] + (c2[0] - c1[0]) * t),
        int(c1[1] + (c2[1] - c1[1]) * t),
        int(c1[2] + (c2[2] - c1[2]) * t),
    )


def load_font(path: str, size: int) -> ImageFont.FreeTypeFont:
    try:
        return ImageFont.truetype(path, size)
    except OSError:
        return ImageFont.load_default()


FONTS: Dict[Tuple[str, int], ImageFont.FreeTypeFont] = {}


def get_font(kind: str, size: int) -> ImageFont.FreeTypeFont:
    key = (kind, size)
    if key not in FONTS:
        path = {"bold": FONT_BOLD, "reg": FONT_REG, "mono": FONT_MONO}[kind]
        FONTS[key] = load_font(path, size)
    return FONTS[key]


def build_base_background() -> np.ndarray:
    """Precompute a dark radial-gradient studio canvas with subtle coordinate grid."""
    y, x = np.mgrid[0:HEIGHT, 0:WIDTH].astype(np.float32)
    cx, cy = WIDTH * 0.5, HEIGHT * 0.42
    dist = np.sqrt(((x - cx) / WIDTH) ** 2 + ((y - cy) / HEIGHT) ** 2)
    vignette = np.clip(1.0 - dist * 1.15, 0.0, 1.0)

    r = (BG_DARK[0] + 10 * vignette).astype(np.uint8)
    g = (BG_DARK[1] + 20 * vignette).astype(np.uint8)
    b = (BG_DARK[2] + 42 * vignette).astype(np.uint8)
    canvas = np.stack([r, g, b], axis=-1)

    # Subtle 60px tech grid lines
    canvas[::60, :, :] = np.clip(canvas[::60, :, :].astype(np.int16) + 8, 0, 255).astype(np.uint8)
    canvas[:, ::60, :] = np.clip(canvas[:, ::60, :].astype(np.int16) + 8, 0, 255).astype(np.uint8)
    return canvas


BASE_BG = build_base_background()


def draw_rounded_card(
    draw: ImageDraw.ImageDraw,
    xy: Tuple[int, int, int, int],
    radius: int = 18,
    fill: Tuple[int, int, int] = SURFACE,
    outline: Tuple[int, int, int] = BORDER,
    width: int = 2,
) -> None:
    draw.rounded_rectangle(xy, radius=radius, fill=fill, outline=outline, width=width)


def draw_pill(
    draw: ImageDraw.ImageDraw,
    x: int,
    y: int,
    text: str,
    accent: Tuple[int, int, int] = CYAN,
    bg: Tuple[int, int, int] = SURFACE_ALT,
    font_size: int = 22,
) -> int:
    font = get_font("bold", font_size)
    bbox = draw.textbbox((0, 0), text, font=font)
    tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    pad_x, pad_y = 22, 11
    draw.rounded_rectangle(
        (x, y, x + tw + pad_x * 2, y + th + pad_y * 2),
        radius=999,
        fill=bg,
        outline=accent,
        width=2,
    )
    draw.text((x + pad_x, y + pad_y - 2), text, font=font, fill=accent)
    return x + tw + pad_x * 2


def draw_header_bar(
    draw: ImageDraw.ImageDraw,
    chapter_num: str,
    chapter_title: str,
    scene_p: float,
) -> None:
    alpha = ease_out_cubic(min(1.0, scene_p / 0.15))
    c_accent = lerp_color(BG_DARK, CYAN, alpha)
    c_text = lerp_color(BG_DARK, TEXT_MUTED, alpha)
    draw.text((90, 52), f"{chapter_num}  //  {chapter_title.upper()}", font=get_font("mono", 22), fill=c_accent)
    draw.text((WIDTH - 410, 52), "BFSI-01  |  SAFFRON BANK LTD", font=get_font("mono", 20), fill=c_text)
    draw.line((90, 92, WIDTH - 90, 92), fill=BORDER, width=1)


def draw_footer_progress(
    draw: ImageDraw.ImageDraw,
    global_p: float,
    subtitle: str,
) -> None:
    # Subtle cinematic subtitle bar + timeline progress
    draw.rectangle((0, HEIGHT - 76, WIDTH, HEIGHT), fill=(5, 8, 15))
    draw.line((0, HEIGHT - 76, WIDTH, HEIGHT - 76), fill=BORDER, width=1)
    if subtitle:
        font = get_font("reg", 24)
        bbox = draw.textbbox((0, 0), subtitle, font=font)
        tw = bbox[2] - bbox[0]
        draw.text(((WIDTH - tw) // 2, HEIGHT - 54), subtitle, font=font, fill=TEXT_PRIMARY)
    bar_w = int(WIDTH * max(0.0, min(1.0, global_p)))
    draw.rectangle((0, HEIGHT - 6, bar_w, HEIGHT), fill=CYAN)


def draw_ambient_particles(draw: ImageDraw.ImageDraw, t_sec: float) -> None:
    for i in range(18):
        px = int((i * 137 + t_sec * (18 + (i % 5) * 6)) % WIDTH)
        py = int((i * 89 + math.sin(t_sec * 0.8 + i) * 35) % (HEIGHT - 100))
        r = 2 + (i % 3)
        color = CYAN if i % 2 == 0 else INDIGO
        col = lerp_color(BG_DARK, color, 0.25 + 0.15 * math.sin(t_sec * 1.5 + i))
        draw.ellipse((px - r, py - r, px + r, py + r), fill=col)


# ---------------------------------------------------------------------------
# Scene Renderers
# ---------------------------------------------------------------------------

def render_scene_1(img: Image.Image, draw: ImageDraw.ImageDraw, p: float, t_sec: float) -> None:
    """Title & Hook."""
    draw_ambient_particles(draw, t_sec)
    # Center glowing shield emblem
    cx, cy = WIDTH // 2, 275
    pulse = 1.0 + 0.06 * math.sin(t_sec * 3.0)
    r_outer = int(88 * pulse * ease_out_cubic(min(1.0, p / 0.25)))
    if r_outer > 4:
        draw.ellipse((cx - r_outer, cy - r_outer, cx + r_outer, cy + r_outer), outline=CYAN, width=3)
        r_inner = int(r_outer * 0.72)
        draw.ellipse((cx - r_inner, cy - r_inner, cx + r_inner, cy + r_inner), fill=SURFACE_ALT, outline=INDIGO, width=2)
        draw.text((cx - 34, cy - 22), "PII", font=get_font("bold", 40), fill=CYAN)

    # Pill tag
    t_badge = ease_out_cubic(min(1.0, max(0.0, (p - 0.08) / 0.22)))
    if t_badge > 0.05:
        y_off = int((1.0 - t_badge) * 25)
        label = "ZENITH '26  ·  PROBLEM STATEMENT BFSI-01  ·  TEAM REIGNS"
        f = get_font("mono", 22)
        tw = draw.textbbox((0, 0), label, font=f)[2]
        draw_pill(draw, (WIDTH - tw - 44) // 2, 400 + y_off, label, accent=CYAN, font_size=22)

    # Main kinetic title
    t_title = ease_out_cubic(min(1.0, max(0.0, (p - 0.16) / 0.28)))
    if t_title > 0.02:
        y_off = int((1.0 - t_title) * 40)
        title = "Smart Data Masking System"
        f_title = get_font("bold", 82)
        tw = draw.textbbox((0, 0), title, font=f_title)[2]
        draw.text(((WIDTH - tw) // 2, 485 + y_off), title, font=f_title, fill=lerp_color(BG_DARK, TEXT_PRIMARY, t_title))

    t_sub = ease_out_cubic(min(1.0, max(0.0, (p - 0.28) / 0.25)))
    if t_sub > 0.02:
        sub = "Database-Agnostic Dynamic PII Protection at Query Execution Time"
        f_sub = get_font("reg", 34)
        tw = draw.textbbox((0, 0), sub, font=f_sub)[2]
        draw.text(((WIDTH - tw) // 2, 595), sub, font=f_sub, fill=lerp_color(BG_DARK, TEXT_MUTED, t_sub))

    # Bottom metric pills
    pills = [
        ("9 Bank Tables", CYAN),
        ("129,260 Rows", EMERALD),
        ("SQLite · Postgres · MySQL", INDIGO),
        ("Zero DB Mutations", AMBER),
    ]
    start_x = 290
    for idx, (text_val, col) in enumerate(pills):
        tp = ease_out_cubic(min(1.0, max(0.0, (p - (0.38 + idx * 0.08)) / 0.22)))
        if tp > 0.05:
            y_slide = int((1.0 - tp) * 35)
            end_x = draw_pill(draw, start_x, 710 + y_slide, text_val, accent=col, font_size=24)
            start_x = end_x + 28


def render_scene_2(img: Image.Image, draw: ImageDraw.ImageDraw, p: float, t_sec: float) -> None:
    """The Problem: Raw PII leaks on shared bank DB."""
    draw_header_bar(draw, "01", "The Operational Risk", p)

    # Left: Saffron Bank Database card
    t_left = ease_out_cubic(min(1.0, p / 0.25))
    lx = int(lerp(-400, 110, t_left))
    draw_rounded_card(draw, (lx, 180, lx + 500, 860), outline=INDIGO, width=2)
    draw.text((lx + 34, 215), "saffron_bank.db", font=get_font("bold", 34), fill=TEXT_PRIMARY)
    draw.text((lx + 34, 260), "Shared Core Banking Database", font=get_font("reg", 22), fill=TEXT_MUTED)

    sample_fields = [
        ("cards.CARD_NO", "4111 1111 5465 5149", CRIMSON),
        ("kyc_records.aadhaar_no", "2511 2909 9946", CRIMSON),
        ("kyc_records.pan_no", "OFSPG0000G", CRIMSON),
        ("accounts.curr_bal", "INR 1,27,332.31", AMBER),
        ("loan_applications.col_7", "QWNPS0000H (Hidden!)", CRIMSON),
        ("support_tickets.ticket_text", "Card 5105105184750255...", AMBER),
    ]
    for idx, (k, v, col) in enumerate(sample_fields):
        sy = 330 + idx * 82
        draw_rounded_card(draw, (lx + 30, sy, lx + 470, sy + 68), radius=12, fill=SURFACE_ALT, outline=BORDER, width=1)
        draw.text((lx + 48, sy + 10), k, font=get_font("mono", 18), fill=TEXT_MUTED)
        draw.text((lx + 48, sy + 34), v, font=get_font("mono", 20), fill=col)

    # Animated leak packets flowing from DB to right-hand Problem cards
    for pkt_i in range(4):
        prog = ((t_sec * 0.65) + pkt_i * 0.25) % 1.0
        px = int(lerp(620, 820, prog))
        py = 360 + pkt_i * 115
        draw.line((620, py, 820, py), fill=(65, 25, 42), width=3)
        draw.ellipse((px - 8, py - 8, px + 8, py + 8), fill=CRIMSON)

    # Right: Root Causes P1, P2, P3
    causes = [
        ("P1  //  NO ROLE-BASED COLUMN CONTROL", "Support & analysts query raw Aadhaar, PAN, and balances without column isolation.", CRIMSON),
        ("P2  //  MANUAL TAGGING MISSES HIDDEN PII", "Abbreviated columns (pita_nm), generic columns (col_7), and Hinglish tickets slip past.", AMBER),
        ("P3  //  DB COPIES & APP LOGIC CAUSE DRIFT", "Duplicating databases or hardcoding masks per app is brittle and leaves bypass paths.", INDIGO),
    ]
    for idx, (head, body, col) in enumerate(causes):
        tp = ease_out_cubic(min(1.0, max(0.0, (p - (0.18 + idx * 0.16)) / 0.24)))
        if tp > 0.02:
            rx = int(lerp(WIDTH + 100, 835, tp))
            ry = 200 + idx * 215
            draw_rounded_card(draw, (rx, ry, rx + 975, ry + 185), outline=col, width=2)
            draw.text((rx + 32, ry + 26), head, font=get_font("mono", 23), fill=col)
            # Word wrap body
            words = body.split()
            line1, line2 = [], []
            for w in words:
                if len(" ".join(line1 + [w])) < 58:
                    line1.append(w)
                else:
                    line2.append(w)
            draw.text((rx + 32, ry + 78), " ".join(line1), font=get_font("reg", 27), fill=TEXT_PRIMARY)
            if line2:
                draw.text((rx + 32, ry + 116), " ".join(line2), font=get_font("reg", 27), fill=TEXT_PRIMARY)


def render_scene_3(img: Image.Image, draw: ImageDraw.ImageDraw, p: float, t_sec: float) -> None:
    """Automated PII Scanner + Non-Null Sampling + F1=1.000."""
    draw_header_bar(draw, "02", "Automated PII Discovery Engine (src/scanner)", p)

    # Left card: Schema Scan Matrix with moving radar beam
    draw_rounded_card(draw, (90, 150, 1210, 910), outline=CYAN, width=2)
    draw.text((125, 180), "Non-Null Sampling  (WHERE col IS NOT NULL LIMIT 200)  +  Validators", font=get_font("mono", 22), fill=CYAN)

    rows = [
        ("cards.CARD_NO", "Luhn mod-10 + Name", "PII_CARD", "99%", CRIMSON, 0.15),
        ("kyc_records.pan_no", "PAN [A-Z]{5}[0-9]{4}[A-Z]", "PII_GOV_ID", "99%", CRIMSON, 0.22),
        ("kyc_records.aadhaar_no", "12-Digit Pattern", "PII_GOV_ID", "97%", CRIMSON, 0.29),
        ("loan_applications.col_7", "Generic Name -> Value Scan!", "PII_GOV_ID", "99%", EMERALD, 0.36),
        ("customers.pita_nm", "Hinglish Alias Heuristic", "PII_IDENTITY", "85%", INDIGO, 0.43),
        ("international_customers.ssn", "US SSN 900-999 Range", "PII_GOV_ID", "99%", CRIMSON, 0.50),
        ("support_tickets.ticket_text", "Inline Hinglish + Card Scan", "TEXT_EMBEDDED_PII", "73%", AMBER, 0.57),
        ("transactions.rrn", "12-Digit Guard -> Ref ID", "INTERNAL_REF", "85%", CYAN, 0.64),
    ]

    scan_y = int(240 + ((p * 1.45) % 1.0) * 630)
    if p < 0.85:
        draw.line((110, scan_y, 1190, scan_y), fill=CYAN, width=3)

    for idx, (col_name, rule, tag, conf, badge_col, trigger_p) in enumerate(rows):
        ry = 240 + idx * 80
        tagged = p >= trigger_p
        row_bg = SURFACE_ALT if not tagged else (20, 38, 64)
        draw_rounded_card(draw, (120, ry, 1180, ry + 66), radius=10, fill=row_bg, outline=badge_col if tagged else BORDER, width=2 if tagged else 1)
        draw.text((142, ry + 18), col_name, font=get_font("mono", 22), fill=TEXT_PRIMARY)
        draw.text((535, ry + 20), rule, font=get_font("reg", 21), fill=TEXT_MUTED)
        if tagged:
            draw_pill(draw, 895, ry + 12, f"{tag} ({conf})", accent=badge_col, font_size=18)
        else:
            draw.text((920, ry + 20), "scanning...", font=get_font("mono", 18), fill=TEXT_MUTED)

    # Right: Accuracy Scorecard
    t_card = ease_out_cubic(min(1.0, max(0.0, (p - 0.35) / 0.30)))
    draw_rounded_card(draw, (1260, 150, 1830, 910), outline=EMERALD, width=2)
    draw.text((1305, 195), "DISCOVERY ACCURACY", font=get_font("mono", 22), fill=EMERALD)

    f1_val = lerp(0.0, 1.0, t_card)
    draw.text((1305, 255), f"F1 = {f1_val:.3f}", font=get_font("bold", 84), fill=TEXT_PRIMARY)
    draw.text((1305, 365), "Target >= 0.950  (Verified on 9 Tables)", font=get_font("reg", 24), fill=EMERALD)

    stats = [
        ("True Positives (TP)", "45 / 45"),
        ("False Positives (FP)", "0"),
        ("False Negatives (FN)", "0"),
        ("Precision / Recall", "100% / 100%"),
    ]
    for i, (label, val) in enumerate(stats):
        sy = 455 + i * 95
        draw_rounded_card(draw, (1300, sy, 1790, sy + 76), radius=12, fill=SURFACE_ALT, outline=BORDER, width=1)
        draw.text((1324, sy + 23), label, font=get_font("reg", 24), fill=TEXT_MUTED)
        draw.text((1610, sy + 21), val, font=get_font("bold", 26), fill=TEXT_PRIMARY)


def render_scene_4(img: Image.Image, draw: ImageDraw.ImageDraw, p: float, t_sec: float) -> None:
    """SQLGlot AST Rewriting Pipeline & Multi-DB Support."""
    draw_header_bar(draw, "03", "SQLGlot AST Rewriting Pipeline (src/engine)", p)

    # Top: Pipeline nodes
    nodes = [
        ("FastAPI + JWT", CYAN),
        ("AST Validator", INDIGO),
        ("Inference Guard", AMBER),
        ("YAML RBAC", EMERALD),
        ("SQLGlot Rewriter", CYAN),
        ("Read-Only DB", EMERALD),
        ("Audit DB", INDIGO),
    ]
    node_w, gap = 220, 30
    start_x = 95
    active_idx = int(p * len(nodes) * 1.25)

    for i, (label, col) in enumerate(nodes):
        nx = start_x + i * (node_w + gap)
        ny = 155
        lit = i <= active_idx
        draw_rounded_card(
            draw,
            (nx, ny, nx + node_w, ny + 100),
            radius=14,
            fill=SURFACE_ALT if lit else SURFACE,
            outline=col if lit else BORDER,
            width=3 if lit else 1,
        )
        f = get_font("bold", 21)
        tw = draw.textbbox((0, 0), label, font=f)[2]
        draw.text((nx + (node_w - tw) // 2, ny + 36), label, font=f, fill=TEXT_PRIMARY if lit else TEXT_MUTED)
        if i < len(nodes) - 1:
            draw.line((nx + node_w + 4, ny + 50, nx + node_w + gap - 4, ny + 50), fill=CYAN if lit else BORDER, width=3)

    # Bottom Left: Original SQL -> Bottom Right: Rewritten SQL AST Output
    draw_rounded_card(draw, (95, 315, 860, 790), outline=BORDER, width=2)
    draw.text((128, 345), "INCOMING QUERY  (Role: Support)", font=get_font("mono", 22), fill=AMBER)
    orig_lines = [
        "SELECT",
        "  c.customer_id,",
        "  c.cust_nm,",
        "  cd.CARD_NO,",
        "  a.curr_bal",
        "FROM customers c",
        "JOIN accounts a ON c.customer_id = a.customer_id",
        "JOIN cards cd ON a.account_no = cd.LINKED_ACCT",
        "LIMIT 10;",
    ]
    for i, line in enumerate(orig_lines):
        draw.text((130, 405 + i * 38), line, font=get_font("mono", 22), fill=TEXT_PRIMARY)

    # Morph arrow
    draw.text((885, 520), "=>", font=get_font("bold", 48), fill=CYAN)

    draw_rounded_card(draw, (965, 315, 1825, 790), outline=CYAN, width=2)
    draw.text((1000, 345), "REWRITTEN AST SQL  (Zero Raw Leaks)", font=get_font("mono", 22), fill=CYAN)
    rew_lines = [
        "SELECT",
        "  'XXXX' || SUBSTR(c.customer_id, -4) AS customer_id,",
        '  c."cust_nm" AS "cust_nm",',
        "  SUBSTR(clean,1,4) || '-XXXX-XXXX-' || SUBSTR(clean,-4),",
        "  '[RESTRICTED]' AS \"curr_bal\"",
        'FROM "customers" AS "c" ...',
    ]
    t_rew = ease_out_cubic(min(1.0, max(0.0, (p - 0.30) / 0.35)))
    visible_lines = int(lerp(0, len(rew_lines), t_rew)) + 1
    for i, line in enumerate(rew_lines[:visible_lines]):
        col = EMERALD if "AS" in line or "RESTRICTED" in line else TEXT_PRIMARY
        draw.text((998, 405 + i * 44), line, font=get_font("mono", 20), fill=col)

    # Dialect compatibility pills
    draw_pill(draw, 95, 835, "SQLite (hmac_mask UDF)", accent=EMERALD, font_size=22)
    draw_pill(draw, 455, 835, "PostgreSQL 16 (RFC 2104 SHA256)", accent=CYAN, font_size=22)
    draw_pill(draw, 945, 835, "MySQL 8.0 (RFC 2104 SHA2)", accent=INDIGO, font_size=22)
    draw_pill(draw, 1345, 835, "Quoted Case-Safe Identifiers", accent=AMBER, font_size=22)


def render_scene_5(img: Image.Image, draw: ImageDraw.ImageDraw, p: float, t_sec: float) -> None:
    """Role Switcher: Admin vs Support vs Analyst."""
    draw_header_bar(draw, "04", "Live Role Switcher: One Query, Three Policy Views", p)

    cards = [
        (
            "ADMIN  (admin_anita)",
            "Full Unmasked Visibility",
            EMERALD,
            [
                ("cust_nm", "Sukhwinder Gill"),
                ("CARD_NO", "4111111199541924"),
                ("pan_no", "OFSPG0000G"),
                ("curr_bal", "63599.55"),
                ("ticket_text", "Card 5105105184750255..."),
                ("unknown_col", "Raw (Admin Allowed)"),
            ],
            0.08,
        ),
        (
            "SUPPORT  (support_ravi)",
            "Partial Masking + Inline Scrub",
            AMBER,
            [
                ("cust_nm", "Sukhwinder Gill"),
                ("CARD_NO", "4111-XXXX-XXXX-1924"),
                ("pan_no", "XXXX0000G"),
                ("curr_bal", "[RESTRICTED]"),
                ("ticket_text", "Card 5105-XXXX-XXXX-0255..."),
                ("unknown_col", "[DENIED_BY_POLICY]"),
            ],
            0.26,
        ),
        (
            "ANALYST  (analyst_kavya)",
            "Consistent HMAC-SHA256 Tokens",
            CYAN,
            [
                ("cust_nm", "tok_8f31a9c2e410b7d1"),
                ("CARD_NO", "tok_4e19b0c82a71d930"),
                ("pan_no", "tok_91ac42f018e3b25a"),
                ("curr_bal", "63599.55"),
                ("ticket_text", "[CARD_NUMBER:tok_3c82...]"),
                ("unknown_col", "[DENIED_BY_POLICY]"),
            ],
            0.44,
        ),
    ]

    card_w = 550
    for idx, (title, sub, col, fields, start_p) in enumerate(cards):
        tp = ease_out_cubic(min(1.0, max(0.0, (p - start_p) / 0.25)))
        if tp <= 0.02:
            continue
        cx = 90 + idx * (card_w + 45)
        cy = int(lerp(240, 155, tp))
        draw_rounded_card(draw, (cx, cy, cx + card_w, cy + 755), outline=col, width=3)
        draw.text((cx + 28, cy + 28), title, font=get_font("bold", 26), fill=col)
        draw.text((cx + 28, cy + 66), sub, font=get_font("reg", 21), fill=TEXT_MUTED)
        draw.line((cx + 28, cy + 106, cx + card_w - 28, cy + 106), fill=BORDER, width=1)

        for f_idx, (fk, fv) in enumerate(fields):
            fy = cy + 130 + f_idx * 98
            draw_rounded_card(draw, (cx + 26, fy, cx + card_w - 26, fy + 82), radius=10, fill=SURFACE_ALT, outline=BORDER, width=1)
            draw.text((cx + 42, fy + 10), fk, font=get_font("mono", 18), fill=TEXT_MUTED)
            val_col = CRIMSON if "DENIED" in fv or "RESTRICTED" in fv else col
            draw.text((cx + 42, fy + 38), fv, font=get_font("mono", 20), fill=val_col)


def render_scene_6(img: Image.Image, draw: ImageDraw.ImageDraw, p: float, t_sec: float) -> None:
    """Security Shield: SQLi & Inference Attack Blocking."""
    draw_header_bar(draw, "05", "Inference Guard & Zero-Mutation Audit Trail", p)

    attacks = [
        ("DROP TABLE customers;", "NON_SELECT_FORBIDDEN"),
        ("SELECT * FROM customers; DELETE...", "STACKED_QUERY_FORBIDDEN"),
        ("WHERE curr_bal > 100000  (Support)", "FILTER_ON_MASKED_FORBIDDEN"),
        ("SELECT SUBSTR(aadhaar_no,1,4)", "EXPRESSION_BYPASS_FORBIDDEN"),
        ("SELECT load_extension('evil.so')", "FORBIDDEN_FUNCTION"),
    ]

    # Center Shield Barrier
    sx = 940
    pulse = 0.5 + 0.5 * math.sin(t_sec * 5.0)
    shield_col = lerp_color(CYAN, EMERALD, pulse)
    draw_rounded_card(draw, (sx - 18, 160, sx + 18, 900), radius=12, fill=shield_col, outline=TEXT_PRIMARY, width=2)
    draw.text((sx - 125, 118), "AST SECURITY GUARD", font=get_font("mono", 20), fill=shield_col)

    for idx, (atk, code) in enumerate(attacks):
        ay = 185 + idx * 140
        tp = ease_out_cubic(min(1.0, max(0.0, (p - idx * 0.12) / 0.28)))
        # Left attack box slides toward shield and stops
        ax = int(lerp(90, 200, tp))
        draw_rounded_card(draw, (ax, ay, ax + 680, ay + 105), radius=12, fill=SURFACE, outline=CRIMSON, width=2)
        draw.text((ax + 24, ay + 18), atk, font=get_font("mono", 21), fill=TEXT_PRIMARY)
        draw.text((ax + 24, ay + 56), "HTTP 403 BLOCKED", font=get_font("bold", 20), fill=CRIMSON)

        # Right side: Logged cleanly to isolated audit.db
        if tp > 0.45:
            draw_rounded_card(draw, (1010, ay, 1830, ay + 105), radius=12, fill=SURFACE_ALT, outline=INDIGO, width=2)
            draw.text((1035, ay + 18), f"audit.db  ->  status='BLOCKED'", font=get_font("mono", 20), fill=INDIGO)
            draw.text((1035, ay + 54), f"code={code}  |  bank_db_mutations=0", font=get_font("mono", 19), fill=EMERALD)


def render_scene_7(img: Image.Image, draw: ImageDraw.ImageDraw, p: float, t_sec: float) -> None:
    """Verified Benchmarks & Closing Lockup."""
    draw_header_bar(draw, "06", "Verified Production Metrics & Readiness", p)

    metrics = [
        ("PII Detection", "F1 = 1.000", "Target >= 0.950 (45/45)", EMERALD),
        ("Source Integrity", "0 Mutations", "SHA-256 Checksum Verified", CYAN),
        ("Cross-DB Parity", "20 / 20", "SQLite · Postgres · MySQL", INDIGO),
        ("Security Suite", "100% Blocked", "25 / 25 Pytest Passing", EMERALD),
        ("100k Row Latency", "7.53 ms", "Target < 50.00 ms Overhead", AMBER),
    ]

    card_w = 326
    for idx, (label, big_val, sub, col) in enumerate(metrics):
        tp = ease_out_cubic(min(1.0, max(0.0, (p - idx * 0.08) / 0.25)))
        cx = 90 + idx * (card_w + 27)
        cy = int(lerp(280, 185, tp))
        draw_rounded_card(draw, (cx, cy, cx + card_w, cy + 360), radius=18, outline=col, width=3)
        draw.text((cx + 26, cy + 35), label.upper(), font=get_font("mono", 19), fill=TEXT_MUTED)
        draw.text((cx + 26, cy + 125), big_val, font=get_font("bold", 42), fill=col)
        draw.text((cx + 26, cy + 215), sub, font=get_font("reg", 20), fill=TEXT_PRIMARY)

        # Animated progress fill bar inside card
        bar_full = card_w - 52
        draw.rounded_rectangle((cx + 26, cy + 290, cx + 26 + bar_full, cy + 306), radius=8, fill=SURFACE_ALT)
        draw.rounded_rectangle((cx + 26, cy + 290, cx + 26 + int(bar_full * tp), cy + 306), radius=8, fill=col)

    # Closing Lockup
    t_end = ease_out_cubic(min(1.0, max(0.0, (p - 0.40) / 0.30)))
    if t_end > 0.05:
        draw_rounded_card(draw, (220, 620, 1700, 890), radius=24, fill=SURFACE_ALT, outline=CYAN, width=2)
        title = "Smart Data Masking System  ·  BFSI-01"
        f1 = get_font("bold", 48)
        tw1 = draw.textbbox((0, 0), title, font=f1)[2]
        draw.text(((WIDTH - tw1) // 2, 665), title, font=f1, fill=TEXT_PRIMARY)

        sub = "Modular FastAPI + SQLGlot + YAML RBAC + Streamlit Prototype  |  Team Reigns"
        f2 = get_font("reg", 28)
        tw2 = draw.textbbox((0, 0), sub, font=f2)[2]
        draw.text(((WIDTH - tw2) // 2, 745), sub, font=f2, fill=CYAN)

        sub2 = "Ready for Mentor Validation & Hackathon-Day Extensions"
        f3 = get_font("mono", 22)
        tw3 = draw.textbbox((0, 0), sub2, font=f3)[2]
        draw.text(((WIDTH - tw3) // 2, 808), sub2, font=f3, fill=EMERALD)


@dataclass
class SceneSpec:
    name: str
    narration: str
    subtitle: str
    min_duration: float
    renderer: Callable[[Image.Image, ImageDraw.ImageDraw, float, float], None]
    duration: float = 0.0


SCENES: List[SceneSpec] = [
    SceneSpec(
        name="scene_1_intro",
        narration="Introducing the Smart Data Masking System for Saffron Bank, built by Team Reigns for B F S I zero one.",
        subtitle="Zero-mutation dynamic PII masking across 9 tables and 129,260 bank records.",
        min_duration=6.5,
        renderer=render_scene_1,
    ),
    SceneSpec(
        name="scene_2_problem",
        narration="Shared banking databases expose sensitive card numbers, Aadhaar, PAN, and balances to support staff and analysts, while generic columns and Hinglish support tickets slip past manual rules.",
        subtitle="Solves P1 (role isolation), P2 (hidden/free-text PII), and P3 (maintenance drift).",
        min_duration=8.0,
        renderer=render_scene_2,
    ),
    SceneSpec(
        name="scene_3_scanner",
        narration="Our automated P I I scanner samples non null values and applies format validators like Luhn and PAN checks, catching hidden columns like col seven with an F1 score of one point zero.",
        subtitle="Automated non-null sampling catches obscured columns like loan_applications.col_7.",
        min_duration=8.5,
        renderer=render_scene_3,
    ),
    SceneSpec(
        name="scene_4_engine",
        narration="Every incoming query passes through JWT authentication, an AST validator, and our inference guard before SQLGlot rewrites projections for SQLite, PostgreSQL, and MySQL.",
        subtitle="Native SQL AST rewriting + RFC 2104 HMAC-SHA256 parity across 3 database backends.",
        min_duration=9.0,
        renderer=render_scene_4,
    ),
    SceneSpec(
        name="scene_5_roles",
        narration="One query yields three policy-driven views: Admin sees raw values, Support gets partial masks and scrubbed tickets, and Analysts receive consistent joinable HMAC tokens, with unknown columns denied by default.",
        subtitle="Admin (raw) vs. Support (partial + inline scrub) vs. Analyst (consistent HMAC tokens).",
        min_duration=9.0,
        renderer=render_scene_5,
    ),
    SceneSpec(
        name="scene_6_security",
        narration="SQL injection, stacked statements, and balance inference filters are blocked at the AST level and logged to an isolated audit database, leaving bank tables completely untouched.",
        subtitle="Inference filters and DDL/DML payloads blocked with HTTP 403 and logged to audit.db.",
        min_duration=7.5,
        renderer=render_scene_6,
    ),
    SceneSpec(
        name="scene_7_benchmarks",
        narration="Verified across twenty-five automated tests, zero mutations, twenty-out-of-twenty dialect parity, and just seven point five milliseconds overhead on one hundred thousand transactions.",
        subtitle="Verified: F1=1.000 | 0 DB mutations | 25/25 tests | 7.53 ms latency on 100k rows.",
        min_duration=8.5,
        renderer=render_scene_7,
    ),
]


def _probe_duration(path: Path) -> float:
    out = subprocess.check_output(
        [
            "ffprobe",
            "-v",
            "error",
            "-show_entries",
            "format=duration",
            "-of",
            "default=noprint_wrappers=1:nokey=1",
            str(path),
        ],
        text=True,
    ).strip()
    try:
        return float(out)
    except ValueError:
        return 0.0


def prepare_audio(scenes: List[SceneSpec]) -> Tuple[Path, float]:
    """
    Synthesize a cinematic multi-layer ambient soundtrack (pad + pulse + transition chimes),
    and optionally overlay macOS TTS voiceover if speech synthesis is available.
    """
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    voice_clips: List[Tuple[float, Path]] = []
    cursor_sec = 0.4

    for idx, scene in enumerate(scenes):
        clip_aiff = TMP_DIR / f"voice_{idx}.aiff"
        speech_len = 0.0
        try:
            subprocess.run(
                ["say", "-v", "Daniel", "-r", "182", "-o", str(clip_aiff), scene.narration],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if clip_aiff.exists() and clip_aiff.stat().st_size > 8192:
                speech_len = _probe_duration(clip_aiff)
        except Exception:
            speech_len = 0.0

        scene.duration = max(scene.min_duration, speech_len + 1.2 if speech_len > 0.5 else scene.min_duration)
        if speech_len > 0.5:
            voice_clips.append((cursor_sec + 0.35, clip_aiff))
        cursor_sec += scene.duration

    total_duration = sum(s.duration for s in scenes)

    # Synthesize multi-layer cinematic soundtrack at 44.1kHz stereo
    sample_rate = 44100
    n_samples = int(total_duration * sample_rate)
    t = np.linspace(0.0, total_duration, n_samples, endpoint=False, dtype=np.float32)

    chords = [
        [130.81, 196.00, 246.94, 293.66],  # Cmaj9
        [110.00, 164.81, 220.00, 246.94],  # Am9
        [87.31, 130.81, 174.61, 220.00],   # Fmaj7
        [98.00, 146.83, 196.00, 246.94],   # G6
    ]
    pad = np.zeros(n_samples, dtype=np.float32)
    seg_len = total_duration / len(chords)
    for c_idx, freqs in enumerate(chords):
        start_s = int(c_idx * seg_len * sample_rate)
        end_s = int((c_idx + 1) * seg_len * sample_rate) if c_idx < len(chords) - 1 else n_samples
        t_seg = t[start_s:end_s]
        env = np.maximum(0.0, np.sin(np.pi * np.linspace(0.0, 1.0, len(t_seg), dtype=np.float32))) ** 0.55
        chord_sig = sum(np.sin(2.0 * np.pi * f * t_seg) for f in freqs) / len(freqs)
        shimmer = sum(np.sin(2.0 * np.pi * (f * 2.0) * t_seg) for f in freqs[:2]) * 0.18
        pad[start_s:end_s] += (chord_sig + shimmer) * env * 0.22

    # Subtle rhythmic sub-pulse (every 0.75s) for momentum
    beat_phase = (t % 0.75) / 0.75
    beat_env = np.exp(-beat_phase * 7.5)
    sub_pulse = np.sin(2.0 * np.pi * 65.41 * t) * beat_env * 0.14

    # Soft harmonic chime at each scene transition
    chimes = np.zeros(n_samples, dtype=np.float32)
    scene_start = 0.0
    chime_freqs = [523.25, 587.33, 659.25, 783.99, 659.25, 587.33, 880.00]
    for idx, scene in enumerate(scenes):
        if idx > 0:
            s0 = int(scene_start * sample_rate)
            s1 = min(n_samples, s0 + int(1.4 * sample_rate))
            if s1 > s0:
                lt = np.linspace(0.0, (s1 - s0) / sample_rate, s1 - s0, dtype=np.float32)
                c_env = np.exp(-lt * 3.8) * (1.0 - np.exp(-lt * 80.0))
                f0 = chime_freqs[idx % len(chime_freqs)]
                chimes[s0:s1] += (
                    0.65 * np.sin(2.0 * np.pi * f0 * lt)
                    + 0.35 * np.sin(2.0 * np.pi * (f0 * 1.5) * lt)
                ) * c_env * 0.16
        scene_start += scene.duration

    mix = pad + sub_pulse + chimes

    # Overall fade in/out
    fade_samples = int(1.2 * sample_rate)
    mix[:fade_samples] *= np.linspace(0.0, 1.0, fade_samples, dtype=np.float32)
    mix[-fade_samples:] *= np.linspace(1.0, 0.0, fade_samples, dtype=np.float32)

    pcm = (np.clip(mix, -1.0, 1.0) * 32767.0).astype(np.int16)
    stereo = np.column_stack([pcm, pcm]).ravel()
    ambient_wav = TMP_DIR / "ambient.wav"
    with wave.open(str(ambient_wav), "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(stereo.tobytes())

    mixed_m4a = TMP_DIR / "mixed_audio.m4a"
    if voice_clips:
        cmd = ["ffmpeg", "-y", "-i", str(ambient_wav)]
        filter_parts = ["[0:a]volume=0.45[bed]"]
        mix_inputs = ["[bed]"]
        for i, (delay_sec, clip_path) in enumerate(voice_clips):
            cmd.extend(["-i", str(clip_path)])
            delay_ms = int(delay_sec * 1000)
            filter_parts.append(f"[{i + 1}:a]adelay={delay_ms}|{delay_ms},volume=1.35[v{i}]")
            mix_inputs.append(f"[v{i}]")
        filter_complex = (
            ";".join(filter_parts)
            + f";{''.join(mix_inputs)}amix=inputs={len(mix_inputs)}:duration=first:normalize=0[outa]"
        )
        cmd.extend(["-filter_complex", filter_complex, "-map", "[outa]", "-c:a", "aac", "-b:a", "192k", str(mixed_m4a)])
    else:
        cmd = ["ffmpeg", "-y", "-i", str(ambient_wav), "-c:a", "aac", "-b:a", "192k", str(mixed_m4a)]

    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return mixed_m4a, total_duration


def render_video() -> None:
    MEDIA_DIR.mkdir(parents=True, exist_ok=True)
    if TMP_DIR.exists():
        shutil.rmtree(TMP_DIR)
    TMP_DIR.mkdir(parents=True, exist_ok=True)

    print("1/3 Preparing voiceover & ambient soundtrack...")
    audio_path, total_duration = prepare_audio(SCENES)
    total_frames = int(round(total_duration * FPS))
    print(f"    Total duration: {total_duration:.2f}s ({total_frames} frames @ {FPS}fps)")

    ffmpeg_cmd = [
        "ffmpeg",
        "-y",
        "-f",
        "rawvideo",
        "-vcodec",
        "rawvideo",
        "-s",
        f"{WIDTH}x{HEIGHT}",
        "-pix_fmt",
        "rgb24",
        "-r",
        str(FPS),
        "-i",
        "-",
        "-i",
        str(audio_path),
        "-c:v",
        "libx264",
        "-preset",
        "medium",
        "-crf",
        "18",
        "-pix_fmt",
        "yuv420p",
        "-c:a",
        "copy",
        "-shortest",
        str(OUTPUT_MP4),
    ]

    print("2/3 Rendering 1080p frames directly to FFmpeg H.264 encoder...")
    proc = subprocess.Popen(
        ffmpeg_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    assert proc.stdin is not None

    # Compute scene time spans
    spans: List[Tuple[float, float, SceneSpec]] = []
    t_cursor = 0.0
    for s in SCENES:
        spans.append((t_cursor, t_cursor + s.duration, s))
        t_cursor += s.duration

    try:
        for frame_idx in range(total_frames):
            t_sec = frame_idx / FPS
            global_p = frame_idx / max(1, total_frames - 1)

            # Locate active scene
            active_scene = SCENES[-1]
            scene_p = 1.0
            fade_mult = 1.0
            for start_t, end_t, spec in spans:
                if start_t <= t_sec < end_t or spec is SCENES[-1]:
                    active_scene = spec
                    local_t = t_sec - start_t
                    scene_p = max(0.0, min(1.0, local_t / spec.duration))
                    # Smooth 0.35s fade-in / fade-out between scenes
                    if local_t < 0.35:
                        fade_mult = ease_out_cubic(local_t / 0.35)
                    elif (end_t - t_sec) < 0.35:
                        fade_mult = ease_out_cubic((end_t - t_sec) / 0.35)
                    break

            frame = Image.fromarray(BASE_BG.copy(), mode="RGB")
            draw = ImageDraw.Draw(frame)
            active_scene.renderer(frame, draw, scene_p, t_sec)
            draw_footer_progress(draw, global_p, active_scene.subtitle)

            if fade_mult < 0.999:
                arr = (np.asarray(frame, dtype=np.float32) * fade_mult).astype(np.uint8)
                proc.stdin.write(arr.tobytes())
            else:
                proc.stdin.write(frame.tobytes())
    finally:
        proc.stdin.close()
        stderr_bytes = proc.stderr.read() if proc.stderr else b""
        ret = proc.wait()
        if ret != 0:
            raise RuntimeError(f"FFmpeg failed ({ret}): {stderr_bytes.decode('utf-8', errors='replace')}")
        shutil.rmtree(TMP_DIR, ignore_errors=True)

    print(f"3/3 Video created successfully: {OUTPUT_MP4}")


if __name__ == "__main__":
    render_video()
