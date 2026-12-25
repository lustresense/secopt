# secopt Visual Style — Official & Locked Brand Standard

> **STATUS: OFFICIAL & LOCKED (Owner-Only)**
>
> This directory is the **single source of truth** for the visual identity of **Secopt - Security Optimizer (`secopt`) by Lustresense**.
>
> Consistent with the owner-only lock policy in [`../VERSIONING.md`](../VERSIONING.md), **contributors and AI coding agents MUST NOT modify** the logo geometry, color tokens, typography, diagram grammar, or any file in `visual-style/` without explicit written authorization from the repository owner (`@lustresense`).

## Contents

| File | Purpose |
| --- | --- |
| [`visual-style.md`](visual-style.md) | Complete locked visual style specification (11 sections, Indonesian) |
| [`brand-guideline.html`](brand-guideline.html) | Interactive HTML brand guideline reference sheet |
| [`tokens.css`](tokens.css) | Exact `:root` CSS design tokens |
| [`README.md`](README.md) | Governance notice and asset index |

## Canonical Brand Assets (`../assets/`)

| Asset | Dimensions | Usage |
| --- | --- | --- |
| `../assets/secopt-logo.png` | `1024x1024` | Primary master logo (semi-3D metallic key-shield mark on calm navy) |
| `../assets/secopt-banner.png` | `1493x640` | Primary hero banner (minimalist 3D logo-only banner with subtle navy texture) |
| `../assets/secopt-favicon.svg` | `64x64` | Small-size / favicon mark (hollow shield only, mandatory for `< 48px`) |
| `../assets/secopt-logo.svg` | `256x256` | Lightweight vector fallback logo (vertical key-shield mark) |
| `../assets/secopt-banner.svg` | `1280x360` | Lightweight vector fallback banner |
| `../assets/social-preview.jpg` | `1280x640` | Social preview card |

## Locked Typography Policy

- **Display / Headings / Diagram Titles:** `Funnel Sans` (weights `600`, `700`; `500` where needed for compact labels) — explicitly **`Funnel Sans`**, NEVER `Funnel Display`, ZERO `Chakra Petch`.
- **Body / UI / Descriptions / Captions:** `Hanken Grotesk` (weights `400`, `500`, `600`).
- **Code / CLI Flags / Tokens:** `IBM Plex Mono` (weight `400`).

## Key Non-Negotiable Rules

1. **Anti-slop restraint & calm hierarchy:** No neon glow, no rainbow palette, no repeating background grids behind body UI or diagram text (subtle 45° micro-hatch is reserved ONLY for hero banner / logo artwork). Flat calm matte surfaces (`#0B1220` / `#0F1829` / `#142038`).
2. **Accent dose cap (1 accent):** Reserve `--cyan-400` (`#45C4E0`) sparingly for primary CTAs, shield security checkpoints, and PASS outcome fills (always paired with `#0B1220` text). Standard diagram connectors use calm `--connector` (`#647D9E`).
3. **Never place white text on `#45C4E0` (`cyan-400`)** — contrast is only **`2.05:1`** (FAIL). Always use `#0B1220` (`navy-950`) on `#45C4E0` (**`9.12:1`**, PASS).
4. **Never rotate, recolor, distort, or crop** the key-shield mark. Below `48px` height, always switch to the shield-only mark (`../assets/secopt-favicon.svg`).
5. **Always load `tokens.css`** or mirror its exact hex values when authoring docs, diagrams, or UI surfaces.

---

### Ringkasan Bahasa Indonesia

Direktori `visual-style/` adalah **standar visual resmi dan terkunci** untuk **Secopt - Security Optimizer (`secopt`) by Lustresense**.

Selaras dengan kebijakan *owner-only* pada [`../VERSIONING.md`](../VERSIONING.md), **kontributor dan agen AI dilarang keras mengubah** logo, token warna, tipografi (`Funnel Sans` + `Hanken Grotesk` + `IBM Plex Mono`), aset master (`secopt-logo.png`, `secopt-banner.png`, `secopt-favicon.svg`), aturan diagram, maupun berkas apa pun di dalam `visual-style/` tanpa izin tertulis langsung dari pemilik repositori (`@lustresense`).
