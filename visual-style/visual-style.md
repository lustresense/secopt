# Visual Style — Secopt - Security Optimizer (`secopt`) by Lustresense

> **Status: Resmi & Terkunci (*Owner-Only*)** — Standar visual ini adalah satu-satunya acuan resmi untuk **Secopt - Security Optimizer (`secopt`) by Lustresense**. Kontributor maupun agen AI tidak boleh mengubah logo, token warna, tipografi, atau aturan diagram tanpa izin tertulis dari pemilik repositori (`@lustresense`), selaras dengan [`../VERSIONING.md`](../VERSIONING.md).

---

## 1. Karakter & Prinsip Anti-Slop

Identitas visual `secopt` dibangun di atas simbol gabungan **kunci dan perisai**:

- **Kunci** melambangkan **akses** yang terkendali dan terverifikasi.
- **Perisai** melambangkan **perlindungan** berlapis.
- **Gigi berundak** melambangkan **dunia digital**, ketelitian, dan logika terstruktur.

Sifat utama merek: **aman, presisi, tenang**.

**Prinsip anti-slop wajib:**
- **Permukaan *flat* dan tenang:** hindari bayangan besar di setiap kartu, *glassmorphism* berlebihan, atau efek *floating* tanpa alasan hierarki.
- **Tanpa *background grid* di belakang konten:** jangan memakai *grid*, *dot matrix*, atau garis berulang di belakang teks UI maupun diagram. Tekstur diagonal **45° micro-hatch** halus hanya diizinkan pada *hero banner* atau karya seni logo.
- **Batas dosis 1 aksen:** gunakan `cyan-400` (`#45C4E0`) secara hemat hanya pada **CTA utama**, **titik verifikasi berbentuk perisai**, dan **node hasil lolos/PASS**. Konektor diagram standar menggunakan `connector` (`#647D9E`) agar mata tidak lelah.
- **Tanpa *glow* neon & tanpa palet pelangi:** seluruh komponen UI tetap *matte* dan fokus pada keterbacaan.

---

## 2. Logo & Aset Master

### Aset kanonis (`../assets/`)

| Aset | Dimensi | Peran |
| --- | --- | --- |
| `../assets/secopt-logo.png` | `1024 × 1024 px` | **Master logo utama** (kunci-perisai metalik semi-3D di latar navy tenang) |
| `../assets/secopt-banner.png` | `1493 × 640 px` | **Master *hero banner*** (minimalis logo-only 3D dengan tekstur navy halus) |
| `../assets/secopt-favicon.svg` | `64 × 64 px` | **Ikon ukuran kecil / favicon** (perisai berongga saja, wajib untuk `< 48px`) |
| `../assets/secopt-logo.svg` | `256 × 256 px` | Cadangan vektor ringan untuk kebutuhan SVG inline |
| `../assets/secopt-banner.svg` | `1280 × 360 px` | Cadangan vektor ringan banner |
| `../assets/social-preview.jpg` | `1280 × 640 px` | Kartu pratinjau media sosial |

### Anatomi logo
Marka utama tersusun secara vertikal dari atas ke bawah:
1. **Kepala kunci** (cincin atas membulat, `rx=12`).
2. **Gigi berundak** (sisi kanan atas batang).
3. **Batang silinder** (poros vertikal dengan gradasi tabung `tube`).
4. **Cincin pemisah** (dua cincin mendatar dengan `rx=10` yang memisahkan batang).
5. **Perisai berongga** (`<path id="shield">`, *evenodd* dengan gradasi `bevel`).

### Ruang kosong (*clear space*) dan ukuran minimum
- **Clear space minimum:** **`X`** di semua sisi (atas, bawah, kiri, kanan), di mana **`X` = lebar cincin**. Tidak boleh ada teks, batas, atau elemen lain di dalam area `X`.
- **Ukuran minimum logo penuh:** tinggi **`48 px`**.
- **Di bawah `48 px`:** wajib gunakan versi **perisai saja** (`../assets/secopt-favicon.svg`) agar siluet tetap tajam dan terbaca.

### Latar belakang
- **Latar utama:** **Navy 950 (`#0B1220`)** atau **Navy 900 (`#0F1829`)**.
- **Latar terang:** versi **flat satu warna Navy 950 (`#0B1220`)** tanpa gradien glow.

### Larangan penggunaan
- Jangan memutar logo (harus selalu tegak vertikal).
- Jangan mengganti warna atau menerapkan *hue-rotate*.
- Jangan menggepengkan atau menarik proporsi (`scaleX` / `scaleY` tidak simetris).
- Jangan menempatkan logo di atas foto ramai atau latar dengan kontras rendah.

---

## 3. Warna

### Token warna resmi (Calm Matte Anti-Slop Palette)

| Token | Hex | Peran |
| --- | --- | --- |
| `navy-950` | `#0B1220` | Latar kanvas *matte* utama, teks di atas `cyan-400` dan badge status |
| `navy-900` | `#0F1829` | Latar panel / section utama |
| `surface` | `#142038` | Kartu & node diagram |
| `line` | `#22324D` | Garis tepi dekoratif tipis (*hairline* panel, divider tabel) |
| `line-strong` | `#3B5275` | Garis tepi proses standar, tombol sekunder, input |
| `connector` | `#647D9E` | Garis konektor diagram tenang (bukan cyan terang di setiap panah) |
| `cyan-200` | `#B8F1FA` | Sorotan cahaya tertinggi & fokus outline |
| `cyan-300` | `#7FDDF0` | Teks tombol sekunder, *hover* CTA utama |
| `cyan-400` | `#45C4E0` | **Aksen tunggal (hemat):** CTA utama, checkpoint perisai, hasil akhir PASS dengan teks `#0B1220` |
| `blue-700` | `#1F5E9E` | Bayangan *bevel* logo saja (**bukan untuk teks**) |
| `text` | `#E6F0F7` | Teks utama *off-white* lembut (lebih nyaman daripada putih murni) |
| `muted` | `#93A8C4` | Teks sekunder, label, caption |

### Warna status (teredam, tidak neon)

| Token | Hex | Penggunaan |
| --- | --- | --- |
| `success` | `#3ED6A0` | Status aktif / lolos / aman |
| `warning` | `#EAB668` | Status perlu dicek / peringatan |
| `danger` | `#E87A83` | Status ditolak / gagal / temuan kritis |

### Rasio distribusi warna (70 / 20 / 10)
- **70% Navy** (`#0B1220`, `#0F1829`) — ruang napas gelap *matte* yang tenang.
- **20% Surface, Struktur & Teks** (`#142038`, `#22324D`, `#3B5275`, `#647D9E`, `#E6F0F7`, `#93A8C4`) — hierarki dan keterbacaan.
- **10% Cyan** (`#45C4E0`, `#7FDDF0`, `#B8F1FA`) — titik fokus keamanan dan aksi utama saja.

### Tabel kontras & aksesibilitas (terverifikasi `contrast-check.py`)

Seluruh rasio di bawah dihitung menggunakan skrip `/tmp/anti-slop/skills/antislop-human/contrast-check.py`:

| Kombinasi (Foreground di Background) | Rasio Kontras | Normal Text (≥ 4.5:1) | Large / Non-Text (≥ 3.0:1) | Status |
| --- | --- | --- | --- | --- |
| Text (`#E6F0F7`) di Navy 950 (`#0B1220`) | **`16.20:1`** | PASS | PASS | Aman |
| Text (`#E6F0F7`) di Navy 900 (`#0F1829`) | **`15.36:1`** | PASS | PASS | Aman |
| Text (`#E6F0F7`) di Surface (`#142038`) | **`14.05:1`** | PASS | PASS | Aman |
| Cyan 200 (`#B8F1FA`) di Navy 950 (`#0B1220`) | **`15.16:1`** | PASS | PASS | Aman |
| Cyan 300 (`#7FDDF0`) di Navy 950 (`#0B1220`) | **`12.04:1`** | PASS | PASS | Aman |
| Cyan 300 (`#7FDDF0`) di Surface (`#142038`) | **`10.44:1`** | PASS | PASS | Aman |
| Navy 950 (`#0B1220`) di Warning (`#EAB668`) | **`10.15:1`** | PASS | PASS | Aman |
| Navy 950 (`#0B1220`) di Success (`#3ED6A0`) | **`10.10:1`** | PASS | PASS | Aman |
| Navy 950 (`#0B1220`) di Cyan 400 (`#45C4E0`) | **`9.12:1`** | PASS | PASS | Aman |
| Cyan 400 (`#45C4E0`) di Navy 950 (`#0B1220`) | **`9.12:1`** | PASS | PASS | Aman |
| Warning (`#EAB668`) di Surface (`#142038`) | **`8.81:1`** | PASS | PASS | Aman |
| Success (`#3ED6A0`) di Surface (`#142038`) | **`8.76:1`** | PASS | PASS | Aman |
| Cyan 400 (`#45C4E0`) di Surface (`#142038`) | **`7.91:1`** | PASS | PASS | Aman |
| Muted (`#93A8C4`) di Navy 950 (`#0B1220`) | **`7.70:1`** | PASS | PASS | Aman |
| Muted (`#93A8C4`) di Navy 900 (`#0F1829`) | **`7.30:1`** | PASS | PASS | Aman |
| Navy 950 (`#0B1220`) di Danger (`#E87A83`) | **`6.72:1`** | PASS | PASS | Aman |
| Muted (`#93A8C4`) di Surface (`#142038`) | **`6.68:1`** | PASS | PASS | Aman |
| Danger (`#E87A83`) di Surface (`#142038`) | **`5.83:1`** | PASS | PASS | Aman |
| Connector (`#647D9E`) di Navy 950 (`#0B1220`) | **`4.43:1`** | FAIL | PASS | Garis/panah diagram saja |
| Connector (`#647D9E`) di Navy 900 (`#0F1829`) | **`4.20:1`** | FAIL | PASS | Garis/panah diagram saja |
| Blue 700 (`#1F5E9E`) di Navy 950 (`#0B1220`) | **`2.81:1`** | FAIL | FAIL | Bayangan *bevel* logo saja |
| Putih (`#FFFFFF`) di Cyan 400 (`#45C4E0`) | **`2.05:1`** | FAIL | FAIL | **Dilarang** |

> Catatan non-teks: `line` (`#22324D`, rasio `1.38:1` di Navy 900) dan `line-strong` (`#3B5275`, rasio `2.36:1` di Navy 950 / `2.05:1` di Surface) berfungsi sebagai *hairline* dekoratif dan batas elemen pendukung. Untuk *focus ring* interaktif, selalu gunakan `cyan-200` (`#B8F1FA`, `15.16:1`) atau `navy-950` (`#0B1220` di atas `cyan-400`, `9.12:1`).

---

## 4. Tipografi

Gunakan pasangan font terkunci berikut di seluruh dokumentasi, web, dan diagram (nol `Chakra Petch`, nol `Funnel Display`):

| Peran | Font | Weight | Ukuran acuan |
| --- | --- | --- | --- |
| Display / Judul / Judul Diagram | **`Funnel Sans`** *(bukan Funnel Display)* | `600`, `700` (label ringkas `500`) | Display `clamp(32px, 6vw, 48px)`, Bagian `24px`, Tombol `15px` |
| Body / UI / Deskripsi / Caption | **`Hanken Grotesk`** | `400`, `500`, `600` | Body `16px / 1.6`, Caption `13px` |
| Kode / CLI Flags / Token | **`IBM Plex Mono`** | `400` | Monospace `14px` |

---

## 5. Bentuk, jarak, dan cahaya

### Radius & Chamfer
- **`8 px`** — kontrol kecil (input, tombol sekunder, node proses biasa).
- **`12 px`** — kartu (*card*), swatch warna, container ringkas.
- **`24 px`** — panel besar / section utama.
- **Chamfer `10 px`** — **hanya** untuk tombol aksi utama (`.primary`):
  `clip-path: polygon(10px 0, 100% 0, 100% calc(100% - 10px), calc(100% - 10px) 100%, 0 100%, 0 10px);`

### Skala jarak (*spacing*)
Gunakan kelipatan baku: **`4 / 8 / 16 / 24 / 32 / 48` px**.

### Arah cahaya & gradien (khusus logo/artwork)
- Cahaya datang dari **kiri atas (`135°`)**:
  `linear-gradient(135deg, #B8F1FA, #45C4E0 45%, #1F5E9E)`
- Untuk batang silinder logo, gunakan gradien horizontal `tube`:
  `#2496C4 (0%) -> #B8F1FA (30%) -> #45C4E0 (55%) -> #1F5E9E (100%)`.

### Permukaan, bayangan, dan tekstur
- **UI tetap *flat* dan *matte*** — tanpa *drop shadow* di semua kartu, tanpa *glow* neon, dan tanpa efek kaca berlebihan.
- **Bayangan elevasi opsional:** hanya untuk modal/popover (`0 8px 24px rgba(0, 0, 0, 0.28)`).
- **Tekstur latar:** garis diagonal **45° micro-hatch** tipis (`rgba(127, 221, 240, 0.025)`) **hanya** untuk karya seni *hero banner* / logo — dilarang di belakang teks body maupun diagram.

---

## 6. Layout

- **Desktop:** grid **12 kolom**, lebar maksimum **`1200 px`**, *gutter* **`24 px`**.
- **Mobile:** grid **4 kolom**, *gutter* **`16 px`**.
- **Panjang baris teks:** maksimum **`~70ch`** agar mudah dipindai dan nyaman dibaca.

---

## 7. Komponen

- **Tombol utama (`.primary`):** isi `#45C4E0`, teks `#0B1220`, font `Funnel Sans` `700`, chamfer `10px`. *Hover:* `#7FDDF0`. *Focus-visible:* outline `2px solid #0B1220`, offset `-5px`.
- **Tombol sekunder (`.secondary`):** latar transparan, border `2px solid #3B5275`, teks `#7FDDF0`, radius `8px`. *Hover:* border `#45C4E0`.
- **Input:** latar `#0B1220`, border `1px solid #3B5275`, radius `8px`, teks `#E6F0F7`, padding `12px`. *Focus-visible:* outline `2px solid #B8F1FA`, offset `2px`.
- **Card:** latar `#142038`, border `1px solid #22324D`, radius `12px`, padding `20px`, *flat* tanpa bayangan berat.
- **Badge status:** pill `border-radius: 99px`, padding `2px 12px`, `font-size: 13px`, `font-weight: 600`, font `Hanken Grotesk`, teks selalu `#0B1220` di atas `#3ED6A0` (Aktif), `#EAB668` (Perlu dicek), atau `#E87A83` (Ditolak).

---

## 8. Diagram

Gunakan tata bahasa diagram yang tenang dan konsisten di semua dokumentasi, README, dan presentasi (tanpa *background grid* di belakang node maupun label):

| Elemen | Gaya |
| --- | --- |
| **Proses biasa** | Isi `#142038`, border `#3B5275` (`2px`), sudut `rx=8`, teks `#E6F0F7` (`Hanken Grotesk` / `Funnel Sans`) |
| **Titik keamanan / verifikasi** | Bentuk **perisai**, isi `#142038`, border `#45C4E0` (`2.5–3px`) |
| **Hasil akhir (valid / PASS)** | Isi `#45C4E0`, teks `#0B1220` (tanpa border) |
| **Kondisi gagal / ditolak** | Isi `#142038`, border `#E87A83` (`2px`), sudut `rx=8`, **wajib** disertai label teks eksplisit (mis. `Gagal` / `Ditolak`) |
| **Konektor** | Garis **`2px`** warna **`#647D9E` (`connector`)**, ujung **panah solid** mengarah dari **kiri ke kanan** (cabang gagal turun vertikal) |

---

## 9. Gaya bahasa

- Gunakan kalimat **pendek, jelas, langsung, dan tenang**.
- Hindari hiperbola pemasaran, tanda seru berlebihan, emoji dekoratif, atau klaim yang tidak terverifikasi.
- Sebutkan status, angka, dan aturan secara presisi (mis. *Verifikasi dua langkah aktif.*, *Kontras 2.05:1 — Dilarang.*).

---

## 10. Design tokens CSS (`:root`)

Tersedia langsung di [`tokens.css`](tokens.css):

```css
:root {
  /* Palette — Calm Matte Navy + Restrained Cyan Accent */
  --navy-950: #0B1220;
  --navy-900: #0F1829;
  --surface: #142038;
  --line: #22324D;
  --line-strong: #3B5275;
  --connector: #647D9E;
  --cyan-200: #B8F1FA;
  --cyan-300: #7FDDF0;
  --cyan-400: #45C4E0;
  --blue-700: #1F5E9E;
  --text: #E6F0F7;
  --muted: #93A8C4;

  /* Status (muted, never neon) */
  --success: #3ED6A0;
  --warning: #EAB668;
  --danger: #E87A83;

  /* Typography — Funnel Sans (never Funnel Display) + Hanken Grotesk + IBM Plex Mono */
  --font-head: 'Funnel Sans', sans-serif;
  --font-body: 'Hanken Grotesk', sans-serif;
  --font-mono: 'IBM Plex Mono', monospace;

  /* Shape */
  --radius-sm: 8px;
  --radius-md: 12px;
  --radius-lg: 24px;
  --chamfer: 10px;

  /* Spacing */
  --space-1: 4px;
  --space-2: 8px;
  --space-3: 16px;
  --space-4: 24px;
  --space-5: 32px;
  --space-6: 48px;

  /* Elevation & Surface (flat calm UI, no neon glow) */
  --shadow-none: none;
  --shadow-elevated: 0 8px 24px rgba(0, 0, 0, 0.28);
  --grad-brand: linear-gradient(135deg, #B8F1FA, #45C4E0 45%, #1F5E9E);
}
```

---

## 11. Instruksi untuk developer / AI

1. **Jangan memodifikasi** file di `visual-style/` atau aset logo resmi (`assets/secopt-logo.png`, `assets/secopt-banner.png`, `assets/secopt-favicon.svg`) tanpa persetujuan tertulis `@lustresense`.
2. **Selalu gunakan token** dari `visual-style/tokens.css` — jangan menciptakan hex warna baru secara sepihak.
3. **Jaga kontras:** jangan pernah menaruh teks putih di atas `#45C4E0` (`2.05:1` — Dilarang); gunakan selalu `#0B1220` (`9.12:1`).
4. **Patuhi tipografi:** `Funnel Sans` (bukan `Funnel Display`, nol `Chakra Petch`) untuk heading/display/judul diagram, `Hanken Grotesk` untuk body/UI/caption, dan `IBM Plex Mono` untuk kode/CLI.
5. **Patuhi aturan ukuran logo:** `< 48px` wajib menggunakan `assets/secopt-favicon.svg` (perisai saja).
6. **Patuhi gaya diagram tenang:** node biasa `#142038`/`#3B5275`, konektor `#647D9E` 2px, node verifikasi perisai `#45C4E0` 3px, hasil `#45C4E0` teks `#0B1220`, gagal `#E87A83` + label teks.
7. **Jaga rasio 70/20/10**, permukaan *flat*, tanpa *background grid* di belakang teks/diagram, dan tanpa efek neon glow.
