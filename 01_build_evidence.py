"""Membuat 3 kondisi sampel database chat_sim.db di folder 01_evidence/.

Isi skenario simulasi (seluruh nama akun dan pesan bersifat fiktif):
- 5 pesan normal (alex_sim <-> emma_sim) dibiarkan tetap aktif.
- 20 pesan sensitif (alex_sim <-> marcus_sim) dihapus memakai SQL DELETE.
"""

import json
import os
import shutil
import sqlite3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
EVIDENCE_DIR = os.path.join(BASE_DIR, "01_evidence")
TEMP_DIR = os.path.join(BASE_DIR, "_live_tmp")
DB_NAME = "chat_sim.db"

# Format: (nama_folder, journal_mode, kapan_file_disalin)
SCENARIOS = [
    ("01_mode_delete", "DELETE", "after_close"),
    ("02_wal_pre_checkpoint", "WAL", "before_close"),
    ("03_wal_post_truncate", "WAL", "after_truncate"),
]

NORMAL_TEXTS = [
    "[MSG_NORMAL_01] Halo Emma, catatan praktikum basis data buat besok sudah kamu rapikan belum? Nanti jam 2 siang ketemu di perpus lantai dua yuk.",
    "[MSG_NORMAL_02] Hai Alex, baru aja beres nih dan draf slide sudah kuunggah ke folder bareng. Besok pagi ingetin ya buat bawa flashdisk cadangan.",
    "[MSG_NORMAL_03] Siap Emma, aku udah booking ruang diskusi B-204 buat dua jam biar kita bisa latihan presentasi sambil ngepasin waktunya.",
    "[MSG_NORMAL_04] Oke mantap! Kabari aja kalau mau nitip kopi sebelum masuk perpus, kedai dekat auditorium akhirnya udah buka lagi minggu ini.",
    "[MSG_NORMAL_05] Es kopi hitam satu aja buatku ya, sampai ketemu jam dua di meja depan perpus. Sekalian bawa charger laptop kalau sempat.",
]

SECRET_TEXTS = [
    "[MSG_SECRET_01] Marcus, ini kunci sementara SIM-KEY-8401 buat server uji lokal kita. Tolong simpan di catatan offline dulu terus langsung hapus chat ini ya.",
    "[MSG_SECRET_02] Oke masuk Alex, password admin sandbox barusan udah kuganti jadi SimPass!2026_02 sebelum sesi audit lokal dimulai malam ini.",
    "[MSG_SECRET_03] Jangan lupa hapus token API simulasi SIM-TOK-9903 dari file konfigurasi lokal biar nggak kebaca pas dicek lewat query biasa.",
    "[MSG_SECRET_04] Aman, jalur backup snapshot di /sandbox/vault_04 udah kucek dan log ekspor sementara di dasbor uji juga udah kubersihkan.",
    "[MSG_SECRET_05] Catat juga PIN darurat SIM-PIN-5505 buat akses konsol pemeliharaan malam ini, simpan offline aja jangan ditaruh di folder bersama.",
    "[MSG_SECRET_06] Siap, paket patch v2.4-sim udah dipasang tanpa restart layanan utama supaya cache prosesnya nggak langsung ke-reset.",
    "[MSG_SECRET_07] Kode referensi uji SIM-INV-7707 jangan dimasukin ke spreadsheet dulu ya, cukup bahas di chat ini sampai pencocokan log selesai.",
    "[MSG_SECRET_08] Marcus, kabari kalau passphrase lokal SIM-PHRASE-08 udah kamu terima, abis itu bersihin riwayat chat ini dari aplikasimu.",
    "[MSG_SECRET_09] Udah jalan Alex, frasa tadi bisa buka kontainer sandbox dengan lancar dan token sesi lokalnya sekalian kuganti baru.",
    "[MSG_SECRET_10] Token dummy SIM-END-1010 jangan dikirim lewat email ya, simpan aja semua catatan teknis di berkas lokal yang terpisah.",
    "[MSG_SECRET_11] Update kondisi VM simulasi: aturan firewall B-11 udah aktif ngeblok akses luar dan cuma buka jalur loopback lokal buat tim.",
    "[MSG_SECRET_12] Sinkronisasi batch transaksi fiktif SIM-TX-1212 barusan kelar, tolong cocokin nilai checksum-nya sebelum worker lokal dimatikan.",
    "[MSG_SECRET_13] Checksum-nya udah cocok semua. Ini sekalian kukirim kode bypass darurat SIM-OVR-1313 buat jaga-jaga kalau skrip uji kena timeout.",
    "[MSG_SECRET_14] Kode daruratnya udah kusimpan rapi. Nanti ingetin juga buat hapus label artefak SIM-ART-1414 sesudah sesi latihan selesai.",
    "[MSG_SECRET_15] Marcus, secret akun layanan simulasi SIM-SVC-1515 barusan kuperbarui, tolong pastiin query SELECT standar nggak nampilin isinya.",
    "[MSG_SECRET_16] Udah kucek aman di tabel utama. Lanjut aku pasang nomor seri sertifikat uji SIM-CERT-1616 di lingkungan sandbox sekarang ya.",
    "[MSG_SECRET_17] Sertifikatnya terbaca normal. Ini tiket sesi uji terakhir SIM-TKT-1717 biar rangkaian pengujian malam ini bisa langsung kita tutup.",
    "[MSG_SECRET_18] Oke tiket diterima, aku arsipkan dulu ringkasan log simulasi di disk lokal sebelum bersih-bersih seluruh pesan rahasia kita.",
    "[MSG_SECRET_19] Dari sisiku tinggal catat kode audit simulasi SIM-AUD-1919 buat pelengkap catatan uji coba malam ini.",
    "[MSG_SECRET_20] Semua catatan akhir (SIM-FIN-2020) udah aman. Aku hapus seluruh dua puluh pesan rahasia ini dari obrolan sekarang ya.",
]


def build_chat_rows(texts, peer, start_hour, start_min, step_min, second):
    """Susun pasangan pengirim, penerima, isi pesan, dan waktu kirim fiktif."""
    rows = []
    for idx, body in enumerate(texts):
        if idx % 2 == 0:
            sender, receiver = "alex_sim", peer
        else:
            sender, receiver = peer, "alex_sim"
        minute = start_min + (idx * step_min)
        sent_at = f"2026-12-14 {start_hour:02d}:{minute:02d}:{second:02d}"
        rows.append((sender, receiver, body, sent_at))
    return rows


def clean_dir(folder_path):
    if os.path.exists(folder_path):
        shutil.rmtree(folder_path)
    os.makedirs(folder_path, exist_ok=True)


def copy_sqlite_files(source_db, target_dir):
    """Salin .db beserta -wal dan -shm (jika ada) lengkap dengan timestamp aslinya."""
    os.makedirs(target_dir, exist_ok=True)
    db_file = os.path.basename(source_db)
    for ext in ("", "-wal", "-shm"):
        src = source_db + ext
        if os.path.exists(src):
            shutil.copy2(src, os.path.join(target_dir, db_file + ext))


def create_scenario(scenario_name, journal_mode, copy_stage, all_rows):
    work_dir = os.path.join(TEMP_DIR, scenario_name)
    out_dir = os.path.join(EVIDENCE_DIR, scenario_name)
    os.makedirs(work_dir, exist_ok=True)
    live_db = os.path.join(work_dir, DB_NAME)

    conn = sqlite3.connect(live_db)
    try:
        cur = conn.cursor()
        cur.execute(f"PRAGMA journal_mode = {journal_mode};")
        if journal_mode == "WAL":
            # Matikan checkpoint otomatis supaya file .db-wal tetap penuh sebelum uji
            cur.execute("PRAGMA wal_autocheckpoint = 0;")

        cur.execute(
            """
            CREATE TABLE messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender TEXT NOT NULL,
                receiver TEXT NOT NULL,
                body TEXT NOT NULL,
                sent_at TEXT NOT NULL
            );
            """
        )
        conn.commit()

        # Simpan tiap 2 pesan agar transaksi WAL terbentuk bertahap seperti aplikasi chat
        for idx, row in enumerate(all_rows, start=1):
            cur.execute(
                "INSERT INTO messages (sender, receiver, body, sent_at) VALUES (?, ?, ?, ?);",
                row,
            )
            if idx % 2 == 0:
                conn.commit()
        conn.commit()

        cur.execute("DELETE FROM messages WHERE body LIKE '%MSG_SECRET_%';")
        conn.commit()

        if copy_stage == "before_close":
            # Disalin sebelum close() agar .db-wal tidak langsung dipindahkan dan dihapus
            copy_sqlite_files(live_db, out_dir)
        elif copy_stage == "after_truncate":
            cur.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            copy_sqlite_files(live_db, out_dir)
    finally:
        conn.close()

    if copy_stage == "after_close":
        copy_sqlite_files(live_db, out_dir)


def main():
    clean_dir(EVIDENCE_DIR)
    clean_dir(TEMP_DIR)

    all_rows = []
    all_rows.extend(build_chat_rows(NORMAL_TEXTS, "emma_sim", 8, 1, 2, 15))
    all_rows.extend(build_chat_rows(SECRET_TEXTS, "marcus_sim", 9, 1, 1, 30))

    try:
        for name, mode, stage in SCENARIOS:
            create_scenario(name, mode, stage, all_rows)
    finally:
        if os.path.exists(TEMP_DIR):
            shutil.rmtree(TEMP_DIR)

    meta = {
        "db_name": DB_NAME,
        "sqlite_version": sqlite3.sqlite_version,
        "personas": ["alex_sim", "emma_sim", "marcus_sim"],
        "normal_msg_count": len(NORMAL_TEXTS),
        "secret_msg_count": len(SECRET_TEXTS),
        "scenarios": [name for name, _, _ in SCENARIOS],
    }
    with open(os.path.join(EVIDENCE_DIR, "00_scenario_meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)

    print(f"[01_build_evidence] Selesai membuat {len(SCENARIOS)} skenario di: {EVIDENCE_DIR}")
    for name, _, _ in SCENARIOS:
        sc_dir = os.path.join(EVIDENCE_DIR, name)
        info_list = []
        for fn in sorted(os.listdir(sc_dir)):
            size = os.path.getsize(os.path.join(sc_dir, fn))
            info_list.append(f"{fn} ({size} B)")
        print(f"  - {name:24s}: " + ", ".join(info_list))


if __name__ == "__main__":
    main()
