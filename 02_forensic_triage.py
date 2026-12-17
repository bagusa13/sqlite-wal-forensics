"""Menguji pemulihan pesan terhapus dan keutuhan hash SHA-256 pada 3 metode akses.

Setiap skenario diuji pada salinan kerja terpisah di folder 02_working_copies/:
- 1_raw_rb      : Baca byte file langsung ('rb') tanpa koneksi SQLite
- 2_uri_mode_ro : Koneksi baca SQLite URI (?mode=ro)
- 3_standard_rw : Koneksi standar sqlite3.connect lalu close()
"""

import csv
import hashlib
import json
import os
import re
import shutil
import sqlite3
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
EVIDENCE_DIR = os.path.join(BASE_DIR, "01_evidence")
WORK_DIR = os.path.join(BASE_DIR, "02_working_copies")
OUTPUT_DIR = os.path.join(BASE_DIR, "03_outputs")

SECRET_PATTERN = re.compile(rb"MSG_SECRET_\d{2}")
FAKE_CONTROL_PATTERN = re.compile(rb"MSG_FAKE_\d{2}")


def compute_sha256(file_path):
    """Hitung hash SHA-256 dari seluruh byte file."""
    with open(file_path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def extract_tags(raw_bytes, pattern):
    """Ambil seluruh kode pesan unik yang cocok dengan pola regex."""
    tags = set()
    for match in pattern.findall(raw_bytes):
        tags.add(match.decode("ascii"))
    return tags


def scan_raw_artifacts(file_path):
    """Pindai byte file ('rb') untuk mencari tag target dan kontrol negatif."""
    if not os.path.exists(file_path):
        return set(), set()
    with open(file_path, "rb") as f:
        raw_bytes = f.read()
    secrets = extract_tags(raw_bytes, SECRET_PATTERN)
    fakes = extract_tags(raw_bytes, FAKE_CONTROL_PATTERN)
    return secrets, fakes


def get_baseline_hashes(ev_dir, db_name):
    """Catat hash awal (T0) seluruh file bukti sebelum dibuka atau disalin."""
    hashes = {}
    for ext in ("", "-wal", "-shm"):
        fname = db_name + ext
        fpath = os.path.join(ev_dir, fname)
        if os.path.exists(fpath):
            hashes[fname] = compute_sha256(fpath)
    return hashes


def verify_hash_integrity(target_dir, baseline_hashes):
    """Bandingkan hash akhir (T2) terhadap hash awal (T0)."""
    changes = []
    for fname, old_hash in baseline_hashes.items():
        current_path = os.path.join(target_dir, fname)
        if not os.path.exists(current_path):
            changes.append(f"{fname} MISSING")
        elif compute_sha256(current_path) != old_hash:
            changes.append(f"{fname} MODIFIED")
    if not changes:
        return "INTACT (100% Match)"
    return "TAMPERED (" + ", ".join(changes) + ")"


def query_sqlite_rows(db_path, use_uri_ro):
    """Jalankan SELECT pada tabel messages memakai ?mode=ro atau koneksi biasa."""
    if use_uri_ro:
        uri = "file:" + db_path.replace("\\", "/") + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
    else:
        conn = sqlite3.connect(db_path)

    try:
        rows = conn.execute("SELECT body FROM messages;").fetchall()
    finally:
        # Tutup koneksi supaya efek penutupan SQLite (seperti auto-checkpoint) ikut tercatat
        conn.close()

    deleted_visible = 0
    for (body,) in rows:
        if SECRET_PATTERN.search(body.encode("utf-8")):
            deleted_visible += 1
    return {"active_visible": len(rows), "deleted_visible": deleted_visible}


def test_sqlite_access(ev_dir, work_root, db_name, method_dir, use_uri_ro, baseline_hashes):
    """Gandakan bukti ke salinan kerja, jalankan SELECT, lalu cek hash akhir T2."""
    target_dir = os.path.join(work_root, method_dir)
    shutil.copytree(ev_dir, target_dir)
    stats = query_sqlite_rows(os.path.join(target_dir, db_name), use_uri_ro)
    status = verify_hash_integrity(target_dir, baseline_hashes)
    return stats, status


def evaluate_scenario(scenario_name, db_name, secret_total):
    """Jalankan 3 metode uji pada satu skenario bukti dan kembalikan hasilnya."""
    ev_dir = os.path.join(EVIDENCE_DIR, scenario_name)
    baseline_hashes = get_baseline_hashes(ev_dir, db_name)

    db_size = os.path.getsize(os.path.join(ev_dir, db_name))
    wal_path = os.path.join(ev_dir, db_name + "-wal")
    wal_size = os.path.getsize(wal_path) if os.path.exists(wal_path) else 0

    work_root = os.path.join(WORK_DIR, scenario_name)
    os.makedirs(work_root, exist_ok=True)

    # Metode 1: Baca byte file langsung tanpa membuka koneksi SQLite
    dir_raw = os.path.join(work_root, "1_raw_rb")
    shutil.copytree(ev_dir, dir_raw)
    found_db, fp_db = scan_raw_artifacts(os.path.join(dir_raw, db_name))
    found_wal, fp_wal = scan_raw_artifacts(os.path.join(dir_raw, db_name + "-wal"))
    integrity_raw = verify_hash_integrity(dir_raw, baseline_hashes)

    unique_recovered = set(found_db)
    unique_recovered.update(found_wal)
    all_fakes = set(fp_db)
    all_fakes.update(fp_wal)
    recovery_pct = round((len(unique_recovered) / secret_total) * 100.0, 1)

    # Metode 2 & 3: Buka lewat mesin SQLite (?mode=ro vs koneksi baca-tulis biasa)
    ro_stats, integrity_ro = test_sqlite_access(
        ev_dir, work_root, db_name, "2_uri_mode_ro", True, baseline_hashes
    )
    rw_stats, integrity_rw = test_sqlite_access(
        ev_dir, work_root, db_name, "3_standard_rw", False, baseline_hashes
    )

    return {
        "scenario": scenario_name,
        "db_bytes": db_size,
        "wal_bytes": wal_size,
        "sql_visible_rows": rw_stats["active_visible"],
        "uri_ro_deleted_found": ro_stats["deleted_visible"],
        "recovered_db": len(found_db),
        "recovered_wal": len(found_wal),
        "total_recovered": len(unique_recovered),
        "recovery_rate_pct": recovery_pct,
        "false_positives": len(all_fakes),
        "hash_1_raw_rb": integrity_raw,
        "hash_2_uri_mode_ro": integrity_ro,
        "hash_3_standard_rw": integrity_rw,
        "baseline_hashes": baseline_hashes,
    }


def write_outputs(results, meta):
    """Simpan ringkasan CSV dan log hash T0/T2 ke folder 03_outputs/."""
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    csv_fields = [
        "scenario",
        "db_bytes",
        "wal_bytes",
        "sql_visible_rows",
        "uri_ro_deleted_found",
        "recovered_db",
        "recovered_wal",
        "total_recovered",
        "recovery_rate_pct",
        "false_positives",
        "hash_1_raw_rb",
        "hash_2_uri_mode_ro",
        "hash_3_standard_rw",
    ]
    csv_path = os.path.join(OUTPUT_DIR, "01_triage_summary.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=csv_fields)
        writer.writeheader()
        for row in results:
            row_csv = {}
            for key in csv_fields:
                row_csv[key] = row[key]
            writer.writerow(row_csv)

    secret_total = int(meta["secret_msg_count"])
    log_lines = [
        "=== CHAIN OF CUSTODY & INTEGRITY VERIFICATION LOG ===",
        f"Timestamp (UTC) : {datetime.now(timezone.utc).isoformat()}",
        f"Database File   : {meta['db_name']} (SQLite {sqlite3.sqlite_version})",
        f"Dataset         : {meta['normal_msg_count']} active control, {secret_total} deleted target",
        "",
    ]
    for r in results:
        log_lines.append(f"[{r['scenario']}] DB={r['db_bytes']} B | WAL={r['wal_bytes']} B")
        for fname, hval in r["baseline_hashes"].items():
            log_lines.append(f"  T0 SHA-256 ({fname}): {hval}")
        log_lines.append(
            f"  Recovery={r['total_recovered']}/{secret_total} ({r['recovery_rate_pct']}%) | "
            f"FP={r['false_positives']} | RawRB={r['hash_1_raw_rb']} | "
            f"UriRO={r['hash_2_uri_mode_ro']} | StdRW={r['hash_3_standard_rw']}"
        )
        log_lines.append("")

    log_path = os.path.join(OUTPUT_DIR, "02_chain_of_custody.log")
    with open(log_path, "w", encoding="utf-8") as f:
        f.write("\n".join(log_lines))


def short_status(full_status):
    """Ringkas teks status integritas supaya pas di kolom tabel terminal."""
    if full_status.startswith("INTACT"):
        return "INTACT"
    if "chat_sim.db MODIFIED" in full_status and "MISSING" in full_status:
        return "TAMPERED (.db/-wal/-shm)"
    if "MISSING" in full_status:
        return "TAMPERED (-wal/-shm hilang)"
    if "-shm MODIFIED" in full_status:
        return "TAMPERED (.db-shm ubah)"
    return "TAMPERED"


def print_summary_tables(results, meta):
    """Tampilkan ringkasan hasil uji RQ1 dan RQ2 ke layar terminal."""
    db_name = str(meta["db_name"])
    normal_total = int(meta["normal_msg_count"])
    secret_total = int(meta["secret_msg_count"])

    print("=" * 96)
    print(f"HASIL UJI SQLITE & WAL FORENSIC TRIAGE ({db_name} | SQLite {sqlite3.sqlite_version})")
    print(f"Dataset: {normal_total} pesan aktif + {secret_total} pesan dihapus (DELETE)")
    print("=" * 96)

    print("\n[TABEL 1 - RQ1] Sisa Pesan Terhapus (Baca Byte 'rb' vs SQL SELECT)")
    border1 = "+-----------------------+----------+----------+-----------+--------+--------+-----------+"
    print(border1)
    print(
        f"| {'Kondisi Database':<21} | {'Size DB':>8} | {'Size WAL':>8} | "
        f"{'SQL Hapus':>9} | {'Di .db':>6} | {'Di WAL':>6} | {'Terbaca':>9} |"
    )
    print(border1)

    total_fp = 0
    active_ok = True
    for r in results:
        if r["sql_visible_rows"] != normal_total:
            active_ok = False
        total_fp += r["false_positives"]
        sql_str = f"{r['uri_ro_deleted_found']}/{secret_total}"
        db_str = f"{r['recovered_db']}/{secret_total}"
        wal_str = f"{r['recovered_wal']}/{secret_total}"
        pct_str = f"{r['recovery_rate_pct']:5.1f}%"
        print(
            f"| {r['scenario']:<21} | {r['db_bytes']:>6} B | {r['wal_bytes']:>6} B | "
            f"{sql_str:>9} | {db_str:>6} | {wal_str:>6} | {pct_str:>9} |"
        )
    print(border1)
    status_aktif = f"{normal_total}/{normal_total} utuh per skenario" if active_ok else "berbeda tiap skenario"
    print(f"* Pesan Aktif (SQL SELECT): {status_aktif} | False Positive (MSG_FAKE): {total_fp} temuan.")

    print("\n[TABEL 2 - RQ2] Uji Keutuhan Hash SHA-256 (T2 Pasca-Uji vs T0 Awal)")
    border2 = "+-----------------------+-----------------+--------------------------+------------------------------+"
    print(border2)
    col_raw = "1_raw_rb ('rb')"
    print(f"| {'Kondisi Database':<21} | {col_raw:<15} | {'2_uri_mode_ro':<24} | {'3_standard_rw':<28} |")
    print(border2)
    for r in results:
        s1 = short_status(r["hash_1_raw_rb"])
        s2 = short_status(r["hash_2_uri_mode_ro"])
        s3 = short_status(r["hash_3_standard_rw"])
        print(f"| {r['scenario']:<21} | {s1:<15} | {s2:<24} | {s3:<28} |")
    print(border2)

    print("\n* Detail Kerusakan Bukti (TAMPERED):")
    for r in results:
        for label, key in (("2_uri_mode_ro", "hash_2_uri_mode_ro"), ("3_standard_rw", "hash_3_standard_rw")):
            val = r[key]
            if val.startswith("TAMPERED"):
                print(f"  - {r['scenario']} [{label}]: {val}")
    print(f"* File CSV & Log Hash lengkap tersimpan di: {OUTPUT_DIR}\n")


def main():
    meta_path = os.path.join(EVIDENCE_DIR, "00_scenario_meta.json")
    if not os.path.exists(meta_path):
        raise FileNotFoundError("Jalankan 01_build_evidence.py terlebih dahulu!")

    with open(meta_path, "r", encoding="utf-8") as f:
        meta = json.load(f)

    if os.path.exists(WORK_DIR):
        shutil.rmtree(WORK_DIR)
    os.makedirs(WORK_DIR, exist_ok=True)

    db_name = meta["db_name"]
    secret_total = int(meta["secret_msg_count"])

    results = []
    for sc in meta["scenarios"]:
        results.append(evaluate_scenario(sc, db_name, secret_total))

    write_outputs(results, meta)
    print_summary_tables(results, meta)


if __name__ == "__main__":
    main()
