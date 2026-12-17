# Analisis Persistensi Artefak Terhapus dan Integritas Bukti Digital pada SQLite Mode `DELETE` vs `WAL` Berbasis *Read-Only Forensic Triage*

Repositori PoC forensik digital (Level 1) untuk mengukur jumlah pesan terhapus (`DELETE`) yang masih tersisa di file `.db` dan `.db-wal` pada tiga kondisi SQLite, serta menguji dampak tiga metode akses terhadap keutuhan hash `SHA-256`.

![Alur Eksperimen Forensik SQLite WAL](docs/diagram_alur_forensik.png)

## Struktur Berkas

```text
sqlite-wal-forensics/
├── 00_run_all.py                  # Runner utama (menjalankan langkah 01 lalu 02)
├── 01_build_evidence.py           # Membuat 3 skenario bukti chat_sim.db ke 01_evidence/
├── 02_forensic_triage.py          # Uji 3 metode akses pada salinan kerja & verifikasi SHA-256
├── docs/
│   └── diagram_alur_forensik.png  # Diagram alur eksperimen
├── 01_evidence/                   # Sampel bukti sintetis awal (3 skenario + 00_scenario_meta.json)
├── 03_outputs/                    # Hasil eksekusi: 01_triage_summary.csv & 02_chain_of_custody.log
├── requirements.txt               # Catatan dependensi (Python Standard Library saja)
├── LICENSE                        # Lisensi MIT
└── .gitignore                     # Mengabaikan folder sementara (02_working_copies/, __pycache__/)
```

## Cara Menjalankan

Tidak perlu instalasi pustaka pihak ketiga karena seluruh skrip hanya memakai modul bawaan Python (`sqlite3`, `hashlib`, `shutil`, `re`, `csv`, `json`):

```bash
python 00_run_all.py
```

Atau jalankan bertahap:

```bash
python 01_build_evidence.py
python 02_forensic_triage.py
```

## Dataset Uji & Batasan Ruang Lingkup

- **Tokoh Fiktif (`chat_sim.db`):** `alex_sim` (pemilik perangkat), `emma_sim` (obrolan normal), dan `marcus_sim` (obrolan sensitif simulasi).
- **Isi Pesan:** `5` pesan kontrol aktif (`MSG_NORMAL_01..05`) + `20` pesan target yang dihapus dengan perintah `DELETE` (`MSG_SECRET_01..20`), serta pola kontrol negatif `MSG_FAKE_xx` untuk mengecek `0 False Positive`.
- **Ruang Lingkup & Keamanan:** Seluruh data bersifat sintetis dan pengujian dijalankan lokal tanpa koneksi keluar. Database terenkripsi (*SQLCipher*), opsi `PRAGMA secure_delete = ON`, serta perintah `VACUUM` berada di luar lingkup pengujian ini.

## Ringkasan Hasil (`chat_sim.db` | `Python 3.14.7`, `SQLite 3.50.4`)

| Skenario Uji | Ukuran (`.db` / `.db-wal`) | Query `SELECT` (Hapus) | Byte `.db` | Byte `.db-wal` | Total Terbaca (`FP`) | `1_raw_rb` `T2` | `2_uri_mode_ro` `T2` | `3_standard_rw` `T2` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- | :--- |
| `01_mode_delete` | `20480 B` / `0 B` | `0/20` | `14/20` | `0/20` | **14/20 (70.0%)** (`FP=0`) | **INTACT** | INTACT | INTACT |
| `02_wal_pre_checkpoint` | `4096 B` / `144232 B` | `0/20` | `0/20` | `20/20` | **20/20 (100.0%)** (`FP=0`) | **INTACT** | **TAMPERED** (`chat_sim.db-shm` berubah) | **TAMPERED** (`chat_sim.db` berubah, `-wal` & `-shm` hilang) |
| `03_wal_post_truncate` | `20480 B` / `0 B` | `0/20` | `14/20` | `0/20` | **14/20 (70.0%)** (`FP=0`) | **INTACT** | **TAMPERED** (`chat_sim.db-shm` berubah) | **TAMPERED** (`-wal` & `-shm` hilang) |

*(Seluruh skenario tetap menampilkan `5/5` pesan kontrol aktif melalui query SQL `SELECT`).*

## Kesimpulan Teknis

1. **Berkas `.db-wal` sebelum *checkpoint* menyimpan 100% pesan terhapus:** Saat `chat_sim.db` baru berukuran `4096 B` (`0/20`), file `chat_sim.db-wal` (`144232 B`) masih menyimpan utuh **20/20 (100.0%)** pesan `MSG_SECRET`.
2. **Mode `DELETE` & pasca-`TRUNCATE` menyisakan 70% di `.db`:** Sebanyak `14/20 (70.0%)` pesan (`MSG_SECRET_07..20`) masih terbaca di ruang kosong B-Tree `.db`, sedangkan `6` pesan awal (`MSG_SECRET_01..06`) tertimpa saat penggabungan halaman leaf B-Tree memindahkan `MSG_SECRET_15..20` sebelum penghapusan selesai (`5` halaman total, `2` halaman masuk `freelist`).
3. **Koneksi SQL biasa dan `?mode=ro` tidak aman di mode WAL:** Koneksi standar (`3_standard_rw`) memicu *auto-checkpoint* sehingga mengubah `.db` serta menghapus `-wal` dan `-shm`, sedangkan URI `?mode=ro` (`2_uri_mode_ro`) tetap mengubah hash `chat_sim.db-shm`. Hanya pembacaan byte langsung `'rb'` (`1_raw_rb`) yang menjaga seluruh hash tetap `INTACT`.

## Daftar Pustaka

1. SQLite Consortium, *"Pragma statements supported by SQLite,"* SQLite Documentation. Available: https://www.sqlite.org/pragma.html
2. SQLite Consortium, *"Database File Format,"* SQLite Documentation. Available: https://www.sqlite.org/fileformat.html
3. SQLite Consortium, *"Write-Ahead Logging,"* SQLite Documentation. Available: https://www.sqlite.org/wal.html
4. K. Kent, S. Chevalier, T. Grance, and H. Dang, *"Guide to Integrating Forensic Techniques into Incident Response,"* NIST Special Publication 800-86, Aug. 2006, doi: `10.6028/NIST.SP.800-86`.
5. S. Nemetz, S. Schmitt, and F. Freiling, *"A standardized corpus for SQLite database forensics,"* Digital Investigation, vol. 24, suppl., pp. S121-S130, Mar. 2018, doi: `10.1016/j.diin.2018.01.015`.
6. C. Meng and H. Baier, *"bring2lite: A Structural Concept and Tool for Forensic Data Analysis and Recovery of Deleted SQLite Records,"* Digital Investigation, vol. 29, suppl., pp. S31-S41, Jul. 2019, doi: `10.1016/j.diin.2019.04.017`.
7. S. Jung and J. Park, *"WALRUS: Reconstructing deleted and encrypted SQLite WAL pages from unallocated space,"* Forensic Science International: Digital Investigation, vol. 58, art. 302188, Sep. 2026, doi: `10.1016/j.fsidi.2026.302188`.
