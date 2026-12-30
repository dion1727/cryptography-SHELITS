<div align="center">
  <img src="static/favicon.svg" width="76" alt="Monogram SHELITS">
  <h1>SHELITS Project</h1>
  <p><strong>Tanda tangan digital untuk pesan dan lampiran</strong></p>
  <p>
    <img alt="Python 3.10+" src="https://img.shields.io/badge/Python-3.10%2B-640f1c?style=flat-square&amp;labelColor=31070d">
    <img alt="Tanda tangan RSA-PSS" src="https://img.shields.io/badge/RSA--PSS-SHA--256-640f1c?style=flat-square&amp;labelColor=31070d">
    <img alt="PKI X.509" src="https://img.shields.io/badge/PKI-X.509-90662e?style=flat-square&amp;labelColor=31070d">
  </p>
  <p><a href="#mulai">Mulai</a> &nbsp; · &nbsp; <a href="#galeri">Galeri</a> &nbsp; · &nbsp; <a href="#simulasi">Simulasi</a> &nbsp; · &nbsp; <a href="#pengujian">Pengujian</a> &nbsp; · &nbsp; <a href="TUTORIAL_PENGGUNAAN.md">Tutorial lengkap</a></p>
</div>

![Halaman masuk SHELITS dengan latar pagoda dan sakura](docs/screenshots/login.webp)

Bagaimana penerima tahu siapa yang menandatangani pesan dan apakah lampirannya masih utuh? **SHELITS** memperlihatkan dua pemeriksaan itu dalam satu kotak masuk. Aplikasi web lokal ini memeriksa sertifikat pengirim terhadap otoritas sertifikat (Root CA) yang dipercaya, lalu memeriksa tanda tangan paket dengan kunci publik pengirim.

> [!IMPORTANT]
> Tanda tangan digital tidak mengenkripsi pesan. Siapa pun yang memiliki paket dapat membaca isinya. Gunakan data contoh untuk praktikum.

## Mulai

Siapkan **Python 3.10+** dengan modul `venv` dan koneksi internet untuk memasang [dependensi](requirements.txt). Ekstrak ZIP, lalu jalankan aplikasi dari folder proyek.

| Sistem | Cara menjalankan |
| --- | --- |
| Windows | Klik dua kali [JALANKAN_SHELITS.bat](JALANKAN_SHELITS.bat) |
| macOS atau Linux | Jalankan `bash JALANKAN_SHELITS_MAC_LINUX.sh` |

Kedua skrip menyiapkan `.venv` dan menjalankan server di [127.0.0.1:8787](http://127.0.0.1:8787). Biarkan terminal terbuka. Tekan **Ctrl+C** untuk menghentikan server.

<details>
<summary>Instalasi manual dan pilihan port</summary>

**Windows PowerShell**

```powershell
py -3 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe app.py
```

**macOS dan Linux**

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python app.py
```

Jika port utama sedang dipakai, tambahkan `--port 8788 --no-browser` setelah `app.py` dan buka http://127.0.0.1:8788.

</details>

## Galeri

Klik gambar untuk melihat detail. Seluruh identitas di galeri menggunakan akun uji.

| 01 · Beranda | 02 · Identitas digital |
| :--- | :--- |
| [![Ringkasan aktivitas dan status Root CA](docs/screenshots/home.png)](docs/screenshots/home.png) | [![Identitas akun, CSR dan sertifikat publik](docs/screenshots/identity.png)](docs/screenshots/identity.png) |
| **03 · Kirim pesan** | **04 · Verifikasi di kotak masuk** |
| [![Formulir pesan dan parameter RSA-PSS](docs/screenshots/compose.png)](docs/screenshots/compose.png) | [![Hasil pemeriksaan sertifikat dan tanda tangan](docs/screenshots/verified.png)](docs/screenshots/verified.png) |
| **05 · PKI dan sertifikat** | **06 · Lab dan panduan** |
| [![Root CA dan daftar otoritas tepercaya](docs/screenshots/pki.png)](docs/screenshots/pki.png) | [![Hasil tujuh skenario praktikum](docs/screenshots/lab.png)](docs/screenshots/lab.png) |

## Simulasi

1. **Siapkan Root CA** saat aplikasi pertama kali dibuka. Simpan kata sandi CA untuk menerbitkan sertifikat akun.
2. **Daftarkan dua akun** pada instalasi yang sama. Gunakan `nara@example.test` dan `sari@example.test`. Keluar dari akun pertama sebelum mendaftarkan akun kedua.
3. **Masuk sebagai Nara** dan buka **Kirim pesan**. Pilih Sari sebagai penerima, tulis pesan, lalu tambahkan lampiran hingga 4 MiB jika perlu. Masukkan kata sandi Nara untuk menandatangani paket.
4. **Masuk sebagai Sari** dan pilih pesan di **Kotak masuk**. Tekan **Verifikasi** dan periksa kedua hasilnya.

```mermaid
flowchart LR
    A[Pesan dan lampiran] --> B[Tanda tangan RSA-PSS]
    B --> C[Paket pesan]
    C --> D{Sertifikat dipercaya?}
    D -->|Ya| E{Tanda tangan valid?}
    D -->|Tidak| F[Ditolak]
    E -->|Tidak| F
    E -->|Ya| G[Diterima]
```

**Antarperangkat** · Alamat email berfungsi sebagai identitas lokal. SHELITS tidak mengirim email melalui SMTP. Untuk instalasi berbeda, ekspor paket `.txt` berisi JSON UTF-8 atau pilih `.sigmsg` maupun `.json`. Penerima perlu memperoleh sertifikat publik Root CA melalui kanal tepercaya yang terpisah, mengimpornya di **PKI & sertifikat**, lalu mengimpor paket di **Kotak masuk**.

## Apa yang diperiksa?

| Komponen | Peran |
| --- | --- |
| Identitas | Saat pendaftaran, aplikasi membuat pasangan kunci RSA 2048 bit, permintaan sertifikat (CSR), dan sertifikat X.509. |
| Sertifikat | Aplikasi memeriksa penerbit, masa berlaku, dan kesesuaian identitas pengirim dengan sertifikat yang diterbitkan CA lokal. |
| Tanda tangan | RSA-PSS memakai SHA-256, MGF1 dengan SHA-256, dan salt 32 byte. Data yang ditandatangani mencakup pengirim, penerima, subjek, isi pesan, waktu, dan lampiran. |

Kepercayaan terhadap identitas bergantung pada proses penerbitan sertifikat di lab. Aplikasi belum memeriksa pencabutan sertifikat melalui layanan CRL atau OCSP operasional.

## Pengujian

Pilih **Lab & panduan → Jalankan pengujian** untuk mencoba tujuh skenario dengan kunci sementara. Penolakan terhadap pesan yang berubah merupakan hasil yang diharapkan. Untuk menjalankan [tes otomatis](tests/test_shelits.py), gunakan Python dari lingkungan virtual proyek.

```bash
python -m unittest discover -s tests -v
```

| Berkas | Fungsi |
| --- | --- |
| [app.py](app.py) | Server lokal, sesi akun, dan kotak pesan |
| [crypto_core.py](crypto_core.py) | Operasi tanda tangan dan sertifikat |
| [tanda_tangan.py](tanda_tangan.py) | Praktikum pesan asli, pesan yang diubah, dan kunci berbeda |
| [pki_lab.py](pki_lab.py) | Praktikum penerbitan dan verifikasi sertifikat |
| [static/](static/) | Antarmuka, logo, dan latar pagoda |

## Data lokal

Server hanya mendengarkan di `127.0.0.1`. Akun, kunci privat terenkripsi, sertifikat, dan riwayat pesan disimpan di [data/](data/README.txt). Simpan kata sandi dan kunci privat di perangkat sendiri.

[.gitignore](.gitignore) mengecualikan data lokal, berkas `.env`, kunci, dan keluaran praktikum. Periksa `git status` sebelum melakukan commit, terutama jika paket atau lampiran disimpan dengan nama baru.
