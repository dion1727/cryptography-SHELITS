# Tutorial penggunaan SHELITS Project

## 1. Menjalankan aplikasi

1. Ekstrak ZIP aplikasi.
2. Jalankan `JALANKAN_SHELITS.bat`.
3. Browser membuka aplikasi lokal.
4. Navigasi menu berada di sisi kiri. Klik menu untuk berpindah halaman. Nomor halaman di bagian atas ikut berubah.

Tampilan desktop menggunakan satu layar untuk setiap menu. Pindah halaman dilakukan melalui menu, bukan dengan scroll ke bawah.

## 2. Persiapan pertama

1. Pada layar awal, buat Root CA.
2. Gunakan nama `SHELITS Project Root CA`.
3. Buat password Root CA minimal 8 karakter.
4. Simpan password tersebut karena akan digunakan saat mendaftarkan akun.

## 3. Membuat akun Dion

1. Klik **Daftar akun**.
2. Isi username `dion`.
3. Isi nama `Dion`.
4. Isi email `dion@shelits.local`.
5. Buat password akun minimal 8 karakter.
6. Masukkan password Root CA.
7. Klik **Daftarkan akun**.

Aplikasi membuat pasangan kunci RSA 2048-bit, CSR, dan sertifikat X.509 untuk Dion.

## 4. Membuat akun Paskal

1. Klik **Keluar akun** pada sidebar.
2. Klik **Daftar akun**.
3. Isi username `paskal`, nama `Paskal`, dan email `paskal@shelits.local`.
4. Buat password Paskal sendiri.
5. Masukkan password Root CA yang sama.
6. Klik **Daftarkan akun**.
7. Keluar dari akun Paskal setelah pendaftaran selesai.

## 5. Dion mengirim pesan

1. Login sebagai `dion`.
2. Buka menu **Kirim pesan**.
3. Pilih atau ketik `paskal@shelits.local` pada kolom penerima.
4. Isi subjek dan pesan.
5. Tambahkan satu lampiran jika diperlukan. Jenis berkas bebas (misalnya PDF, DOCX, XLSX, PPTX, PNG, JPG, ZIP, atau TXT); ukuran maksimal 4 MB.
6. Masukkan password akun Dion untuk membuka kunci privat.
7. Klik **Tanda tangani dan siapkan paket**.

Aplikasi membuat paket utama `.txt` (teks UTF-8 berisi struktur JSON bertanda tangan agar bisa dibuka di editor teks sekaligus diimpor untuk verifikasi). Format alternatif `.sigmsg` dan `.json` juga tersedia. Jika ada lampiran, tombol terpisah mengunduh lampiran dalam format aslinya. Jika Dion dan Paskal berada pada instalasi lokal yang sama, pesan otomatis masuk ke kotak masuk Paskal.

## 6. Paskal membuka dan memverifikasi pesan

1. Klik **Keluar akun**.
2. Login sebagai `paskal`.
3. Buka menu **Kotak masuk**.
4. Pilih pesan dari Dion.
5. Klik **Verifikasi**.
6. Pastikan sertifikat dan tanda tangan sama-sama valid.
7. Jika pesan memiliki lampiran, unduh setelah verifikasi berhasil. Lampiran diunduh memakai nama, ekstensi, dan tipe berkas aslinya.

## 7. Melihat password

Setiap kolom password memiliki tombol **LIHAT**. Klik untuk menampilkan password sementara di layar. Klik **SEMBUNYIKAN** untuk menyamarkannya kembali. Fitur ini tersedia pada login, pendaftaran, Root CA, dan tanda tangan.

## 8. Pertukaran antarperangkat

1. Dion mengunduh paket `.txt` (utama), `.sigmsg`, atau `.json` dari pesan terkirim.
2. Dion mengunduh Root CA dari menu **PKI & sertifikat**.
3. Pindahkan kedua file ke perangkat Paskal. Root CA harus dibagikan melalui kanal terpisah yang dipercaya.
4. Paskal membuka menu **PKI & sertifikat** dan mengimpor Root CA.
5. Paskal membuka menu **Kotak masuk** dan mengimpor paket `.txt`, `.sigmsg`, atau `.json`.
6. Jalankan verifikasi.

## 9. Penjelasan algoritma

- **RSA 2048-bit** membuat pasangan kunci publik dan privat.
- **RSA-PSS** membuat tanda tangan digital.
- **SHA-256** menghitung digest untuk proses tanda tangan.
- **MGF1 dengan SHA-256** dan salt 32 byte menjadi parameter RSA-PSS.
- **CSR** adalah permintaan sertifikat yang ditandatangani pemilik kunci privat.
- **X.509** adalah format sertifikat identitas.
- **Root CA** menjadi trust anchor yang menerbitkan sertifikat pengguna.

Tanda tangan digital tidak mengenkripsi isi pesan. Isi pesan tetap dapat dibaca. Tanda tangan digunakan untuk memeriksa integritas pesan dan autentikasi penanda tangan.
