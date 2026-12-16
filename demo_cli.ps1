# Skenario demo untuk video (PowerShell). Jalankan dari folder SecureShare:
#   powershell -ExecutionPolicy Bypass -File demo_cli.ps1
$ErrorActionPreference = "Continue"
Remove-Item -Recurse -Force demo_out -ErrorAction SilentlyContinue
New-Item -ItemType Directory demo_out | Out-Null
"Kontrak kerja sama PT Maju Jaya - nilai Rp 2.500.000.000 - RAHASIA" | Out-File -Encoding utf8 demo_out\kontrak.txt

Write-Host "`n=== 1. Alice dan Bob membuat pasangan kunci ===" -ForegroundColor Cyan
python -m secureshare keygen --name alice --out demo_out/keys
python -m secureshare keygen --name bob   --out demo_out/keys
python -m secureshare keygen --name mallory --out demo_out/keys

Write-Host "`n=== 2. Alice mengirim kontrak ke Bob (ECDH + AES-GCM + ECDSA) ===" -ForegroundColor Cyan
python -m secureshare send --key demo_out/keys/alice.key --to demo_out/keys/bob.pub --in demo_out/kontrak.txt --out demo_out/kontrak.ss

Write-Host "`n=== 3. Isi paket (yang terlihat penyadap) ===" -ForegroundColor Cyan
python -m secureshare inspect --in demo_out/kontrak.ss

Write-Host "`n=== 4. Bob menerima dan memverifikasi ===" -ForegroundColor Cyan
python -m secureshare receive --key demo_out/keys/bob.key --from demo_out/keys/alice.pub --in demo_out/kontrak.ss --out-dir demo_out/inbox_bob
Get-Content demo_out/inbox_bob/kontrak.txt

Write-Host "`n=== 5. Serangan: Mallory mencoba membuka paket ===" -ForegroundColor Yellow
python -m secureshare receive --key demo_out/keys/mallory.key --from demo_out/keys/alice.pub --in demo_out/kontrak.ss --out-dir demo_out/inbox_mallory

Write-Host "`n=== 6. Serangan: Mallory mengubah nama file di paket ===" -ForegroundColor Yellow
(Get-Content demo_out/kontrak.ss -Raw) -replace '"filename": "kontrak.txt"', '"filename": "kontrak_palsu.txt"' | Set-Content demo_out/kontrak_tampered.ss
python -m secureshare receive --key demo_out/keys/bob.key --from demo_out/keys/alice.pub --in demo_out/kontrak_tampered.ss --out-dir demo_out/inbox_bob

Write-Host "`n=== 7. Serangan: Mallory menyamar sebagai Alice ===" -ForegroundColor Yellow
python -m secureshare send --key demo_out/keys/mallory.key --to demo_out/keys/bob.pub --in demo_out/kontrak.txt --out demo_out/palsu.ss
python -m secureshare receive --key demo_out/keys/bob.key --from demo_out/keys/alice.pub --in demo_out/palsu.ss --out-dir demo_out/inbox_bob
