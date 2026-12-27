import socket
import json
import datetime
import sys

ogrenci_no = "250401006"
esik_ms = 100 + int(ogrenci_no[-2:])

def ip_mi(deger):
    try:
        socket.inet_aton(deger)
        return True
    except OSError:
        return False

def dns_cozumle(hedef):
    baslangic = datetime.datetime.now()
    sonuc = []

    if ip_mi(hedef):
        tur = "Reverse DNS"
        try:
            hostname, diger_adlar, _ = socket.gethostbyaddr(hedef)
            sonuc = [hostname] + diger_adlar
            durum = "Basarili"
            severity = "Low"
            oneri = ""
        except socket.herror:
            durum = "PTR Bulunamadi"
            severity = "Low"
            oneri = "Bu IP icin PTR kaydi tanimli degil, ic ag takibi icin eklenebilir."
    else:
        tur = "Forward DNS"
        try:
            sonuc = socket.gethostbyname_ex(hedef)[2]
            durum = "Basarili"
            severity = "Low"
            oneri = ""
        except socket.gaierror:
            durum = "Cozumlenemedi"
            severity = "Medium"
            oneri = "Alan adini ve DNS ayarlarini kontrol edin."

    bitis = datetime.datetime.now()
    sure_ms = round((bitis - baslangic).total_seconds() * 1000, 3)

    if durum == "Basarili":
        if sure_ms > esik_ms * 2:
            severity = "High"
            oneri = "Ciddi DNS gecikmesi var, ag yuku veya DNS anomalisi incelenmeli."
        elif sure_ms > esik_ms:
            severity = "Medium"
            oneri = "Yanit suresi esik degerin uzerinde, DNS onbelleklemesi kontrol edilmeli."
        else:
            severity = "Low"
            oneri = "DNS sorgusu normal surede tamamlandi."

    return {
        "hedef": hedef,
        "zaman": baslangic.isoformat(),
        "tur": tur,
        "sonuc": sonuc,
        "sure_ms": sure_ms,
        "durum": durum,
        "severity": severity,
        "oneri": oneri
    }

if len(sys.argv) < 2:
    print("Kullanim: python3 250401006_MirayZehraOrhan_4.py <hedef1> <hedef2>")
    sys.exit()

sonuc = []
for hedef in sys.argv[1:]:
    cevap = dns_cozumle(hedef)
    sonuc.append(cevap)
    print(hedef, "->", cevap["sonuc"], "|", cevap["sure_ms"], "ms |", cevap["severity"])

rapor = {
    "ogrenci_no": ogrenci_no,
    "esik_ms": esik_ms,
    "toplam_sorgu": len(sonuc),
    "bulgular": sonuc
}

dosya = open("dns_rapor.json", "w", encoding="utf-8")
json.dump(rapor, dosya, indent=4, ensure_ascii=False)
dosya.close()
print("Rapor dns_rapor.json dosyasina kaydedildi.")
