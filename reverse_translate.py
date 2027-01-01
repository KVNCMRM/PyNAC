import re, os
translations = {
    # core/models.py
    '"Name"': '"İsim"',
    '"Username"': '"Kullanıcı Adı"',
    '"Password"': '"Parola"',
    '"Domain"': '"Alan Adı"',
    '"For WMI/Active Directory"': '"WMI/Active Directory İçin"',
    '"Secret / Enable Password"': '"Secret / Enable Parolası"',
    '"SNMP Community"': '"SNMP Topluluğu"',
    '"Credential"': '"Kimlik Bilgisi"',
    '"Credentials"': '"Kimlik Bilgileri"',
    '"IP Address"': '"IP Adresi"',
    '"Vendor"': '"Üretici / Marka"',
    '"Is Active"': '"Aktif mi?"',
    '"Last Scan"': '"Son Tarama"',
    '"Switch"': '"Anahtarlayıcı (Switch)"',
    '"Switches"': '"Anahtarlayıcılar (Switch\'ler)"',
    "'Authorized'": "'Yetkilendirildi'",
    "'Unauthorized'": "'Yetkisiz'",
    "'Quarantined'": "'Karantinada'",
    '"MAC Address"': '"MAC Adresi"',
    '"Hostname"': '"Makine Adı (Hostname)"',
    '"OS Type"': '"İşletim Sistemi"',
    '"Status"': '"Durum"',
    '"Compliance Status"': '"Uyumluluk Durumu"',
    '"Last Seen"': '"Son Görülme"',
    '"Connected Switch"': '"Bağlı Switch"',
    '"Port"': '"Port"',
    '"Device"': '"Cihaz"',
    '"Devices"': '"Cihazlar"',
    '"Action Taken"': '"Alınan Aksiyon"',
    '"Message"': '"Mesaj"',
    '"System Log"': '"Sistem Kaydı"',
    '"System Logs"': '"Sistem Kayıtları"',
    
    # policy/models.py
    "'Permit'": "'İzin Ver'",
    "'Deny'": "'Engelle'",
    "'Isolate (VLAN)'": "'İzole Et (VLAN)'",
    '"Policy Name"': '"Kural Adı"',
    '"Priority"': '"Öncelik"',
    '"Lower values have higher priority"': '"Düşük değerler daha yüksek önceliğe sahiptir"',
    '"Action"': '"Aksiyon (Eylem)"',
    '"VLAN ID"': '"VLAN ID"',
    '"VLAN ID for \'Isolate\' action"': '"İzole aksiyonu için hedeflenen VLAN numarası"',
    '"Description"': '"Açıklama"',
    '"Policy"': '"Ağ Kuralı"',
    '"Policies"': '"Ağ Kuralları"',
    '"Device Category"': '"Cihaz Kategorisi"',
    '"Active Directory OU"': '"Active Directory OU (Birim)"',
    '"Active Directory Group"': '"Active Directory Güvenlik Grubu"',
    "'Equals'": "'Eşittir (=)'",
    "'Contains'": "'İçerir (*)'",
    "'Regular Expression'": "'Düzenli İfade (Regex)'",
    "'Starts With'": "'Şununla Başlar'",
    '"Attribute"': '"Özellik (Kriter)"',
    '"Operator"': '"Operatör"',
    '"Value"': '"Değer"',
    '"Policy Rule"': '"Kural Koşulu"',
    '"Policy Rules"': '"Kural Koşulları"',
    
    # integrations/models.py
    '"Domain Name"': '"Domain Adı (FQDN)"',
    '"e.g., corp.local"': '"Örn. sirket.local"',
    '"LDAP Server URL"': '"LDAP Sunucu URL"',
    '"e.g., ldap://dc1.corp.local:389 or ldaps://dc1...:636"': '"Örn. ldap://dc.sirket.local:389"',
    '"Base DN"': '"Arama Kökü (Base DN)"',
    '"e.g., DC=corp,DC=local"': '"Örn. DC=sirket,DC=local"',
    '"Bind User DN"': '"Bağlantı Hesabı DN"',
    '"e.g., CN=ServiceAccount,OU=Services,DC=corp,DC=local"': '"Örn. CN=ADConnect,OU=Services,DC=sirket,DC=local"',
    '"Bind Password"': '"Bağlantı Parolası"',
    '"Active Directory Config"': '"Active Directory Bağlantısı"',
    '"Active Directory Configs"': '"Active Directory Bağlantıları"',
}

files_to_check = [
    'apps/core/models.py',
    'apps/policy/models.py',
    'apps/integrations/models.py',
    'apps/core/admin.py',
    'apps/policy/admin.py',
    'apps/integrations/admin.py'
]

for fp in files_to_check:
    if not os.path.exists(fp): continue
    with open(fp, "r") as f:
        content = f.read()
    
    # Reverse the translation!
    for en, tr in translations.items():
        content = content.replace(tr, en)
        
    with open(fp, "w") as f:
        f.write(content)

print("reversed")
