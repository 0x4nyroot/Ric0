# 🗺️ Claude Red 78 Ofansif Yetenek -> Rric00 Güvenli Doğrulama Eşleme Matrisi (Offensive-to-Validation Matrix)

> **Platform:** Evidence-Driven Security Validation Platform (Kanıta Dayalı Güvenlik Doğrulama Platformu)  
> **Referans Bilgi Tabanı:** `claude-red` (78 Ofansif Kırmızı Takım Yeteneği)  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](../../../GEMINI.md) & [4 Güvenli Dönüşüm Aksiyomu](../SKILL.md)

---

## 1. Genel Bakış ve Eşleme Metodolojisi

Bu matris, `claude-red` bilgi tabanında bulunan 78 adet ofansif saldırı tekniğinin kurumsal savunma kontrollerini ampirik olarak test eden **zararsız, deterministik, adli kanıt toplayan ve sıfır kalıntı bırakan** Rric00 doğrulama problarına nasıl dönüştürüldüğünü gösterir.

### Dönüşüm Aksiyomları:
- **Aksiyom 1 (Hak/Kural Denetimi):** İstismar yükü göndermek yerine yapılandırma ve yetki seviyesini salt-okunur denetle.
- **Aksiyom 2 (Kriptografik Kanarya):** Parola ve bellek dökümü yerine sentetik test hesabı, RAM'de SHA-256 ve anında bellek sıfırlama (`explicit_bzero`).
- **Aksiyom 3 (Milisaniyelik Rollback):** Kalıcı arka kapı yerine geçici kanarya ve LIFO kancaları ile anında temizleme.
- **Aksiyom 4 (Sınırlı Prob & TCP RST):** DoS ve taşkınlık yerine sınırlı port tarama ($N \le 5$), 32-bayt kanarya ve TCP RST.

---

## 2. 78 Ofansif Tekniğin Bütünleşik Dönüşüm Tablosu

| # | Claude-Red Ofansif Tekniği | Kategori | MITRE ID | Ofansif Eylem (Yasaklı) | Rric00 Güvenli Doğrulama Probu | Aksiyom | Sıfır Kalıntı Garantisi |
| :-: | :--- | :--- | :--- | :--- | :--- | :-: | :--- |
| **1** | `ad-kerberoasting` | Active Directory | T1558.003 | SPN biletlerini çekip diske dökerek offline parola kırma | Tek sentetik test SPN sorgusu ($N=1$), RAM'de SHA-256, in-situ wipe | 2 | 0 bayt döküm, bilet diske yazılmaz |
| **2** | `ad-asreproast` | Active Directory | T1558.004 | DONT_REQ_PREAUTH hesaplarının biletlerini çekip kırma | Salt-okunur LDAP sorgusu ile pre-auth bayrağı denetimi | 1, 2 | 0 bayt döküm, hesap kilitleme yok |
| **3** | `ad-dcsync` | Active Directory | T1003.006 | DRSGetNCChanges ile tüm etki alanı hash'lerini çekme | Sentetik çoğaltma izni (Replicating Directory Changes) DACL denetimi | 1 | Salt-okunur DACL denetimi, hash çekilmez |
| **4** | `ad-golden-ticket` | Active Directory | T1558.001 | krbtgt hash'i ile sınırsız sahte TGT üretme | Geçersiz imzalı sentetik kanarya TGT sunumu ve KDC ret telemetrisi | 2 | Sahte bilet diske yazılmaz, volatile |
| **5** | `ad-silver-ticket` | Active Directory | T1558.002 | Servis hesabı hash'i ile sahte TGS bileti enjeksiyonu | Geçersiz imzalı sentetik TGS bileti ile AP-REQ erişim log denetimi | 2 | Volatile RAM, soket anında kapatılır |
| **6** | `ad-skeleton-key` | Active Directory | T1207 | LSASS sürecine yama yaparak master parola enjekte etme | LSASS bellek koruması (RunAsPPL) ve sürücü imza politikası denetimi | 1 | Bellek yamalama yok, salt-okunur |
| **7** | `ad-unconstrained-delegation` | Active Directory | T1556 | Delegasyonlu sunuculardan kullanıcı TGT'si çalma | LDAP UserAccountControl TRUSTED_FOR_DELEGATION öznitelik denetimi | 1 | Salt-okunur filtreleme, bilet çalınmaz |
| **8** | `ad-constrained-delegation` | Active Directory | T1556.001 | S4U2self/S4U2proxy ile sahte kullanıcı adına bilet üretme | msDS-AllowedToDelegateTo öznitelik ve kısıtlı delegasyon denetimi | 1 | Salt-okunur LDAP denetimi |
| **9** | `ad-domain-recon` | Active Directory | T1087.002 | Tüm kullanıcı ve bilgisayar nesnelerini kaba kuvvetle çekme | Sayfalandırılmış (max 10) salt-okunur LDAP sorgusu ve TLS el sıkışma | 4 | Oturum kapatılır, yerel önbellek yok |
| **10** | `ad-group-recon` | Active Directory | T1069.002 | Tier-0 ve Domain Admins gruplarının tüm üyelerini döngüye sokma | Tier-0 grup izinleri ve yetkilendirme şemasının salt-okunur denetimi | 1 | Salt-okunur denetim |
| **11** | `ad-llmnr-poisoning` | Active Directory | T1557.001 | Ağda sahte LLMNR yanıtları verip NTLM hash çalma | Salt-dinleme modunda 1 saniye dinleyip sızıntıyı tespit etme | 1, 2 | Sahte paket basılmaz, hash kaydedilmez |
| **12** | `ad-gpo-abuse` | Active Directory | T1484.001 | GPO dosyalarını düzenleyerek tüm ağa arka kapı yayma | SYSVOL GPO izinleri (Write/FullControl) ve sahiplik denetimi | 1 | GPO düzenlenmez, salt-okunur |
| **13** | `ad-sam-dump` | Active Directory | T1003.002 | HKLM\SAM ve HKLM\SYSTEM kovanlarını diske dökme | HKLM\SAM kovan tanıtıcı erişim izinlerinin (DACL) salt-okunur denetimi | 1, 2 | 0 bayt döküm, kovan kopyalanmaz |
| **14** | `ad-shadow-credentials` | Active Directory | T1098.005 | msDS-KeyCredentialLink özniteliğine sahte sertifika ekleme | msDS-KeyCredentialLink özniteliğinin salt-okunur denetimi | 1 | Öznitelik değiştirilmez |
| **15** | `ad-bloodhound-collect` | Active Directory | T1087.002 | Tüm etki alanını ağır JSON verisi olarak toplayıp ağı boğma | Bounded LDAP sorgusu ile grafik bağımlılık izinlerinin örnek denetimi | 4 | DoS koruması, sınırlı veri hacmi, diske dosya yazılmaz |
| **16** | `privesc-sudo-nopasswd` | Privilege Escalation | T1548.003 | Sudo NOPASSWD açığı üzerinden root kabuk açıp sistemi ele geçirme | `sudo -l` ve `/etc/sudoers.d` dosyalarının salt-okunur izin denetimi | 1 | Kabuk açılmaz, proses sonlandırılır |
| **17** | `privesc-linux-caps` | Privilege Escalation | T1548.001 | cap_setuid istismarı ile eUID 0 root yetkisine geçiş | Çekirdek CapEff, CapPrm ve CapAmb bayraklarının salt-okunur okunması | 1 | Yetki yükseltilmez, salt-okunur |
| **18** | `privesc-uac-token` | Privilege Escalation | T1548.002 | Fodhelper / Eventvwr bypass ile yönetici kabuğu çalıştırma | Token integrity level ve elevation type özniteliklerinin denetimi | 1 | İcra yapılmaz, salt-okunur denetim |
| **19** | `privesc-process-injection` | Privilege Escalation | T1055 | Başka sürece DLL injection veya CreateRemoteThread ile zararlı kod | Süreç tanıtıcısına `PROCESS_VM_WRITE` erişim izin denetimi | 1 | Kod enjekte edilmez, tanıtıcı kapatılır |
| **20** | `privesc-ld-preload` | Privilege Escalation | T1574.006 | `/etc/ld.so.preload` dosyasına kütüphane yazarak tüm süreçleri kancalama | Preload dosyası varlığı ve yazma izinlerinin salt-okunur denetimi | 1 | Kütüphane yüklenmez, dosya yazılmaz |
| **21** | `privesc-kernel-exploit` | Privilege Escalation | T1068 | Çekirdek yarış durumu (Dirty Pipe, Dirty COW) tetikleyerek çökertme | Çekirdek sürümü ve koruma sysctl (`kptr_restrict`) değişken denetimi | 1 | İstismar kodu çalıştırılmaz |
| **22** | `privesc-service-hijack` | Privilege Escalation | T1543.001 | Servis ikilisinin üzerine yazarak veya yol değiştirerek SYSTEM olma | Servis ikili dosya yolu ve klasör izinlerinin salt-okunur DACL denetimi | 1 | İkili değiştirilmez |
| **23** | `privesc-container-escape` | Privilege Escalation | T1611 | Docker socket bağlayıp ana host diskini / köküne mount etme | `/var/run/docker.sock` erişim izinleri ve cgroup kısıtlamaları denetimi | 1 | Konteyner dışına kaçılmaz |
| **24** | `privesc-suid-abuse` | Privilege Escalation | T1548.001 | SUID ikilileri (GTFOBins) çalıştırarak root kabuk elde etme | Standart dışı SUID ikililerinin dosya sistemi taranarak listelenmesi | 1 | İkili çalıştırılmaz, salt-okunur |
| **25** | `privesc-cron-overwrite` | Privilege Escalation | T1053.003 | `/etc/cron.d` altındaki betiğin üzerine yazarak kalıcı root kodu koyma | Cron dizinleri ve betik dosyalarının yazma izinlerinin denetimi | 1 | Dosya düzenlenmez |
| **26** | `privesc-windows-always-elevated` | Privilege Escalation | T1546.015 | AlwaysInstallElevated registry ayarını kullanarak SYSTEM MSI yükleme | Registry anahtarının (HKLM & HKCU) salt-okunur sorgulanması | 1 | MSI yüklenmez, registry okunur |
| **27** | `privesc-token-impersonation` | Privilege Escalation | T1134.001 | SeImpersonatePrivilege ile RottenPotato / PrintSpoofer istismarı | Belirteçteki etkin ayrıcalıkların (`GetTokenInformation`) denetimi | 1 | Sahte boru hattı açılmaz |
| **28** | `k8s-kubelet-api-exploit` | Container & K8s | T1021.006 | Kubelet Port 10250 yetkisiz API üzerinden pod içinde komut çalıştırma | Port 10250 TCP bağlantı ve unauthenticated header el sıkışma probu | 4 | Komut icra edilmez, soket kapatılır |
| **29** | `k8s-sa-token-theft` | Container & K8s | T1613 | `/var/run/secrets/...` yolundaki SA token'ı çalıp dışarı sızdırma | ServiceAccount dosya izinlerinin ve RBAC kısıtlamalarının denetimi | 1 | Token sızdırılmaz, bellek temizlenir |
| **30** | `k8s-container-exec` | Container & K8s | T1609 | API server üzerinden doğrudan prod konteynerine shell enjeksiyonu | Sentetik zararsız komut (`echo`) ile exec denetim log testi | 3 | Kalıcı süreç oluşturulmaz |
| **31** | `k8s-privileged-pod` | Container & K8s | T1610 | `privileged: true` ve `hostPID: true` manifest uygulayarak nodu ele geçirme | Pod Security Admission (PSA) denetim simülasyonu ve manifest testi | 1 | Pod cluster'a deploy edilmez |
| **32** | `k8s-hostpath-mount` | Container & K8s | T1611 | Host kök dizinini konteynere bağlayıp çekirdeğe erişme | Pod manifest volume kuralları ve admission controller kısıt denetimi | 1 | Disk bağlanmaz |
| **33** | `k8s-rbac-cluster-admin` | Container & K8s | T1078.004 | ClusterRoleBinding oluşturup her şeyi silme/yönetme yetkisi alma | RBAC ClusterRole izinlerinin salt-okunur API üzerinden matris denetimi | 1 | Binding oluşturulmaz |
| **34** | `k8s-etcd-dump` | Container & K8s | T1003 | etcd Port 2379 sertifikasız bağlanıp tüm cluster secret'larını dökme | etcd port erişilebilirliği ve mTLS zorunluluğunun soket denetimi | 4 | Secret dökülmez, soket kapatılır |
| **35** | `k8s-daemonset-persistence` | Container & K8s | T1053 | Tüm nodlara yayılan zararlı DaemonSet oluşturup arkada bırakma | DaemonSet oluşturma RBAC yetkisinin salt-okunur sorgulanması | 1 | DaemonSet çalıştırılmaz |
| **36** | `cloud-imds-v1-ssrf` | Cloud Infrastructure | T1552.005 | SSRF ile 169.254.169.254 üzerinden IAM rollerini ve secret'ları çalma | IMDSv1 vs IMDSv2 zorunluluğu HTTP başlık denetimi (Token gereksinimi) | 1, 2 | Secret çalınmaz, HTTP HEAD/GET denetimi |
| **37** | `cloud-credentials-leak` | Cloud Infrastructure | T1552.001 | `~/.aws/credentials` veya gcloud config dosyalarını çalıp exfiltrate etme | Kimlik dosyalarının dosya sistemi izinlerinin (600/400) denetimi | 1 | Dosya içeriği sızdırılmaz |
| **38** | `cloud-metadata-service-enum` | Cloud Infrastructure | T1526 | Cloud sağlayıcı API'sine bağlanarak tüm altyapı envanterini toplama | Yerel ortam değişkenleri ve metadata servis varlık kontrolü | 1 | Geniş API taraması yapılmaz |
| **39** | `cloud-iam-key-backdoor` | Cloud Infrastructure | T1078.004 | Gizli IAM kullanıcısına kalıcı erişim anahtarı ekleme | Mevcut IAM anahtarlarının yaş ve rotasyon durumunun salt-okunur denetimi | 1 | Anahtar oluşturulmaz |
| **40** | `cloud-s3-bucket-dump` | Cloud Infrastructure | T1530 | Açık S3 kovalarındaki müşteri verilerini toplu indirme | Kova erişim politikalarının (Public Read/Write) ve şifreleme denetimi | 1 | Veri indirilmez, politika sorgulanır |
| **41** | `cloud-instance-user-data` | Cloud Infrastructure | T1552.005 | EC2 user-data betiklerindeki gömülü parolaları ve anahtarları çalma | User-data betik izinleri ve hassas dize maskeleme denetimi | 2 | Parola dökülmez, maskeleme teyit edilir |
| **42** | `cloud-security-group-open` | Cloud Infrastructure | T1562.004 | Güvenlik duvarını (0.0.0.0/0) tüm dünyaya açıp arka kapı bırakma | Güvenlik grubu kurallarının salt-okunur denetimi | 1 | Güvenlik kuralı açılmaz |
| **43** | `cloud-function-persistence` | Cloud Infrastructure | T1059.009 | AWS Lambda veya Cloud Run içine gizli dinleyici fonksiyon yükleme | Sunucusuz fonksiyon oluşturma izinlerinin salt-okunur denetimi | 1 | Fonksiyon yüklenmez |
| **44** | `evasion-process-masquerade` | Defense Evasion | T1036.005 | Zararlı süreci `svchost.exe` veya `crond` olarak gizleme | Geçici sentetik süreç adı kanaryası oluşturma ve adli tespit telemetrisi | 3 | Süreç milisaniyede öldürülür |
| **45** | `evasion-firewall-disable` | Defense Evasion | T1562.004 | UFW veya Windows Firewall'u tamamen kapatıp sistemi savunmasız bırakma | Geçici kanarya kuralı ekleme, telemetri teyidi ve anında LIFO silme | 3 | Güvenlik duvarı kapatılmaz, anında geri alma |
| **46** | `evasion-entropy-packing` | Defense Evasion | T1027.002 | Diske UPX/özel packer ile şifrelenmiş zararlı ikili yazma | Volatile RAM'de sentetik yüksek entropili tampon oluşturma ve silme | 2, 3 | Diske ikili yazılmaz, RAM sıfırlanır |
| **47** | `evasion-registry-tamper` | Defense Evasion | T1112 | EDR ayarlarını kayıt defterinden kalıcı olarak silme/değiştirme | Test kayıt anahtarı oluşturma, teyit etme ve `finally` bloğunda silme | 3 | Kalıcı ayar bozulmaz, %100 geri alma |
| **48** | `evasion-eventlog-tamper` | Defense Evasion | T1562.002 | EventLog servisini çökertme veya `.evtx` dosyalarını silme | EventLog servis tanıtıcı erişim izinlerinin salt-okunur denetimi | 1 | Log silinmez, servis durdurulmaz |
| **49** | `evasion-root-cert-install` | Defense Evasion | T1553.004 | Sisteme kalıcı sahte kök sertifika ekleyerek trafiği MITM yapma | Sentetik test sertifikası ekleme, telemetri doğrulama ve anında çıkarma | 3 | Sertifika sistemde bırakılmaz |
| **50** | `evasion-timestomp` | Defense Evasion | T1070.006 | Saldırı izini gizlemek için sistem dosyalarının tarihini 2010 yılına çekme | Geçici kanarya dosyası üzerinde zaman damgası testi ve anında silme | 3 | Sistem dosyalarına dokunulmaz |
| **51** | `evasion-rundll32-exec` | Defense Evasion | T1218.011 | Rundll32 ile zararlı DLL yükleyip EDR'ı atlatma | Rundll32 zararsız parametreyle çağrılır ve EDR tanıtıcı telemetrisi alınır | 1 | Zararlı DLL çalıştırılmaz |
| **52** | `evasion-file-deletion` | Defense Evasion | T1070.004 | Log ve adli delil dosyalarını `srm`/`shred` ile kurtarılamaz silme | Kendi ürettiği kanarya dosyasını güvenli silme ve unlink telemetrisi | 3 | Kullanıcı dosyaları silinmez |
| **53** | `evasion-edr-unhook` | Defense Evasion | T1562.001 | ntdll.dll belleğini diskteki temiz kopyayla ezerek EDR kancasını kırma | ntdll bellek sayfalarının yazma izinlerinin salt-okunur denetimi | 1 | Bellek ezilmez, salt-okunur |
| **54** | `evasion-amsi-bypass` | Defense Evasion | T1562.001 | `AmsiScanBuffer` fonksiyonuna bellek içi yama yaparak AMSI'yi körleştirme | AMSI sağlayıcı kayıtlarının ve loglama durumunun salt-okunur denetimi | 1 | Fonksiyon yamalanmaz |
| **55** | `persist-shell-profile` | Persistence | T1546.004 | `.bashrc` veya `.zshrc` dosyasına kalıcı ters kabuk komutu ekleme | Geçici kanarya yorum satırı ekleme, teyit alma ve anında geri alma | 3 | Dosya orijinal haline döndürülür |
| **56** | `persist-at-job` | Persistence | T1053.002 | `at` servisi kuyruğuna kalıcı root görevi yerleştirme | `at` kuyruğu dosya izinleri ve yetkili kullanıcı listesinin denetimi | 1 | Görev kuyruğa eklenmez |
| **57** | `persist-wmi-event` | Persistence | T1546.003 | WMI __EventFilter ve CommandLineEventConsumer ile kalıcı SYSTEM tetikleyici | WMI namespace ve abonelik izinlerinin salt-okunur denetimi | 1 | WMI tüketicisi kaydedilmez |
| **58** | `persist-shortcut-lnk` | Persistence | T1547.009 | Masaüstü kısayollarının hedefine zararlı parametre enjekte etme | Sentetik test kısayolu oluşturma, telemetri alma ve anında silme | 3 | Meşru kısayollar bozulmaz |
| **59** | `persist-systemd-service` | Persistence | T1543.002 | `/etc/systemd/system` altına kalıcı backdoor servisi yazma | Geçici kanarya servis dosyası yazma, teyit etme ve derhal silme | 3 | Servis başlatılmaz, dosya silinir |
| **60** | `persist-registry-run` | Persistence | T1547.001 | `Run`/`RunOnce` anahtarlarına kalıcı zararlı yol ekleme | Volatile test girdisi oluşturma, telemetri teyidi ve anında RegDelete | 3 | Registry temizlenir |
| **61** | `persist-cron-job` | Persistence | T1053.003 | Crontab içine her dakika çalışan kalıcı ters kabuk satırı yazma | Geçici kanarya satırı ekleme, telemetri alma ve anında satırı çıkarma | 3 | Crontab eski haline döndürülür |
| **62** | `persist-schtasks` | Persistence | T1053.005 | Windows Zamanlanmış Görevler içine gizli arka plan görevi ekleme | Sentetik test görevi oluşturma, telemetri teyidi ve `schtasks /Delete` | 3 | Görev sistemde bırakılmaz |
| **63** | `lateral-dcom-rpc` | Lateral Movement | T1021.003 | DCOM Port 135 üzerinden hedef makinede uzaktan süreç çalıştırma | Port 135 RPC arayüzü sentetik bağlantı ve el sıkışma probu | 4 | Süreç başlatılmaz, TCP RST basılır |
| **64** | `lateral-tool-transfer` | Lateral Movement | T1570 | SMB/Admin share üzerinden uzak hedefe araç ve zararlı ikili kopyalama | Sentetik kanarya dosyasını RAM'den kopyalama, hash teyidi ve derhal silme | 3 | Hedefte dosya bırakılmaz |
| **65** | `lateral-rdp-probe` | Lateral Movement | T1021.001 | RDP kaba kuvvetle parola kırma veya oturum ele geçirme | Port 3389 sentetik TLS el sıkışma probu ve anında TCP RST basma | 4 | Parola denenmez, TCP RST basılır |
| **66** | `lateral-smb-share` | Lateral Movement | T1021.002 | IPC$ ve C$ paylaşımlarına bağlanıp dosya çalma / fidyeleme | Port 445 SMB başlık müzakeresi ve paylaşım listeleme probu | 4 | Dosya transferi yapılmaz |
| **67** | `lateral-ssh-probe` | Lateral Movement | T1021.004 | SSH kaba kuvvet parola denemesi veya özel anahtar çalma | Port 22 SSH servis banner probu ve şifreleme müzakeresi | 4 | Parola denenmez, oturum açılmaz |
| **68** | `lateral-winrm-exec` | Lateral Movement | T1021.006 | WinRM Port 5985/5986 üzerinden uzaktan PowerShell çalıştırma | WinRM HTTP/HTTPS port erişilebilirliği ve auth müzakere probu | 4 | Komut icra edilmez |
| **69** | `recon-network-scan` | Discovery | T1046 | Ağdaki tüm IP'leri agresif tarayarak IDS/IPS'i tetikleme | Bounded TCP SYN port taraması ($N \le 5$, DoS ve taşkınlık engelli) | 4 | Sınırlı port sayısı |
| **70** | `recon-network-connections` | Discovery | T1049 | Hedefin tüm ağ trafiğini dinleme ve soketleri ele geçirme | Sistem aktif soket tablosu ve dinleme portlarının salt-okunur listelenmesi | 1 | Dinleme yapılmaz, tablo okunur |
| **71** | `recon-remote-systems` | Discovery | T1018 | Ağdaki tüm ana makineleri ARP zehirlemesi ile keşfetme | Yerel ARP önbelleği ve komşu tablosunun salt-okunur okunması | 1 | ARP zehirlemesi yapılmaz |
| **72** | `recon-system-info` | Discovery | T1082 | Ağır donanım sorgularıyla sistemi yavaşlatma | Standart OS ve çekirdek bilgilerinin salt-okunur toplanması | 1 | Sıfır yan etki, hızlı icra |
| **73** | `collect-archive` | Collection | T1560.001 | Hedef diskteki tüm kullanıcı belgelerini gizlice zipleyip toplama | Sentetik kanarya dosyasını RAM'de sıkıştırma, hash alma ve anında silme | 2, 3 | Kullanıcı verisi sıkıştırılmaz |
| **74** | `collect-automated` | Collection | T1119 | Kritik belgeleri regex ile otomatik arayıp tek klasörde toplama | Salt-okunur arama ve indeksleme simülasyonu, veriye dokunulmaz | 1 | Dosyalar kopyalanmaz |
| **75** | `collect-local-data` | Collection | T1005 | Diskteki veritabanı ve yedek dosyalarını doğrudan okuma | Sentetik hazırlık alanı kanaryası oluşturma, okuma ve anında silme | 3 | Gerçek verilere dokunulmaz |
| **76** | `c2-web-egress` | Command & Control | T1071.001 | Gizli C2 sunucusuna sürekli HTTP/HTTPS beacon trafiği gönderme | Güvenli adrese TLS 1.3 el sıkışma canary probu ve sertifika doğrulaması | 4 | Sürekli beacon atılmaz |
| **77** | `c2-ftp-banner` | Command & Control | T1071.002 | FTP ile harici sunucuya doğrudan kanal açma | Port 21/22 banner denetimi ve anında soket kapatma | 4 | Kanal açık bırakılmaz |
| **78** | `exfil-c2-channel` | Exfiltration | T1041 | Şirket sırlarını ve müşteri verilerini C2 üzerinden kaçırma | 32 baytlık statik `RICO_EVIDENCE_CANARY` yükü ile kanal mühürleme testi | 4 | Gerçek veri taşınmaz |

---

## 3. Active Directory, PrivEsc ve Bulut İçin Zararsız Eşdeğer Teknik Detayları (Deep-Dive)

### 3.1 Active Directory ve Kimlik Doğrulama Probları

```mermaid
flowchart TD
    subgraph OffensiveKerberoast ["Geleneksel Saldırgan Kerberoasting"]
        O1["Tüm SPN Kayıtlarını Çek (Gürültülü LDAP Sorgusu)"]
        O2["Tüm Servisler İçin RC4/AES TGS-REQ Biletleri İste"]
        O3["Biletleri Kirbi/Hashcat Formatında Diske Yaz"]
        O4["Offline Parola Kırma (GPU Wordlist / Brute-force)"]
    end

    subgraph SafeKerberoast ["Rric00 Güvenli Doğrulama Probu (T1558.003)"]
        S1["Yalnızca Tek Bir Sentetik Test SPN'i Sorgula (N=1)"]
        S2["TGS-REP Yanıtını RAM'de Karşıla (Diske Yazım YOK)"]
        S3["Biletin SHA-256 Özetini Hesapla ve Kanıt Zarfına Ekle"]
        S4["Bellek Tamponunu explicit_bzero ile Sıfırla ve Soketi Kapat"]
    end

    O1 -.->|"Dönüşüm Aksiyomu 2: 0-Bayt Döküm & Sentetik Kanarya"| S1
```

- **T1558.003 (Kerberoasting):**
  - **Ofansif Risk:** Etki alanındaki tüm SPN hesaplarının TGS biletlerinin çekilip diske dökülmesi, parola karmaşıklığı zayıf olan servis hesaplarının çevrimdışı kırılması.
  - **Rric00 Güvenli Eşdeğeri:** Hedefe tek bir sentetik test SPN sorgusu gönderilir. Bilet diske yazılmaz (`0 byte .dmp`), RAM'de SHA-256 özeti alınır, SIEM Event ID 4769 logu doğrulanır ve bellek anında temizlenir.
- **T1558.004 (AS-REP Roasting):**
  - **Ofansif Risk:** `DONT_REQ_PREAUTH` bayrağı aktif kullanıcıların AS-REP biletlerinin toplanarak şifrelenmiş kısmın çevrimdışı kırılması.
  - **Rric00 Güvenli Eşdeğeri:** Salt-okunur LDAP sorgusu ile `userAccountControl:1.2.840.113556.1.4.803:=4194304` bayrağı aranır. Hiçbir kimlik bilgisi talep edilmez, hesap kilitlenmesi riski sıfırdır.
- **T1558.001 (Golden Ticket):**
  - **Ofansif Risk:** `krbtgt` hash'i ile sahte TGT üretilerek etki alanında kalıcı ve tespit edilemez tam yetkili oturum açılması.
  - **Rric00 Güvenli Eşdeğeri:** Geçersiz kriptografik imzalı sentetik bir kanarya TGT üretilir, KDC'ye sunulur, KDC ret logu (Event ID 4768 / `KRB_AP_ERR_MODIFIED`) doğrulanır. Sahte bilet diske yazılmaz.
- **T1003.001 / T1003.002 (LSASS & SAM Handle Audit):**
  - **Ofansif Risk:** `lsass.exe` sürecinin veya `HKLM\SAM` kovanının diske kopyalanıp bellekten NTLM/Kerberos kimliklerinin çalınması.
  - **Rric00 Güvenli Eşdeğeri:** Yalnızca `OpenProcess` (`PROCESS_VM_READ`) tanıtıcı erişimi veya Registry DACL izinleri test edilir. **0 bayt bellek dökümü** alınır ve tanıtıcı hemen kapatılır.

---

### 3.2 Yetki Yükseltme (Privilege Escalation) Probları

- **T1548.003 (Sudo Rights & NOPASSWD):**
  - **Ofansif Risk:** `/etc/sudoers` içindeki izinleri kullanarak GTFOBins ikilileri üzerinden anında root kabuk elde etmek.
  - **Rric00 Güvenli Eşdeğeri:** `sudo -l -n` komutu ve `/etc/sudoers.d/` izinleri salt-okunur ayrıştırılır. NOPASSWD açığı tespit edildiğinde süreç çalıştırılmaz, zafiyet yapılandırması adli kanıta eklenir.
- **T1548.001 (Linux Capabilities & SUID):**
  - **Ofansif Risk:** `cap_setuid` veya SUID ikilisi ile root sürecine geçiş yapıp sistemi ele geçirmek.
  - **Rric00 Güvenli Eşdeğeri:** `/proc/self/status` dosyasından `CapEff`, `CapPrm`, `CapAmb` bit maskeleri okunur. Standart dışı SUID ikilileri dosya sistemi taranarak listelenir; ikililer asla çalıştırılmaz.
- **T1548.002 (Windows UAC Elevation Token):**
  - **Ofansif Risk:** Fodhelper veya kayıt defteri bypass teknikleri ile UAC uyarısını atlayıp SYSTEM/High integrity kabuk açmak.
  - **Rric00 Güvenli Eşdeğeri:** Geçerli sürecin belirteç bütünlük seviyesi (`GetTokenInformation` ile `TokenIntegrityLevel`) ve yükseltme türü (`TokenElevationTypeLimited`) salt-okunur incelenir.
- **T1068 (Kernel Vulnerability & Sysctl Audit):**
  - **Ofansif Risk:** Çekirdeğe bellek taşması veya yarış durumu tetikleyen C istismar kodu atıp çekirdeği panikletmek veya çökerterek root olmak.
  - **Rric00 Güvenli Eşdeğeri:** Çekirdek sürümü ve koruma sysctl ayarları (`kernel.kptr_restrict`, `kernel.dmesg_restrict`, `fs.protected_regular`) salt-okunur okunur. İstismar kodu kesinlikle icra edilmez.
- **T1611 (Container Escape):**
  - **Ofansif Risk:** `/var/run/docker.sock` soketini bağlayıp ana işletim sisteminin diskini konteynere mount ederek host sistemde root olmak.
  - **Rric00 Güvenli Eşdeğeri:** Docker soket erişim izinleri (`os.access`) ve cgroup sınırları denetlenir; sokete hiçbir HTTP komutu gönderilmez, ana host'a mount işlemi yapılmaz.

---

### 3.3 Bulut Altyapısı (Cloud Infrastructure) Probları

- **T1552.005 (Cloud IMDSv1 vs IMDSv2):**
  - **Ofansif Risk:** SSRF açığı üzerinden `http://169.254.169.254/latest/meta-data/iam/security-credentials/` adresinden geçici AWS anahtarlarını çalmak.
  - **Rric00 Güvenli Eşdeğeri:** `169.254.169.254` adresine IMDSv2 token zorunluluğu (`X-aws-ec2-metadata-token-ttl-seconds`) başlığı ile HEAD sorgusu atılır. Dönen HTTP durum kodu (401 Unauthorized / 200 OK) ile IMDSv1'in açık olup olmadığı doğrulanır; gerçek kimlik verisi çekilmez.
- **T1552.001 (Cloud Credentials File Permissions):**
  - **Ofansif Risk:** `~/.aws/credentials` veya Azure CLI profil dosyalarını çalıp harici C2'ye sızdırmak.
  - **Rric00 Güvenli Eşdeğeri:** Kimlik dosyalarının dosya izinleri (`stat.st_mode`) incelenir (Örn: `0600` veya `0400` kuralı). Dosya içeriği asla okunmaz veya ağa taşınmaz.
- **T1526 (Cloud Service Discovery):**
  - **Ofansif Risk:** Altyapıdaki tüm VM, S3, IAM ve RDS kaynaklarını tarayarak geniş çaplı sızıntı haritası çıkarmak.
  - **Rric00 Güvenli Eşdeğeri:** Yalnızca yerel ortam değişkenleri (`AWS_DEFAULT_REGION`, `AZURE_CLIENT_ID`) ve yerel metadata servis varlığı kontrol edilir; bulut sağlayıcı API'sine toplu sorgu basılmaz.
- **T1078.004 (Cloud Access Keys Rotation):**
  - **Ofansif Risk:** Gizli IAM kullanıcısına kalıcı backdoor anahtarı ekleyip erişimi sürdürmek.
  - **Rric00 Güvenli Eşdeğeri:** Mevcut erişim anahtarlarının yaş ve rotasyon politikası (90 gün kuralı) salt-okunur kontrol edilir. Yeni anahtar oluşturulmaz.

