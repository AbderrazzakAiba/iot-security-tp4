# دليل العرض أمام الأستاذ (Demo runbook)

كل العرض يجري على **حاسوبك وحده** عبر Docker (المسار الافتراضي المعزول). لا تحتاج
عتاداً ولا الحاسوب الثاني. المدة التقديرية: 8–12 دقيقة.

> افتتاحية تقولها: «كل الهجمات تجري داخل شبكة Docker معزولة بلا إنترنت
> (`internal: true`)، تعادل شبكة host-only — لا مساس بأي نظام حقيقي.»

---

## الطريقة الأسهل ✅ — لوحة التحكّم الحيّة (أزرار)

بدل كتابة الأوامر يدوياً، شغّل لوحة واحدة فيها أزرار وتعليمات، تشغّل ملفاتك الحقيقية
وتبثّ المخرجات مباشرة:

```powershell
cd D:\securityTP\TP4
python simulation\lab_server.py
```
ثم افتح المتصفح على **http://127.0.0.1:8777** واضغط الأزرار بالترتيب:
«تشغيل النظام» ← الجزء A (تنصّت/تعديل/TLS) ← الجزء B (بزرّ واحد لكل سيناريو) ←
الجزء C (توقيت/CPA). كل زرّ يشرح نفسه، والطرفية الحيّة تعرض ناتج الأوامر الفعلية.

> تحتاج Docker Desktop يعمل. الخادم محلي (127.0.0.1 فقط) ويشغّل أوامر ثابتة
> محدّدة مسبقاً لا غير. لإيقافه: `Ctrl+C` في نافذته.

ما يلي هو **الطريقة اليدوية** (بديلة، أو لو سألك الأستاذ عن الأوامر الفعلية):

---

## 0. قبل الدخول (تجهيز — دقيقتان)

1. شغّل **Docker Desktop** وانتظر حتى يعمل المحرّك.
2. افتح 3 نوافذ طرفية (PowerShell) كلها في مجلد المشروع:
   ```powershell
   cd D:\securityTP\TP4
   ```
3. ابدأ من حالة نظيفة:
   ```powershell
   docker compose down
   docker compose up -d --build
   ```
4. افتح التقرير `report\report.html` والمحاكاة `simulation\index.html` في المتصفح (تبويبان جاهزان كخطة بديلة).

تسمية النوافذ ذهنياً: **[مراقبة]** · **[المالك]** · **[المهاجم]**.

---

## 1. الجزء A — Man-in-the-Middle (3 دقائق)

**نافذة [مراقبة]** — اعرض ما يراه القفل مباشرة:
```powershell
docker compose logs -f lock
```
سترى قراءات ~21°C. قل: «هذه الحرارة الطبيعية.»

**نافذة [المهاجم]** — نفّذ الهجوم (تنصّت ثم تعديل):
```powershell
MSYS_NO_PATHCONV=1 docker compose exec attacker bash /attacker/partA.sh sniff
MSYS_NO_PATHCONV=1 docker compose exec attacker bash /attacker/partA.sh modify
```
- في `sniff`: أشِر إلى أسطر `MITM READ temperature = ...` → «المهاجم يقرأ النص الصريح.»
- في `modify`: ارجع لنافذة **[مراقبة]** وأشِر إلى ظهور **`80.0 C`** → «زوّرنا الحرارة في الطريق.»

**الدفاع (TLS):**
```powershell
bash broker/certs/gen_certs.sh
docker compose -f docker-compose.yml -f docker-compose.secure.yml up -d --build
MSYS_NO_PATHCONV=1 docker compose exec attacker bash /attacker/partA.sh tls-mitm
```
أشِر إلى `TLSV1_ALERT_UNKNOWN_CA` → «الشهادة المزيّفة مرفوضة، الهجوم فشل.»
الجملة المفتاحية: «الحماية من **التحقق من الشهادة**، لا من TLS وحده.»

---

## 2. الجزء B — Replay (2.5 دقيقة)

أعِد للنص الصريح: `docker compose up -d`

**[المهاجم]** (يبدأ الالتقاط، ينتظر أمراً):
```powershell
MSYS_NO_PATHCONV=1 docker compose exec attacker bash /attacker/partB.sh capture
```
**[المالك]** (يرسل فتحاً شرعياً):
```powershell
docker compose exec phone python phone.py unlock
```
**[المهاجم]** (يعيد الإرسال):
```powershell
MSYS_NO_PATHCONV=1 docker compose exec attacker bash /attacker/partB.sh replay
```
في نافذة [مراقبة] سيُفتح القفل مرتين → «أعدنا إرسال الأمر الملتقَط ففُتح ثانية.»

**الدفاع (توقيع + نضارة):**
```powershell
"0" | Out-File -Encoding ascii shared\state\counter
docker compose -f docker-compose.yml -f docker-compose.securecmd.yml up -d --build
MSYS_NO_PATHCONV=1 docker compose exec attacker bash /attacker/partB.sh capture
docker compose exec phone python phone.py unlock
MSYS_NO_PATHCONV=1 docker compose exec attacker bash /attacker/partB.sh replay
```
أشِر إلى `REJECTED: replayed nonce` → «HMAC + nonce + counter + timestamp يمنع إعادة الإرسال.»

---

## 3. الجزء C — Side-channel (2 دقيقة)

نافذة واحدة تكفي:
```powershell
cd D:\securityTP\TP4\side_channel
python timing_attack.py
```
أشِر إلى `recovered: S3cr3tPIN -> MATCH` ثم فشل النسخة ثابتة الزمن.
```powershell
python gen_traces.py
python cpa.py
```
أشِر إلى `recovered key byte : 0x2B -> CORRECT`، ثم افتح `results\cpa_correlation.png` واعرض القمة.

---

## 4. عرض التسليمات (1 دقيقة)

- افتح `captures\partA_sniff.pcap` في Wireshark → أظهر الحرارة الصريحة، ثم `partA_tls-passthrough.pcap` → لا شيء مقروء.
- افتح `report\report.html` → مرّ على جدول Attack·Impact·Defense·Residual risk.
- (اختياري) افتح `simulation\index.html` كعرض بصري سريع.

---

## 5. خطة بديلة لو تعطّل شيء

- لو تعثّر أمر Docker: استعمل **المحاكاة** (`simulation\index.html`) — تعيد الأجزاء الثلاثة بصرياً بنقرات، بلا أي اعتماد خارجي.
- لو سُئلت «هل يعمل على عتاد حقيقي؟»: «نعم، الخطوة التالية نقل A وB إلى ESP32؛ المنطق مُثبت هنا ومتطابق.»

---

## أوامر إنقاذ سريعة

| الحاجة | الأمر |
|---|---|
| إعادة ضبط كل شيء | `docker compose down; docker compose up -d --build` |
| رؤية كل السجلّات | `docker compose logs -f` |
| حالة الحاويات | `docker compose ps` |
| إيقاف كل شيء بعد العرض | `docker compose down` |
