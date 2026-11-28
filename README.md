from pathlib import Path

html = r'''<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#071827">
<title>MZ SECURITY</title>
<style>
:root{color-scheme:dark;--bg:#071827;--panel:#10283a;--line:#24465d;--text:#eef7ff;--muted:#a9bfd0;--accent:#29d3a2}
*{box-sizing:border-box}body{margin:0;background:linear-gradient(150deg,#06121e,#0b2638);font-family:Arial,sans-serif;color:var(--text);min-height:100vh;padding:22px}
main{max-width:650px;margin:auto}.brand{text-align:center;padding:22px 10px}.logo{width:74px;height:74px;border:2px solid var(--accent);border-radius:22px;display:grid;place-items:center;margin:auto;font-weight:900;font-size:22px;color:var(--accent);box-shadow:0 0 28px #29d3a233}
h1{margin:14px 0 5px;letter-spacing:2px}.sub{color:var(--muted);font-size:14px}
.card{background:#10283aee;border:1px solid var(--line);border-radius:18px;padding:20px;margin:14px 0;box-shadow:0 12px 30px #0003}
label{display:block;margin-bottom:10px;font-weight:bold}input{width:100%;padding:15px;border-radius:12px;border:1px solid #426078;background:#071827;color:white;font-size:16px;direction:ltr;text-align:left}
button{border:0;border-radius:12px;padding:14px 18px;font-weight:bold;font-size:15px;cursor:pointer}
.primary{background:var(--accent);color:#062019;width:100%;margin-top:12px}.secondary{background:#1b4058;color:white;width:100%;margin-top:10px}
.result{display:none;margin-top:16px;padding:15px;border-radius:12px;background:#071827;border:1px solid var(--line)}
.badge{font-weight:bold;font-size:18px;margin-bottom:8px}.safe{color:#45e0aa}.warn{color:#ffd166}.danger{color:#ff7777}
ul{padding-right:20px;color:var(--muted);line-height:1.8}.note{font-size:13px;color:var(--muted);line-height:1.7}
footer{text-align:center;color:#7893a8;font-size:12px;padding:18px}
</style>
</head>
<body>
<main>
<header class="brand"><div class="logo">MZ</div><h1>MZ SECURITY</h1><div class="sub">مساعدك الأول لفحص الروابط</div></header>
<section class="card">
<label for="url">الصق الرابط هنا</label>
<input id="url" type="text" inputmode="url" placeholder="https://example.com" autocomplete="off" spellcheck="false">
<button class="primary" id="scan">افحص الرابط</button>
<div class="result" id="result" aria-live="polite"></div>
<button class="secondary" id="vt" style="display:none">افتح فحص VirusTotal</button>
</section>
<section class="card">
<strong>إزاي تستخدمه؟</strong>
<ul>
<li>انسخ الرابط من واتساب أو فيسبوك أو أي رسالة.</li>
<li>الصقه هنا واضغط «افحص الرابط».</li>
<li>لو النتيجة محتاجة مراجعة، تقدر تفتح VirusTotal لفحص إضافي.</li>
</ul>
<p class="note">تنبيه: الفحص المحلي مبدئي ولا يثبت أن الرابط آمن. لا تفتح الروابط المشبوهة، ولا تدخل كلمة مرور أو بيانات بنكية فيها. عند فتح VirusTotal، سيُرسل الرابط إلى خدمة خارجية وقد يصبح متاحًا لمحلليها؛ لا ترسل روابط خاصة أو سرية.</p>
</section>
<footer>نسخة تجريبية — MZ SECURITY</footer>
</main>
<script>
const $=id=>document.getElementById(id);
let checkedUrl='';
function analyze(raw){
  let u;
  try{u=new URL(raw.trim());}catch{return {level:'danger',title:'رابط غير صالح',reasons:['تأكد من نسخ الرابط كاملًا ويبدأ بـ https:// أو http://.']};}
  if(!['http:','https:'].includes(u.protocol)) return {level:'danger',title:'نوع رابط غير مدعوم',reasons:['استخدم رابط ويب يبدأ بـ http أو https.']};
  const host=u.hostname.toLowerCase(), reasons=[];
  if(u.protocol!=='https:') reasons.push('الرابط لا يستخدم اتصال HTTPS مشفرًا.');
  if(host.startsWith('xn--')||host.includes('.xn--')) reasons.push('اسم النطاق يحتوي على ترميز دولي قد يُستخدم لتقليد أسماء المواقع.');
  if(/^\\d{1,3}(\\.\\d{1,3}){3}$/.test(host)) reasons.push('الرابط يستخدم عنوان IP بدل اسم نطاق معروف.');
  if(host.split('.').length>5) reasons.push('اسم النطاق طويل أو كثير الأجزاء.');
  if(host.includes('@')||u.username||u.password) reasons.push('الرابط يحتوي على علامة أو بيانات دخول قد تخفي الوجهة الحقيقية.');
  if(/(login|verify|account|secure|update|gift|free|wallet|bank)/i.test(u.pathname+' '+u.search)) reasons.push('المسار يحتوي كلمات شائعة في رسائل التصيد؛ هذا مؤشر فقط وليس دليلًا.');
  const shorteners=['bit.ly','tinyurl.com','t.co','is.gd','cutt.ly','rb.gy','shorturl.at'];
  if(shorteners.includes(host)) reasons.push('الرابط مختصر، لذلك الوجهة النهائية غير واضحة من النص وحده.');
  if(!reasons.length) reasons.push('لم تظهر مؤشرات مبدئية واضحة، لكن ذلك لا يعني أن الرابط آمن.');
  let level='safe',title='لم تظهر علامة واضحة — يلزم التحقق';
  if(reasons.some(x=>x.includes('غير صالح')||x.includes('غير مدعوم'))) {level='danger';title='رابط غير صالح أو غير مدعوم';}
  else if(reasons.length>1||u.protocol!=='https:'||shorteners.includes(host)||host.startsWith('xn--')||host.includes('.xn--')) {level='warn';title='الرابط يحتاج مراجعة';}
  return {level,title,reasons};
}
$('scan').addEventListener('click',()=>{
 const raw=$('url').value.trim(), box=$('result'); checkedUrl='';
 const r=analyze(raw); box.style.display='block';
 box.innerHTML='<div class="badge '+r.level+'">'+r.title+'</div><ul>'+r.reasons.map(x=>'<li>'+x.replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))+'</li>').join('')+'</ul><div class="note">هذه مؤشرات محلية فقط؛ لا يوجد اتصال بقاعدة بيانات تهديدات في هذه النسخة.</div>';
 try{const u=new URL(raw);if(['http:','https:'].includes(u.protocol)){checkedUrl=u.href;$('vt').style.display='block';}else $('vt').style.display='none';}catch{$('vt').style.display='none';}
});
$('vt').addEventListener('click',()=>{
 if(!checkedUrl)return;
 window.open('https://www.virustotal.com/gui/home/url','_blank','noopener,noreferrer');
});
</script>
</body></html>'''
path = Path("/mnt/data/MZ_SECURITY_v3.html")
path.write_text(html, encoding="utf-8")
print(f"تم إنشاء الملف: {path.name} — الحجم {path.stat().st_size} بايت")
"""
Path("index.html").write_text(html, encoding="utf-8")
