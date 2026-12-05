/* Data for the Rhadamanthys case page. Every value is taken from the team report (DFIR_Russia_PCAP.pdf);
   page numbers point to that report. Nothing here is executable and no malicious file is linked. */
(function(){
const B=(en,ar)=>({en,ar});
/* Case number as recorded in HANDOFF.md; kept in one place so it can be changed once. */
window.RH_CASE_NO='DF-17';

const F=(n,p,en,ar)=>({src:'img/f'+String(n).padStart(3,'0')+'.webp',page:p,cap:B(en+' (report p. '+p+')',ar+' (التقرير ص '+p+')')});
window.CASE={evidence:{
 F041:F(41,4,'7-Zip listing of the archive: one installer of 950,651,898 bytes','قائمة محتويات أرشيف 7-Zip: مثبّت واحد بحجم 950,651,898 بايت'),
 F052:F(52,5,'Extracting Job.xltm from the installer for analysis','استخراج Job.xltm من المثبّت لتحليله'),
 F072:F(72,7,'xxd of Overcome.xltm: the MSCF signature shows it is a CAB container, not an Excel template','عرض xxd للملف Overcome.xltm: توقيع MSCF يبيّن أنه حاوية CAB وليس قالب Excel'),
 F092:F(92,9,'Rhadamanthys.a3x: size and the AU3!EA06 marker at offset 341','الملف Rhadamanthys.a3x: الحجم وعلامة AU3!EA06 عند الإزاحة 341'),
 F093:F(93,10,'decompiled.au3: file details and a While/Switch block used to hide the real control flow','decompiled.au3: بيانات الملف وكتلة While/Switch تُستخدم لإخفاء مسار التنفيذ الحقيقي'),
 F103:F(103,10,'grep for HUGHES: the string-decoding function and its many calls','البحث عن HUGHES: دالة فك ترميز النصوص واستدعاءاتها الكثيرة'),
 F113:F(113,11,'Python decoding one HUGHES string to VirtualAllocExNuma','فك ترميز نص HUGHES واحد بـ Python إلى VirtualAllocExNuma'),
 F123:F(123,12,'CreateProcessW flags 134742020 (0x08080004), line 4590 onward','رايات CreateProcessW بالقيمة 134742020 (0x08080004)، من السطر 4590'),
 F133:F(133,13,'If Not IsAdmin(): the parent-process attribute is applied only in this branch (lines 4555–4568)','الشرط If Not IsAdmin(): تُطبَّق سمة العملية الأم في هذا الفرع فقط (الأسطر 4555–4568)'),
 F143:F(143,14,'Decoding SizeOfHeaders (line 5409): the code reads PE header fields','فك ترميز SizeOfHeaders (السطر 5409): الكود يقرأ حقول ترويسة PE'),
 F153:F(153,15,'VirtualAllocExNuma call (lines 1170–1182)','استدعاء VirtualAllocExNuma (الأسطر 1170–1182)'),
 F163:F(163,16,'NtWriteVirtualMemory call (lines 6865–6880)','استدعاء NtWriteVirtualMemory (الأسطر 6865–6880)'),
 F173:F(173,17,'GetThreadContext call (lines 4840–4853)','استدعاء GetThreadContext (الأسطر 4840–4853)'),
 F183:F(183,18,'NtSetContextThread call (lines 6336–6348)','استدعاء NtSetContextThread (الأسطر 6336–6348)'),
 F184:F(184,18,'NtProtectVirtualMemory call (lines 7352–7365)','استدعاء NtProtectVirtualMemory (الأسطر 7352–7365)'),
 F185:F(185,18,'NtResumeThread call (lines 7608–7623)','استدعاء NtResumeThread (الأسطر 7608–7623)'),
 F195:F(195,19,'Wireshark capture properties: 2,537 packets, about 88.7 s','خصائص الالتقاط في Wireshark: 2,537 حزمة، نحو 88.7 ثانية'),
 F205:F(205,20,'DNS filter: one lookup for a random-looking name answered “No such name” (not analysed further in the report)','مرشّح DNS: استعلام واحد عن اسم عشوائي المظهر أُجيب بـ “No such name” (لم يحلّله التقرير أكثر)'),
 F215:F(215,21,'tcp.stream == 2: SYN, ClientHello and the server’s certificate','tcp.stream == 2: ‏SYN وClientHello وشهادة الخادم'),
 F225:F(225,22,'ServerHello and certificate details: TLS 1.2 and the cipher suite','تفاصيل ServerHello والشهادة: TLS 1.2 ومجموعة التشفير'),
 F226:F(226,22,'Certificate subject and issuer: CN=easystatus[.]company, self-signed','حقول الشهادة: CN=easystatus[.]company، موقّعة ذاتيًا'),
 F236:F(236,23,'End of stream 0: Encrypted Alert, FIN and RST around 41 s','نهاية الجلسة 0: ‏Encrypted Alert وFIN وRST قرب الثانية 41'),
 F282:F(282,28,'VirusTotal: Armed.scr 1/69 (Webroot: W32.Autoit)','VirusTotal: ‏Armed.scr بنتيجة 1/69 (Webroot: ‏W32.Autoit)'),
 F283:F(283,28,'VirusTotal: “Item not found” for the reconstructed A3X','VirusTotal: ‏“Item not found” لملف A3X المعاد بناؤه'),
 F293:F(293,29,'VirusTotal: installer after padding removal, 41/71','VirusTotal: المثبّت بعد إزالة الحشو، 41/71'),
 F294:F(294,29,'VirusTotal: the IP at 0/92, AS212477, NL','VirusTotal: عنوان IP بنتيجة 0/92، ‏AS212477، ‏NL'),
 F304:F(304,30,'VirusTotal: 16 historical Passive DNS records for the IP','VirusTotal: ‏16 سجل Passive DNS تاريخي للعنوان'),
 F305:F(305,30,'VirusTotal relations: a communicating file (48/72) and the Historical SSL thumbprint','علاقات VirusTotal: ملف متصل (48/72) وبصمة Historical SSL'),
 F315:F(315,31,'VirusTotal: the related payload 48/72, labelled trojan.rhadamanthys/sbescape','VirusTotal: الحمولة المرتبطة 48/72 بتصنيف trojan.rhadamanthys/sbescape'),
 F327:F(327,32,'VirusTotal graph used to summarise the relationships','رسم VirusTotal المستخدم لتلخيص العلاقات')
}};

window.RH={
highlights:[
 {h:'#tcp',c:'#d98b9a',n:'238,656',t:B('Advanced TCP analysis','تحليل TCP المتقدم'),p:B('Repeated bytes separated from 2,368,729 unique bytes by merging sequence ranges, then checked against the ACKs.','بايتات مكررة فُصلت عن 2,368,729 بايتًا فريدًا بدمج نطاقات التسلسل، ثم طوبقت مع الإقرارات.')},
 {h:'#cert',c:'#7cc7d9',n:'4 / 4',t:B('TLS certificate match','تطابق شهادة TLS'),p:B('One self-signed certificate across all three sessions, and the same SHA-1 in VirusTotal Historical SSL.','شهادة موقّعة ذاتيًا واحدة في الجلسات الثلاث، وبصمة SHA-1 نفسها في سجل VirusTotal التاريخي.')},
 {h:'#re',c:'#eab06e',n:'≈2,575',t:B('Reverse engineering','الهندسة العكسية'),p:B('HUGHES strings decoded to 13 Windows APIs that form a 7-step suspended-process injection sequence.','نصوص HUGHES فُكّت إلى 13 واجهة Windows تشكّل تسلسل حقن من 7 خطوات في عملية معلّقة.')},
 {h:'#ti',c:'#9fd39a',n:'8',t:B('Evidence correlation','ربط الأدلة'),p:B('Eight pieces of evidence linked, with direct evidence, threat-intelligence association and missing links kept visibly apart.','ثماني قطع من الأدلة مترابطة، مع فصل واضح بين الدليل المباشر والارتباط الاستخباراتي والروابط غير المثبتة.')}
],
caseInfo:[
 [B('Traffic date','تاريخ الحركة'),B('1 October 2025','1 أكتوبر 2025')],
 [B('Type','النوع'),B('Network forensics & malware analysis','جنائيات الشبكات وتحليل البرمجيات الخبيثة')],
 [B('Suspected family','العائلة المشتبه بها'),B('Rhadamanthys Stealer (assessment, not confirmed)','Rhadamanthys Stealer (تقدير وليس تأكيدًا)')],
 [B('Probable infection point','نقطة الإصابة المحتملة'),B('Fake “Adobe Premiere Pro 2025” installer','مثبّت مزيّف باسم “Adobe Premiere Pro 2025”')],
 [B('Main evidence','الدليل الرئيسي'),B('PCAP of post-infection traffic + case files','ملف PCAP لحركة ما بعد الإصابة + ملفات القضية')],
 [B('Analysis','التحليل'),B('Network traffic + static analysis of extracted files','حركة الشبكة + تحليل ثابت للملفات المستخرجة')],
 [B('Team','الفريق'),B('Three analysts, Tuwaiq Academy DFIR bootcamp','ثلاث محللات، معسكر طويق للتحقيق الجنائي الرقمي')]
],
chain:[B('Fake download','تنزيل مزيّف'),B('Protected 7z','7z محمي'),B('Padded installer','مثبّت محشو'),B('Batch checks AV','Batch يفحص الحماية'),B('CAB parts','أجزاء CAB'),B('AutoIt rebuilt','إعادة بناء AutoIt'),B('Decompiled code','كود مفكوك'),B('Injection logic','منطق الحقن'),B('3 TLS sessions','3 جلسات TLS')],

stages:[
{t:B('Fake software','البرنامج المزيّف'),q:B('Where did the file come from?','من أين جاء الملف؟'),ev:[],
 chips:['zdescargas[.]org','afile2[.]com','media.mydrive[.]beauty','arch.cloud341[.]click'],
 o:[B('Case data describe a user looking for a free full copy of Adobe Premiere Pro 2025.','تصف بيانات القضية مستخدمًا يبحث عن نسخة كاملة مجانية من Adobe Premiere Pro 2025.'),B('The download passed through zdescargas[.]org → afile2[.]com → media.mydrive[.]beauty → arch.cloud341[.]click.','مرّ التنزيل عبر zdescargas[.]org ← afile2[.]com ← media.mydrive[.]beauty ← arch.cloud341[.]click.')],
 i:B('A cracked-software lure on unofficial sites is a common way to deliver stealers: the user runs the file willingly.','إغراء البرامج المقرصنة على مواقع غير رسمية طريقة شائعة لتوزيع برمجيات سرقة البيانات، لأن المستخدم يشغّل الملف بنفسه.'),
 c:B('The probable infection point is the fake installer.','نقطة الإصابة المحتملة هي المثبّت المزيّف.'),
 n:[B('The redirect chain comes from the case data, not from the PCAP; the capture does not show the download.','سلسلة التحويل مأخوذة من بيانات القضية لا من PCAP، والالتقاط لا يُظهر التنزيل.')]},
{t:B('Archive','الأرشيف'),q:B('What was inside the download?','ماذا كان داخل التنزيل؟'),ev:['F041'],chips:['7z','password: 9404'],
 o:[B('A password-protected 7-Zip archive (password 9404) containing one executable: adobe_premiere_pro_(2025)_full_multilenguaje_[mega].exe.','أرشيف 7-Zip محمي بكلمة مرور (9404) يحتوي ملفًا تنفيذيًا واحدًا: adobe_premiere_pro_(2025)_full_multilenguaje_[mega].exe.')],
 i:B('A password stops many gateways and scanners from opening the archive, so the content reaches the user unscanned.','كلمة المرور تمنع كثيرًا من البوابات والماسحات من فتح الأرشيف، فيصل المحتوى إلى المستخدم دون فحص.'),
 c:B('The delivery was designed to pass automated inspection.','صُمّم التسليم لتجاوز الفحص الآلي.'),
 n:[B('The archive alone does not show whether the user opened it, or when.','الأرشيف وحده لا يبيّن هل فتحه المستخدم أو متى.')]},
{t:B('Installer','المثبّت'),q:B('Why is the installer 950 MB?','لماذا حجم المثبّت 950 ميغابايت؟'),ev:['F041','F293'],chips:['950,651,898 B','32,101,434 B','41/71'],
 o:[B('The installer is 950,651,898 bytes; most of it is null-byte padding.','حجم المثبّت 950,651,898 بايت، ومعظمه حشو بايتات صفرية.'),B('After removing the padding the file is 32,101,434 bytes, with a different SHA-256, and VirusTotal flags it 41/71.','بعد إزالة الحشو صار 32,101,434 بايت، ببصمة SHA-256 مختلفة، وكشفه VirusTotal بنتيجة 41/71.')],
 i:B('Inflating a file past the size limit of many scanners and upload services is a known evasion technique (binary padding).','تضخيم الملف فوق حدّ الحجم لدى كثير من الماسحات وخدمات الرفع أسلوب تهرّب معروف (Binary Padding).'),
 c:B('The real program is about 3.4% of the delivered file.','البرنامج الفعلي نحو 3.4% من الملف المسلَّم.'),
 n:[B('Antivirus labels for the processed file disagree (NSIS/BadCab, Lumma, DarkGate), so they do not identify the family.','تسميات مضادات الفيروسات للملف المعالَج متضاربة (NSIS/BadCab وLumma وDarkGate)، فلا تحدّد العائلة.')]},
{t:B('Obfuscated batch','Batch مموّه'),q:B('What does the installer prepare?','ماذا يجهّز المثبّت؟'),ev:['F052'],chips:['Job.xltm','tasklist | findstr','Armed.scr','md 764467'],
 o:[B('Job.xltm is an obfuscated batch script, not an Excel template.','الملف Job.xltm سكربت Batch مموّه وليس قالب Excel.'),B('It runs tasklist | findstr for bdservicehost, ekrn, AvastUI, SophosHealth, AVGUI and nsWscSvc (security-product processes, e.g. ESET, Avast, Sophos).','يشغّل tasklist | findstr بحثًا عن bdservicehost وekrn وAvastUI وSophosHealth وAVGUI وnsWscSvc (عمليات منتجات أمنية مثل ESET وAvast وSophos).'),B('Depending on the result it names the interpreter AutoIt3.exe or Armed.scr, creates folder 764467, and unpacks Overcome.xltm with extrac32.','حسب النتيجة يسمّي المفسّر AutoIt3.exe أو Armed.scr، وينشئ المجلد 764467، ويفك Overcome.xltm بأداة extrac32.')],
 i:B('Checking for security products before choosing what to run is defence-aware staging.','فحص منتجات الحماية قبل اختيار ما يُشغَّل تجهيز واعٍ بالدفاعات.'),
 c:B('The script is the assembly line for the next stages.','السكربت هو خط التجميع للمراحل التالية.'),
 n:[B('This comes from reading the script; no host log shows it running on the victim.','هذا مأخوذ من قراءة السكربت، ولا يوجد سجل من الجهاز يُظهر تشغيله على الضحية.')]},
{t:B('CAB artifacts','قطع CAB'),q:B('What is hidden in Overcome.xltm?','ماذا يخفي Overcome.xltm؟'),ev:['F072'],chips:['MSCF','extrac32 /Y','copy /b'],
 o:[B('Its first bytes are MSCF: a Microsoft CAB archive with 11 parts.','أول بايتاته MSCF: أرشيف CAB من Microsoft يضم 11 جزءًا.'),B('copy /b joins ten parts (Opportunity, Supervisors, Distributor, Builds, Initiated, Chad, Avon, Assumptions, Recordings, Finding) into Armed.scr.','يدمج copy /b عشرة أجزاء (Opportunity وSupervisors وDistributor وBuilds وInitiated وChad وAvon وAssumptions وRecordings وFinding) في Armed.scr.'),B('Petroleum, Passport, Unfortunately, Tackle, Secret and Developed.xltm form the AutoIt payload.','وتكوّن Petroleum وPassport وUnfortunately وTackle وSecret وDeveloped.xltm حمولة AutoIt.')],
 i:B('Splitting files into harmless-sounding pieces with misleading extensions keeps any single piece from looking like malware.','تقسيم الملفات إلى أجزاء بأسماء بريئة وامتدادات مضللة يمنع أي جزء من أن يبدو خبيثًا وحده.'),
 c:B('The extension did not match the real file type; the team trusted the header instead.','الامتداد لا يطابق نوع الملف الحقيقي، فاعتمد الفريق على الترويسة.'),
 n:[B('Part names do not reveal their content; the mapping comes from the script.','أسماء الأجزاء لا تكشف محتواها، والربط مأخوذ من السكربت.')]},
{t:B('AutoIt','AutoIt'),q:B('What do the two rebuilt files do?','ما وظيفة الملفين المعاد بناؤهما؟'),ev:['F092','F282','F283'],chips:['Armed.scr · PE32+','AU3!EA06 @341','1/69'],
 o:[B('Armed.scr (1,108,064 bytes, PE32+ x64) is the AutoIt interpreter; VirusTotal 1/69 (Webroot: W32.Autoit).','الملف Armed.scr ‏(1,108,064 بايت، PE32+ x64) هو مفسّر AutoIt، ونتيجته في VirusTotal ‏1/69 (Webroot: ‏W32.Autoit).'),B('The team rebuilt Rhadamanthys.a3x (929,853 bytes); the AU3!EA06 marker at offset 341 identifies compiled AutoIt bytecode. VirusTotal: “Item not found”.','أعاد الفريق بناء Rhadamanthys.a3x ‏(929,853 بايت)، وعلامة AU3!EA06 عند الإزاحة 341 تدل على شيفرة AutoIt مترجمة. نتيجة VirusTotal: ‏“Item not found”.')],
 i:B('A legitimate-looking interpreter runs an unknown script: the interpreter is a tool, the script carries the logic.','مفسّر يبدو سليمًا يشغّل سكربتًا مجهولًا: المفسّر أداة، والسكربت يحمل المنطق.'),
 c:B('Armed.scr is not necessarily the final payload; the A3X is what needs analysis.','Armed.scr ليس بالضرورة الحمولة النهائية؛ ملف A3X هو ما يحتاج التحليل.'),
 n:[B('The A3X name was given by the team. The file was rebuilt during the investigation and was not found saved on the victim.','اسم ملف A3X أطلقه الفريق، والملف أُعيد بناؤه أثناء التحقيق ولم يُعثر عليه محفوظًا على جهاز الضحية.'),B('“Item not found” means no earlier submission, not that the file is clean.','“Item not found” يعني عدم وجود رفع سابق، لا أن الملف سليم.')]},
{t:B('Static RE','الهندسة العكسية الثابتة'),q:B('What does the bytecode try to do?','ماذا تحاول الشيفرة المترجمة أن تفعل؟'),ev:['F093','F103','F113','F123','F143','F163','F185'],chips:['binary-refinery a3xs','HUGHES','≈2,575','CreateProcessW 0x08080004'],
 o:[B('Binary Refinery’s a3xs decompiled the bytecode into decompiled.au3 (about 1.44 MB).','فكّت أداة a3xs من Binary Refinery الشيفرة إلى decompiled.au3 (نحو 1.44 ميغابايت).'),B('Strings are hidden behind HUGHES; about 2,575 decoded calls reveal Windows API names.','النصوص مخفية خلف HUGHES، ونحو 2,575 استدعاءً مفكوكًا تكشف أسماء واجهات Windows.'),B('The APIs form a sequence: create a suspended process, allocate and write memory, change thread context and protection, resume.','الواجهات تشكّل تسلسلًا: إنشاء عملية معلّقة، حجز الذاكرة والكتابة فيها، تعديل سياق الخيط والحماية، ثم الاستئناف.')],
 i:B('This sequence is the shape of suspended-process PE injection.','هذا التسلسل هو شكل حقن PE في عملية معلّقة.'),
 c:B('The code contains injection logic consistent with Suspended-Process PE Injection.','يحتوي الكود منطق حقن يتوافق مع Suspended-Process PE Injection.'),
 n:[B('Static analysis shows capability, not execution: no dynamic run confirmed that injection happened.','التحليل الثابت يُظهر القدرة لا التنفيذ، ولم يؤكد تشغيل ديناميكي حدوث الحقن.'),B('Process Hollowing is not proven: unmapping of the original image was not confirmed.','لم يثبت Process Hollowing، فلم يُؤكَّد إلغاء تعيين الصورة الأصلية.')]},
{t:B('Network traffic','حركة الشبكة'),q:B('What does the PCAP show?','ماذا يُظهر PCAP؟'),ev:['F195','F215','F225','F226','F236'],chips:['2,537 pkts','3 TCP streams','TLS 1.2','104.164.55[.]44:443'],
 o:[B('2,537 packets over about 88.7 s; three TCP sessions from the infected host to 104.164.55[.]44 on port 443.','2,537 حزمة خلال نحو 88.7 ثانية؛ ثلاث جلسات TCP من الجهاز المصاب إلى ‎104.164.55[.]44 على المنفذ 443.'),B('Each session is TLS 1.2 with the same self-signed certificate (CN=easystatus[.]company) and carries encrypted application data.','كل جلسة TLS 1.2 بالشهادة الموقّعة ذاتيًا نفسها (CN=easystatus[.]company)، وتحمل بيانات تطبيق مشفّرة.')],
 i:B('Repeated encrypted sessions to one server with a self-signed certificate match command-and-control behaviour.','تكرار الجلسات المشفّرة إلى خادم واحد بشهادة موقّعة ذاتيًا يتوافق مع سلوك القيادة والتحكم.'),
 c:B('One external server was contacted three times over TLS, with an encrypted data exchange.','تواصل الجهاز مع خادم خارجي واحد ثلاث مرات عبر TLS، مع تبادل بيانات مشفّرة.'),
 n:[B('The TLS content is unknown; the role of the server is inferred.','محتوى TLS مجهول، ودور الخادم مستنتج.'),B('No packet ties these sessions to the AutoIt process.','لا توجد حزمة تربط هذه الجلسات بعملية AutoIt.')]},
{t:B('Threat intelligence','استخبارات التهديدات'),q:B('What do outside sources know about this server?','ماذا تعرف المصادر الخارجية عن هذا الخادم؟'),ev:['F294','F305','F315','F304'],chips:['IP 0/92','Historical SSL','payload 48/72'],
 o:[B('The IP scores 0/92 on VirusTotal (AS212477, RoyaleHosting BV, NL).','نتيجة العنوان 0/92 في VirusTotal ‏(AS212477، ‏RoyaleHosting BV، ‏NL).'),B('Its Historical SSL record has the same certificate thumbprint, first seen 2025-09-24.','سجل Historical SSL الخاص به يحمل بصمة الشهادة نفسها، وأول ظهور 2025-09-24.'),B('One file communicating with the IP (48/72) is labelled trojan.rhadamanthys/sbescape.','ملف واحد متصل بالعنوان (48/72) مصنّف trojan.rhadamanthys/sbescape.')],
 i:B('The certificate links the capture to the historical record; the communicating file links the server to Rhadamanthys.','الشهادة تربط الالتقاط بالسجل التاريخي، والملف المتصل يربط الخادم بـ Rhadamanthys.'),
 c:B('The Rhadamanthys label comes through a threat-intelligence association.','تسمية Rhadamanthys جاءت عبر ارتباط في استخبارات التهديدات.'),
 n:[B('The 48/72 payload is not the reconstructed A3X and was not shown running on the victim.','حمولة 48/72 ليست ملف A3X المعاد بناؤه، ولم يثبت تشغيلها على الضحية.'),B('0/92 does not mean the IP is safe, and old Passive DNS names are not part of this infection.','نتيجة 0/92 لا تعني أن العنوان آمن، وأسماء Passive DNS القديمة ليست جزءًا من هذه الإصابة.')]},
{t:B('Final assessment','التقييم النهائي'),q:B('What can the team conclude?','ماذا يمكن للفريق أن يستنتج؟'),ev:['F327'],chips:['consistent with','not proof'],
 o:[B('Fake installer → padded EXE → batch → CAB → AutoIt interpreter + bytecode → injection logic, and separately three TLS sessions to a server linked by TI to Rhadamanthys.','مثبّت مزيّف ← EXE محشو ← Batch ← CAB ← مفسّر AutoIt + شيفرة ← منطق حقن، وبشكل منفصل ثلاث جلسات TLS إلى خادم ربطته الاستخبارات بـ Rhadamanthys.')],
 i:B('The chain combines case information, file analysis and network evidence. It is not a full execution record from the victim.','السلسلة تجمع معلومات القضية وتحليل الملفات وأدلة الشبكة، وليست سجل تنفيذ كاملًا من جهاز الضحية.'),
 c:B('Consistent with a Rhadamanthys Stealer infection: an assessment built from evidence and associations.','متوافق مع إصابة Rhadamanthys Stealer: تقدير مبني على أدلة وارتباطات.'),
 n:[B('No direct link between the AutoIt code and the three sessions, no evidence of specific stolen data, and no proof that every extracted behaviour succeeded.','لا يوجد ربط مباشر بين كود AutoIt والجلسات الثلاث، ولا دليل على سرقة بيانات محددة، ولا إثبات لنجاح كل سلوك مستخرج.')]}
],

files:[
 {id:'inst',x:20,y:40,n:'installer.exe',t:B('padded installer','مثبّت محشو'),ext:B('.exe: program','‎.exe: برنامج'),real:B('PE (NSIS), 950,651,898 B','PE ‏(NSIS)، 950,651,898 بايت'),role:B('Delivers everything; mostly padding','يسلّم كل شيء؛ معظمه حشو'),d:B('Delivered inside the protected 7z. Removing the padding gives a 32,101,434-byte file with a different SHA-256 (41/71 on VirusTotal).','سُلِّم داخل أرشيف 7z المحمي. إزالة الحشو تعطي ملفًا بحجم 32,101,434 بايت ببصمة SHA-256 مختلفة (41/71 في VirusTotal).'),ev:['F041','F293']},
 {id:'job',x:395,y:40,n:'Job.xltm',t:B('obfuscated batch','Batch مموّه'),ext:B('.xltm: Excel template','‎.xltm: قالب Excel'),real:B('Batch script (obfuscated)','سكربت Batch (مموّه)'),role:B('Checks for AV, builds the next files','يفحص الحماية ويبني الملفات التالية'),d:B('Checks for security-product processes, picks the interpreter name, creates folder 764467, unpacks the CAB and joins the parts with copy /b.','يفحص عمليات منتجات الحماية، يختار اسم المفسّر، ينشئ المجلد 764467، يفك CAB ويدمج الأجزاء بـ copy /b.'),ev:['F052']},
 {id:'cab',x:770,y:40,n:'Overcome.xltm',t:B('CAB container','حاوية CAB'),ext:B('.xltm: Excel template','‎.xltm: قالب Excel'),real:B('Microsoft CAB (MSCF), 11 parts','أرشيف CAB ‏(MSCF)، 11 جزءًا'),role:B('Carries the pieces','يحمل الأجزاء'),d:B('Its MSCF header shows it is a CAB archive. extrac32 unpacks 11 parts with innocent names.','ترويسته MSCF تبيّن أنه أرشيف CAB. يفك extrac32 منه 11 جزءًا بأسماء بريئة.'),ev:['F072']},
 {id:'scr',x:395,y:200,n:'Armed.scr',t:B('AutoIt interpreter','مفسّر AutoIt'),ext:B('.scr: screensaver','‎.scr: شاشة توقف'),real:B('PE32+ x64, AutoIt interpreter','PE32+ x64، مفسّر AutoIt'),role:B('Runs the script; not necessarily the payload','يشغّل السكربت؛ ليس بالضرورة الحمولة'),d:B('Joined from ten parts. 1,108,064 bytes; VirusTotal 1/69. It is the engine that runs AutoIt bytecode.','مدموج من عشرة أجزاء. 1,108,064 بايت؛ VirusTotal ‏1/69. هو المحرّك الذي يشغّل شيفرة AutoIt.'),ev:['F282']},
 {id:'a3x',x:770,y:200,n:'Rhadamanthys.a3x',t:B('rebuilt by the team','أعاد الفريق بناءه'),rec:1,ext:B('.a3x: AutoIt bytecode','‎.a3x: شيفرة AutoIt'),real:B('AutoIt bytecode (AU3!EA06 @341)','شيفرة AutoIt ‏(AU3!EA06 @341)'),role:B('Carries the logic','يحمل المنطق'),d:B('Rebuilt by the team from six parts (Petroleum … Developed.xltm). 929,853 bytes; VirusTotal: Item not found. The name is the team’s working name; it was not found saved on the victim.','أعاده الفريق من ستة أجزاء (Petroleum … Developed.xltm). 929,853 بايت؛ VirusTotal: ‏Item not found. الاسم تسمية عمل من الفريق، ولم يُعثر عليه محفوظًا على الضحية.'),ev:['F092','F283']},
 {id:'au3',x:770,y:340,n:'decompiled.au3',t:B('analysis output','ناتج التحليل'),rec:1,ext:B('.au3: AutoIt script','‎.au3: سكربت AutoIt'),real:B('Decompiled AutoIt source, ~1.44 MB','مصدر AutoIt مفكوك، نحو 1.44 ميغابايت'),role:B('Readable form of the bytecode','الصورة المقروءة من الشيفرة'),d:B('Produced by Binary Refinery’s a3xs. Function names are random words; strings are hidden behind HUGHES.','أنتجته أداة a3xs من Binary Refinery. أسماء الدوال كلمات عشوائية، والنصوص مخفية خلف HUGHES.'),ev:['F093','F103']},
 {id:'str',x:395,y:340,n:'decoded_strings.txt',t:B('analysis output','ناتج التحليل'),rec:1,ext:B('.txt: text','‎.txt: نص'),real:B('Python output: ≈2,575 decoded calls','ناتج Python: نحو 2,575 استدعاءً مفكوكًا'),role:B('Reveals the APIs','يكشف الواجهات'),d:B('The decoded HUGHES strings: Windows API names, PE header fields and process names. Neither the server IP nor easystatus[.]company appears in them.','نصوص HUGHES المفكوكة: أسماء واجهات Windows وحقول ترويسة PE وأسماء عمليات. لا يظهر فيها عنوان الخادم ولا easystatus[.]company.'),ev:['F113']}
],
fedges:[['inst','job',B('drops','يُسقط')],['job','cab',B('extrac32','extrac32')],['cab','scr',B('copy /b · 10 parts','copy /b · ‏10 أجزاء')],['cab','a3x',B('6 parts','6 أجزاء')],['scr','a3x',B('runs','يشغّل')],['a3x','au3',B('a3xs','a3xs')],['au3','str',B('HUGHES → Python','HUGHES ← Python')]],

repath:[
 {b:'AU3!EA06',p:B('Marker at offset 341 shows the rebuilt file is compiled AutoIt bytecode.','علامة عند الإزاحة 341 تبيّن أن الملف المعاد بناؤه شيفرة AutoIt مترجمة.')},
 {b:'binary-refinery a3xs',p:B('Decompiles the bytecode into decompiled.au3 (~1.44 MB).','تفك الشيفرة إلى decompiled.au3 (نحو 1.44 ميغابايت).')},
 {b:'While / Switch',p:B('Control-flow obfuscation: large state machines of meaningless arithmetic hide the real path.','تمويه مسار التحكم: آلات حالة ضخمة من عمليات حسابية بلا معنى تخفي المسار الحقيقي.')},
 {b:'HUGHES(…, key)',p:B('String-decoding function: “]”-separated numbers plus a numeric key.','دالة فك ترميز النصوص: أرقام مفصولة بـ “]” ومفتاح رقمي.')},
 {b:'≈2,575 calls',p:B('Decoded with Python into decoded_strings.txt, exposing Windows APIs.','فُكّت بـ Python إلى decoded_strings.txt، فكشفت واجهات Windows.')}
],

/* step: position in the injection diagram (0 = discovery, 1..7) */
apis:[
 {n:'CreateToolhelp32Snapshot',s:0,g:B('Takes a snapshot of running processes.','يأخذ لقطة للعمليات الجارية.'),e:B('Used with Process32FirstW/NextW in a function that walks processes and their parent IDs, starting from @AutoItPID (line 2359).','يُستخدم مع Process32FirstW/NextW في دالة تمرّ على العمليات ومعرّفات آبائها، بدءًا من ‎@AutoItPID (السطر 2359).'),w:B('The script is mapping its own process tree before acting.','السكربت يرسم شجرة عملياته قبل أن يتصرف.'),ev:[]},
 {n:'Process32FirstW',s:0,g:B('Reads the first process in the snapshot.','يقرأ أول عملية في اللقطة.'),e:B('Same enumeration routine: parent PIDs are followed to a fixed depth.','الدالة نفسها: تتبّع معرّفات العمليات الأم إلى عمق محدد.'),w:B('Part of choosing or imitating a parent process.','جزء من اختيار عملية أم أو تقليدها.'),ev:[]},
 {n:'Process32NextW',s:0,g:B('Moves to the next process in the snapshot.','ينتقل إلى العملية التالية في اللقطة.'),e:B('Completes the loop over all processes.','يُكمل المرور على جميع العمليات.'),w:B('Same purpose: understanding the process chain.','الغرض نفسه: فهم سلسلة العمليات.'),ev:[]},
 {n:'NtQueryInformationProcess',s:0,g:B('Native API that returns process details, including the PEB address.','واجهة أصلية تعيد تفاصيل العملية، ومنها عنوان PEB.'),e:B('With NtReadVirtualMemory, reads the PEB and RTL_USER_PROCESS_PARAMETERS of an earlier process to get its command line; that value is reused when the new process is created (lines 4231, 4606).','مع NtReadVirtualMemory يقرأ PEB و‎RTL_USER_PROCESS_PARAMETERS لعملية سابقة للحصول على سطر أوامرها، ثم تُعاد هذه القيمة عند إنشاء العملية الجديدة (السطران 4231 و4606).'),w:B('Copying a real command line makes the new process look ordinary.','نسخ سطر أوامر حقيقي يجعل العملية الجديدة تبدو عادية.'),ev:[]},
 {n:'NtReadVirtualMemory',s:0,g:B('Reads memory of another process.','يقرأ ذاكرة عملية أخرى.'),e:B('Reads the PEB fields located by NtQueryInformationProcess.','يقرأ حقول PEB التي حدّدها NtQueryInformationProcess.'),w:B('Reading another process’s memory is rarely needed by normal scripts.','قراءة ذاكرة عملية أخرى نادرًا ما تحتاجها السكربتات العادية.'),ev:[]},
 {n:'UpdateProcThreadAttribute',s:1,g:B('Sets attributes for a process about to be created.','يضبط سمات لعملية على وشك الإنشاء.'),e:B('With InitializeProcThreadAttributeList (lines 4465, 4551, 4563) and value 131072 = 0x20000, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, inside If Not IsAdmin(). Options also change if avp.exe exists.','مع InitializeProcThreadAttributeList (الأسطر 4465 و4551 و4563) والقيمة 131072 = 0x20000، أي PROC_THREAD_ATTRIBUTE_PARENT_PROCESS، داخل If Not IsAdmin(). وتتغير الخيارات إذا وُجدت avp.exe.'),w:B('Parent-process spoofing: the new process would appear to come from a different parent. The behaviour is conditional.','تزييف العملية الأم: تبدو العملية الجديدة صادرة من أب آخر. السلوك مشروط.'),ev:['F133']},
 {n:'CreateProcessW',s:1,g:B('Creates a new process.','ينشئ عملية جديدة.'),e:B('Called at line 4606 with flags 134742020 = 0x08080004: CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW (value held in $CHROMECARDEDTMATTRESS).','يُستدعى في السطر 4606 بالرايات 134742020 = 0x08080004: ‏CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW (القيمة في ‎$CHROMECARDEDTMATTRESS).'),w:B('A hidden, suspended process is a container waiting to be filled before it runs.','عملية مخفية ومعلّقة هي وعاء ينتظر التعبئة قبل التشغيل.'),ev:['F123']},
 {n:'VirtualAllocExNuma',s:2,g:B('Allocates memory in a process, with a NUMA node preference.','يحجز ذاكرة في عملية مع تفضيل عقدة NUMA.'),e:B('Lines 1177, 2618, 2651: first at address 0 with 12288 (MEM_RESERVE|MEM_COMMIT) and protection 4 (PAGE_READWRITE); then at a specific address with MEM_COMMIT, with a fallback.','الأسطر 1177 و2618 و2651: أولًا عند العنوان 0 بالقيمة 12288 (MEM_RESERVE|MEM_COMMIT) وحماية 4 (PAGE_READWRITE)؛ ثم عند عنوان محدد بـ MEM_COMMIT مع بديل احتياطي.'),w:B('A less common alternative to VirtualAllocEx, used to reserve room for the PE image.','بديل أقل شيوعًا لـ VirtualAllocEx، يُستخدم لحجز مكان لصورة PE.'),ev:['F113','F153']},
 {n:'NtWriteVirtualMemory',s:3,g:B('Writes data into another process’s memory.','يكتب بيانات في ذاكرة عملية أخرى.'),e:B('Line 6871: target handle from CreateProcessW (line 4630), destination from the allocation, source is the local PE buffer; written in a loop of 100-byte chunks. A second call at line 7106.','السطر 6871: مقبض الهدف من CreateProcessW (السطر 4630)، والوجهة من الحجز، والمصدر مخزن PE المحلي؛ تُكتب في حلقة بأجزاء من 100 بايت. واستدعاء ثانٍ في السطر 7106.'),w:B('This is where a payload would be copied into the suspended process.','هنا تُنسخ الحمولة إلى العملية المعلّقة.'),ev:['F143','F163']},
 {n:'GetThreadContext',s:4,g:B('Reads a thread’s CPU registers.','يقرأ مسجّلات المعالج لخيط.'),e:B('Line 4846, on the thread variable also used at lines 6341 and 7614.','السطر 4846، على متغيّر الخيط نفسه المستخدم في السطرين 6341 و7614.'),w:B('Needed to find and change where the thread will start.','ضروري لمعرفة نقطة بدء الخيط وتغييرها.'),ev:['F173']},
 {n:'NtSetContextThread',s:5,g:B('Writes new register values to a thread.','يكتب قيمًا جديدة لمسجّلات الخيط.'),e:B('Line 6341, same thread variable.','السطر 6341، متغيّر الخيط نفسه.'),w:B('Redirects the suspended thread to the new entry point.','يعيد توجيه الخيط المعلّق إلى نقطة الدخول الجديدة.'),ev:['F183']},
 {n:'NtProtectVirtualMemory',s:6,g:B('Changes memory protection.','يغيّر حماية الذاكرة.'),e:B('Line 7358.','السطر 7358.'),w:B('Memory written as read-write is typically made executable before it runs.','الذاكرة المكتوبة للقراءة والكتابة تُجعل عادة قابلة للتنفيذ قبل تشغيلها.'),ev:['F184']},
 {n:'NtResumeThread',s:7,g:B('Resumes a suspended thread.','يستأنف خيطًا معلّقًا.'),e:B('Line 7614, the same thread variable as GetThreadContext and NtSetContextThread.','السطر 7614، متغيّر الخيط نفسه في GetThreadContext وNtSetContextThread.'),w:B('The last step: the prepared process starts running.','الخطوة الأخيرة: تبدأ العملية المجهّزة بالعمل.'),ev:['F185']}
],
inj:[
 B('Discovery: walk the process tree and read an earlier process’s command line.','الاستكشاف: المرور على شجرة العمليات وقراءة سطر أوامر عملية سابقة.'),
 B('CreateProcessW with CREATE_SUSPENDED and no window; parent attribute set only if not admin.','CreateProcessW بحالة معلّقة ودون نافذة؛ وتُضبط سمة الأب فقط إن لم يكن المستخدم مديرًا.'),
 B('VirtualAllocExNuma reserves memory in the target.','VirtualAllocExNuma يحجز ذاكرة في الهدف.'),
 B('NtWriteVirtualMemory copies the local PE buffer in 100-byte chunks.','NtWriteVirtualMemory ينسخ مخزن PE المحلي بأجزاء 100 بايت.'),
 B('GetThreadContext reads the suspended thread’s registers.','GetThreadContext يقرأ مسجّلات الخيط المعلّق.'),
 B('NtSetContextThread points the thread at the new code.','NtSetContextThread يوجّه الخيط إلى الكود الجديد.'),
 B('NtProtectVirtualMemory adjusts memory protection.','NtProtectVirtualMemory يعدّل حماية الذاكرة.'),
 B('NtResumeThread lets the process run.','NtResumeThread يترك العملية تعمل.')
],
techs:[
 {h:B('Process Injection','حقن العمليات'),p:B('Umbrella term: running code inside another process.','مصطلح شامل: تشغيل كود داخل عملية أخرى.'),v:'inf',l:B('supported by code','يدعمه الكود')},
 {h:B('Parent Process Spoofing','تزييف العملية الأم'),p:B('Setting a fake parent with PROC_THREAD_ATTRIBUTE_PARENT_PROCESS. Present in code, conditional on not being admin.','تعيين أب مزيّف بـ PROC_THREAD_ATTRIBUTE_PARENT_PROCESS. موجود في الكود ومشروط بعدم وجود صلاحيات مدير.'),v:'inf',l:B('in code, conditional','في الكود، مشروط')},
 {h:B('Suspended-Process PE Injection','حقن PE في عملية معلّقة'),p:B('Create suspended → allocate → write PE → set context → resume. The best match for the recovered sequence.','إنشاء معلّق ← حجز ← كتابة PE ← ضبط السياق ← استئناف. أقرب تطابق للتسلسل المستخرج.'),v:'conf',l:B('best match','أقرب تطابق')},
 {h:B('Process Hollowing','تفريغ العملية'),p:B('Same pattern plus unmapping the original image (e.g. NtUnmapViewOfSection). That step was not confirmed.','النمط نفسه مع إلغاء تعيين الصورة الأصلية (مثل NtUnmapViewOfSection). هذه الخطوة لم تُؤكَّد.'),v:'no',l:B('not proven','لم يثبت')},
 {h:B('Manual PE Mapping','التعيين اليدوي لـ PE'),p:B('Loading a PE by hand: reading headers such as SizeOfHeaders and copying sections. Elements of it are visible in the code.','تحميل PE يدويًا: قراءة الترويسات مثل SizeOfHeaders ونسخ الأقسام. تظهر عناصر منه في الكود.'),v:'inf',l:B('partial elements','عناصر جزئية')}
],

netStats:[['2,537',B('packets','حزمة')],['≈88.7 s',B('duration','المدة')],['≈2.75 MB',B('capture size','حجم الالتقاط')],['3',B('TCP sessions','جلسات TCP')],['TLS 1.2',B('protocol','البروتوكول')],['104.164.55[.]44:443',B('suspicious server','الخادم المشبوه')]],
streams:[
 {s:0,tm:'12:08:52',port:49774,f:B('frames 3 (SYN) · 6 (ClientHello) · 8 (ServerHello)','الإطارات 3 ‏(SYN) · ‏6 ‏(ClientHello) · ‏8 ‏(ServerHello)'),d:B('The longest session: about 2 MB from the server, repeated bytes caused by retransmissions, ends with Encrypted Alert, FIN and RST around +41 s.','أطول جلسة: نحو 2 ميغابايت من الخادم، وبايتات مكررة بسبب إعادة الإرسال، وتنتهي بـ Encrypted Alert وFIN وRST قرب الثانية 41.'),ev:['F236']},
 {s:1,tm:'12:09:27',port:49939,f:B('frames 2056 · 2059 · 2061 (ServerHello)','الإطارات 2056 · ‏2059 · ‏2061 ‏(ServerHello)'),d:B('Mostly outbound: about 191 KB from the host to the server.','معظمها صادر: نحو 191 كيلوبايت من الجهاز إلى الخادم.'),ev:[]},
 {s:2,tm:'12:09:37',port:49941,f:B('frames 2358 (SYN, 83.577 s) · 2361 · 2363 (ServerHello + certificate)','الإطارات 2358 ‏(SYN، 83.577 ث) · ‏2361 · ‏2363 ‏(ServerHello + الشهادة)'),d:B('About 154 KB from the server; the same certificate again.','نحو 154 كيلوبايت من الخادم، والشهادة نفسها مرة أخرى.'),ev:['F215','F225','F226']}
],
tcp:[
 {s:0,dir:'c2s',cap:1082,uni:1082,rep:0,r:'1 · [1, 1083]'},
 {s:0,dir:'s2c',cap:2257269,uni:2018613,rep:238656,r:'1 · [1, 2018614]'},
 {s:1,dir:'c2s',cap:191093,uni:191093,rep:0,r:'1'},
 {s:1,dir:'s2c',cap:2175,uni:2175,rep:0,r:'1'},
 {s:2,dir:'c2s',cap:1509,uni:1509,rep:0,r:'1'},
 {s:2,dir:'s2c',cap:154257,uni:154257,rep:0,r:'1'}
],
acks:[
 B('Stream 0: the host’s highest ACK is 2,018,615 (frames 2051–2053, about +40.96 s), matching all 2,018,613 unique server bytes. This shows TCP-level delivery, not what the application did with the data.','الجلسة 0: أعلى ACK من الجهاز 2,018,615 (الإطارات 2051–2053، نحو 40.96 ث)، ويطابق كل البايتات الفريدة من الخادم (2,018,613). هذا يثبت التسليم على مستوى TCP، لا ما فعله التطبيق بالبيانات.'),
 B('Stream 0 counters in TShark: 176 Retransmission, 2 Fast Retransmission, 186 Duplicate ACK. Categories can overlap, so the byte-range union is the reliable figure.','عدّادات الجلسة 0 في TShark: ‏176 Retransmission و2 Fast Retransmission و186 Duplicate ACK. الفئات قد تتداخل، لذلك يبقى اتحاد النطاقات هو الرقم الموثوق.'),
 B('Stream 1: the server’s highest ACK (191,063) covers the host’s data except the last ~31 bytes (a TLS alert) whose ACK is not in the capture.','الجلسة 1: أعلى ACK من الخادم (191,063) يغطي بيانات الجهاز عدا آخر 31 بايتًا تقريبًا (تنبيه TLS) لا يظهر إقرارها في الالتقاط.'),
 B('Stream 2: the host’s ACK 154,258 covers server data up to 154,257; the ACK of the FIN is not proven.','الجلسة 2: ‏ACK من الجهاز بقيمة 154,258 يغطي بيانات الخادم حتى 154,257؛ وإقرار FIN غير مثبت.')
],
tcpNo:[B('An encrypted exchange happened, but its content is unknown.','حدث تبادل مشفّر، لكن محتواه مجهول.'),B('About 2 MB inbound does not prove a new malware file was sent.','نحو 2 ميغابايت واردة لا تثبت إرسال ملف خبيث جديد.'),B('About 191 KB outbound does not prove data theft.','نحو 191 كيلوبايت صادرة لا تثبت سرقة بيانات.')],

cert:[['CN','easystatus[.]company',1],['O','CyberSynapse Services'],['OU','Cloud'],['Issuer',B('same as subject (self-signed)','مطابق للموضوع (موقّعة ذاتيًا)')],['Serial','3310545f72131b55'],['SHA-1','80906717e4c4eee3543de73ad0b389068268bd1b',1],['SHA-256','44a1dc3d5ce5ed7b4978bf6b8bcabe1c003603b86892c02fefd84653392442cd'],['TLS','1.2 (0x0303)'],['Cipher','TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xC02F)']],
certMatch:[[B('Stream 0 · ServerHello frame 8','الجلسة 0 · ‏ServerHello في الإطار 8'),'PCAP'],[B('Stream 1 · ServerHello frame 2061','الجلسة 1 · ‏ServerHello في الإطار 2061'),'PCAP'],[B('Stream 2 · ServerHello frame 2363','الجلسة 2 · ‏ServerHello في الإطار 2363'),'PCAP'],[B('VirusTotal Historical SSL · first seen 2025-09-24','VirusTotal ‏Historical SSL · أول ظهور 2025-09-24'),'TI',1]],

tinodes:[
 {id:'inst',x:20,y:40,w:190,c:'#d98b9a',n:B('Suspicious installer','المثبّت المشبوه'),s:'41/71 (processed)',d:B('Delivered as a fake Adobe installer; padding removed to 32,101,434 bytes. Source: case files.','سُلِّم كمثبّت Adobe مزيّف؛ أُزيل الحشو إلى 32,101,434 بايت. المصدر: ملفات القضية.')},
 {id:'auto',x:40,y:200,w:190,c:'#d98b9a',n:B('AutoIt artifacts','قطع AutoIt'),s:'Armed.scr · A3X',d:B('Interpreter + rebuilt bytecode with injection logic. Source: reconstructed files, static analysis.','مفسّر + شيفرة معاد بناؤها فيها منطق حقن. المصدر: الملفات المعاد بناؤها والتحليل الثابت.')},
 {id:'pcap',x:40,y:360,w:190,c:'#7cc7d9',n:B('PCAP','PCAP'),s:'2,537 pkts · 3 streams',d:B('Post-infection traffic from the infected host. Source: case PCAP.','حركة ما بعد الإصابة من الجهاز المصاب. المصدر: ملف PCAP.')},
 {id:'ip',x:370,y:360,w:190,c:'#7cc7d9',n:B('Suspicious IP','العنوان المشبوه'),s:'104.164.55[.]44:443',d:B('The server in all three sessions. VirusTotal 0/92, which does not mean it is safe.','الخادم في الجلسات الثلاث. نتيجة VirusTotal ‏0/92، وهذا لا يعني أنه آمن.')},
 {id:'cert',x:370,y:200,w:190,c:'#7cc7d9',n:B('TLS certificate','شهادة TLS'),s:'SHA-1 80906717…',d:B('Same self-signed certificate in all three sessions.','الشهادة الموقّعة ذاتيًا نفسها في الجلسات الثلاث.')},
 {id:'vtssl',x:370,y:40,w:190,c:'#eab06e',n:B('VT Historical SSL','VT Historical SSL'),s:'first seen 2025-09-24',d:B('VirusTotal record for the IP with the same thumbprint, a week before the capture.','سجل VirusTotal للعنوان بالبصمة نفسها، قبل الالتقاط بأسبوع.')},
 {id:'pay',x:720,y:360,w:190,c:'#eab06e',n:B('Related payload','الحمولة المرتبطة'),s:'48/72 · 3559947b…',d:B('A file VirusTotal lists as communicating with the IP. It is not the A3X and was not shown on the victim.','ملف يذكره VirusTotal كمتصل بالعنوان. ليس ملف A3X، ولم يظهر على الضحية.')},
 {id:'attr',x:700,y:40,w:280,c:'#f07a7a',n:B('Possible Rhadamanthys attribution','نسبة محتملة إلى Rhadamanthys'),s:B('assessment, not proof','تقدير لا إثبات'),d:B('Reached through the TI chain (certificate → IP → payload label) plus consistent file behaviour; not a direct identification.','جاءت عبر سلسلة الاستخبارات (الشهادة ← العنوان ← تسمية الحمولة) مع سلوك ملفات متوافق؛ وليست تعرّفًا مباشرًا.')}
],
tiedges:[
 ['inst','auto','d',B('drops / rebuilt from','يُسقط / أُعيد بناؤه من')],
 ['pcap','ip','d',B('3 sessions','3 جلسات')],
 ['ip','cert','d',B('presents','يقدّم')],
 ['cert','vtssl','t',B('same SHA-1','نفس SHA-1')],
 ['ip','pay','t',B('communicating file','ملف متصل')],
 ['pay','attr','t',B('labelled rhadamanthys','مصنّف rhadamanthys')],
 ['auto','attr','t',B('behaviour consistent','سلوك متوافق'),.22],
 ['auto','pcap','x',B('no direct link','لا ربط مباشر')]
],
vt:[
 ['Armed.scr','1/69',B('Only Webroot flags it (W32.Autoit): it is a legitimate-looking interpreter.','لم يكشفه إلا Webroot ‏(W32.Autoit): مفسّر يبدو سليمًا.'),'F282'],
 [B('Reconstructed A3X','A3X المعاد بناؤه'),'Item not found',B('Never submitted before; says nothing about safety.','لم يُرفع سابقًا، ولا يدل على السلامة.'),'F283'],
 [B('Original installer (950 MB)','المثبّت الأصلي (950 ميغابايت)'),'Item not found',B('The padded file was not found on VirusTotal.','لم يوجد الملف المحشو في VirusTotal.'),''],
 [B('Installer, padding removed','المثبّت بعد إزالة الحشو'),'41/71',B('Widely detected, but family labels disagree.','مكشوف على نطاق واسع، لكن تسميات العائلة متضاربة.'),'F293'],
 ['104.164.55[.]44','0/92',B('No engine flags the IP; this does not mean it is safe.','لا يصنّفه أي محرك؛ وهذا لا يعني أنه آمن.'),'F294'],
 [B('Related payload','الحمولة المرتبطة'),'48/72',B('Labelled trojan.rhadamanthys/sbescape; not the A3X.','مصنّفة trojan.rhadamanthys/sbescape؛ وليست A3X.'),'F315']
],

mitre:[
 ['T1204.002',B('User Execution: Malicious File','تنفيذ المستخدم: ملف خبيث'),B('Fake installer the user had to unpack (password 9404) and run.','مثبّت مزيّف كان على المستخدم فكّه (كلمة المرور 9404) وتشغيله.'),B('case data','بيانات القضية'),'M','inf'],
 ['T1027.001',B('Obfuscated Files or Information: Binary Padding','تمويه الملفات أو المعلومات: الحشو الثنائي'),B('950,651,898 → 32,101,434 bytes after removing null padding.','950,651,898 ← 32,101,434 بايت بعد إزالة الحشو الصفري.'),B('file analysis','تحليل الملفات'),'H','obs'],
 ['T1036.008',B('Masquerading: Masquerade File Type','التنكّر: تنكّر نوع الملف'),B('.xltm files are a batch script and a CAB; .scr is an AutoIt interpreter.','ملفات ‎.xltm هي سكربت Batch وأرشيف CAB، و‎.scr مفسّر AutoIt.'),B('file headers','ترويسات الملفات'),'H','obs'],
 ['T1518.001',B('Software Discovery: Security Software Discovery','اكتشاف البرامج: اكتشاف البرامج الأمنية'),B('tasklist | findstr for ekrn, AvastUI, SophosHealth and others.','tasklist | findstr بحثًا عن ekrn وAvastUI وSophosHealth وغيرها.'),B('batch script','سكربت Batch'),'H','code'],
 ['T1140',B('Deobfuscate/Decode Files or Information','فك تمويه الملفات أو المعلومات'),B('extrac32 + copy /b rebuild the interpreter and bytecode; HUGHES decodes strings at runtime.','extrac32 وcopy /b يعيدان بناء المفسّر والشيفرة؛ وHUGHES يفك النصوص أثناء التشغيل.'),B('batch + decompiled code','Batch + الكود المفكوك'),'H','code'],
 ['T1059.010',B('Command and Scripting Interpreter: AutoHotKey & AutoIT','مفسّر الأوامر والسكربتات: AutoHotKey وAutoIT'),B('Armed.scr is the AutoIt interpreter; the payload is AutoIt bytecode.','Armed.scr مفسّر AutoIt، والحمولة شيفرة AutoIt.'),B('file analysis','تحليل الملفات'),'H','obs'],
 ['T1027',B('Obfuscated Files or Information','تمويه الملفات أو المعلومات'),B('Random function names, While/Switch flow obfuscation, HUGHES-encoded strings.','أسماء دوال عشوائية، وتمويه المسار بـ While/Switch، ونصوص مرمّزة بـ HUGHES.'),B('decompiled code','الكود المفكوك'),'H','obs'],
 ['T1057',B('Process Discovery','اكتشاف العمليات'),B('CreateToolhelp32Snapshot / Process32FirstW / Process32NextW.','CreateToolhelp32Snapshot / Process32FirstW / Process32NextW.'),B('decompiled code','الكود المفكوك'),'M','code'],
 ['T1134.004',B('Access Token Manipulation: Parent PID Spoofing','التلاعب برموز الوصول: تزييف معرّف العملية الأم'),B('UpdateProcThreadAttribute with 0x20000, only if not admin.','UpdateProcThreadAttribute بالقيمة 0x20000، فقط عند عدم وجود صلاحيات مدير.'),B('decompiled code','الكود المفكوك'),'M','code'],
 ['T1055',B('Process Injection','حقن العمليات'),B('Suspended process + allocate + write + set context + resume. Sub-technique T1055.012 (Process Hollowing) is not asserted.','عملية معلّقة + حجز + كتابة + ضبط السياق + استئناف. لا نؤكد التقنية الفرعية T1055.012 ‏(Process Hollowing).'),B('decompiled code','الكود المفكوك'),'M','code'],
 ['T1573',B('Encrypted Channel','قناة مشفّرة'),B('Three TLS 1.2 sessions to one server with a self-signed certificate; C2 role inferred.','ثلاث جلسات TLS 1.2 إلى خادم واحد بشهادة موقّعة ذاتيًا؛ ودور C2 مستنتج.'),'PCAP','M','inf']
],
mitreNo:B('Not mapped for lack of evidence: exfiltration (e.g. T1041) and ingress tool transfer (T1105). The traffic volumes alone do not support them.','لم تُربط لنقص الأدلة: التسريب (مثل T1041) ونقل الأدوات (T1105)؛ فأحجام الحركة وحدها لا تدعمهما.'),

iocs:[
 ['hash','cb0d93731fcdf83c28b4debe3556c12270196ca4aadc04385ed6959d865a4c76',B('SHA-256 · original installer (950,651,898 B)','SHA-256 · المثبّت الأصلي (950,651,898 بايت)')],
 ['hash','eae2f1b0f822cd81954fb2d6237d0a8dbf8e8b759912561ce1c00862c552d02d',B('SHA-256 · installer after padding removal (32,101,434 B), VT 41/71','SHA-256 · المثبّت بعد إزالة الحشو (32,101,434 بايت)، VT ‏41/71')],
 ['hash','5df7d64dc8f4bf02a6d6955519ca2b8b2fa16c0067d8afe26b2561df21ced981',B('SHA-256 · password-protected 7z archive','SHA-256 · أرشيف 7z المحمي')],
 ['hash','881619a47b62b52305d92640cc4d4845a279c23a5a749413785fc8fcb0fdf7fb',B('SHA-256 · Armed.scr (AutoIt interpreter), VT 1/69','SHA-256 · ‏Armed.scr (مفسّر AutoIt)، VT ‏1/69')],
 ['hash','ef8d1d0fc3ce83d5f8ec9ca74355d5c214004a6c05972051df62e4a4a7bc9be9',B('SHA-256 · reconstructed A3X (929,853 B)','SHA-256 · ملف A3X المعاد بناؤه (929,853 بايت)')],
 ['hash','a95b4400c8919133b02bc763cdfcb8177e5fc2a8ed45a32b3931c7815d24b601',B('SHA-256 · case PCAP (evidence file)','SHA-256 · ملف PCAP للقضية (ملف دليل)')],
 ['net','104.164.55[.]44:443',B('Suspicious server, all 3 TLS sessions','الخادم المشبوه في جلسات TLS الثلاث')],
 ['net','easystatus[.]company',B('Certificate CN of the server','‏CN في شهادة الخادم')],
 ['net','zdescargas[.]org',B('Download site (case data)','موقع التنزيل (بيانات القضية)')],
 ['net','afile2[.]com',B('Download chain (case data)','سلسلة التنزيل (بيانات القضية)')],
 ['net','media.mydrive[.]beauty',B('Download chain (case data)','سلسلة التنزيل (بيانات القضية)')],
 ['net','arch.cloud341[.]click',B('Download chain (case data)','سلسلة التنزيل (بيانات القضية)')],
 ['cert','80906717e4c4eee3543de73ad0b389068268bd1b',B('Certificate SHA-1 (matches VT Historical SSL)','بصمة SHA-1 للشهادة (تطابق VT Historical SSL)')],
 ['cert','44a1dc3d5ce5ed7b4978bf6b8bcabe1c003603b86892c02fefd84653392442cd',B('Certificate SHA-256','بصمة SHA-256 للشهادة')],
 ['cert','3310545f72131b55',B('Certificate serial','الرقم التسلسلي للشهادة')],
 ['file','adobe_premiere_pro_(2025)_full_multilenguaje_[mega].exe',B('Installer name','اسم المثبّت')],
 ['file','Job.xltm',B('Obfuscated batch script in %TEMP%','سكربت Batch مموّه في ‎%TEMP%')],
 ['file','Overcome.xltm',B('CAB container (MSCF)','حاوية CAB ‏(MSCF)')],
 ['file','Armed.scr',B('AutoIt interpreter assembled from 10 parts','مفسّر AutoIt مجمّع من 10 أجزاء')],
 ['file','764467',B('Folder created by the batch script','مجلد ينشئه سكربت Batch')],
 ['hist','3559947bbbe0549e33b555989a6ecb903323bfefaad314f37c700ebb273c1ab4',B('VT payload communicating with the IP, 48/72, labelled rhadamanthys. Not the A3X.','حمولة في VT متصلة بالعنوان، 48/72، مصنّفة rhadamanthys. ليست A3X.')],
 ['hist','AS212477 · RoyaleHosting BV · NL',B('Hosting of the IP (VirusTotal)','استضافة العنوان (VirusTotal)')],
 ['hist','patentandcopyrightlawyer[.]com',B('Old Passive DNS (2021–2023); not shown in this infection','Passive DNS قديم (2021–2023)؛ لم يظهر في هذه الإصابة')],
 ['hist','811sd[.]com',B('Old Passive DNS; not shown in this infection','Passive DNS قديم؛ لم يظهر في هذه الإصابة')],
 ['hist','hexianfeng[.]com',B('Old Passive DNS; not shown in this infection','Passive DNS قديم؛ لم يظهر في هذه الإصابة')],
 ['hist','toxic-solutions[.]com',B('Old Passive DNS; not shown in this infection','Passive DNS قديم؛ لم يظهر في هذه الإصابة')]
],
iocCats:{hash:B('File hashes','بصمات الملفات'),net:B('Network indicators','مؤشرات الشبكة'),cert:B('Certificate fingerprints','بصمات الشهادة'),file:B('File artifacts','قطع الملفات'),hist:B('Historical associations','ارتباطات تاريخية')},

findings:[
 {c:'f1',h:B('Confirmed evidence','أدلة مؤكدة'),i:[B('The installer is padded: 950,651,898 → 32,101,434 bytes.','المثبّت محشو: 950,651,898 ← 32,101,434 بايت.'),B('.xltm files are a batch script and a CAB; Armed.scr is the AutoIt interpreter.','ملفات ‎.xltm سكربت Batch وأرشيف CAB، وArmed.scr مفسّر AutoIt.'),B('The decompiled code contains the injection API sequence.','الكود المفكوك يحتوي تسلسل واجهات الحقن.'),B('Three TLS 1.2 sessions to 104.164.55[.]44:443 with one certificate.','ثلاث جلسات TLS 1.2 إلى ‎104.164.55[.]44:443 بشهادة واحدة.'),B('The certificate SHA-1 matches VirusTotal Historical SSL.','بصمة SHA-1 للشهادة تطابق VirusTotal Historical SSL.')]},
 {c:'f2',h:B('Supported inferences','استنتاجات مدعومة'),i:[B('The fake installer is the probable infection point.','المثبّت المزيّف هو نقطة الإصابة المحتملة.'),B('The code is built for suspended-process PE injection.','الكود مبني لحقن PE في عملية معلّقة.'),B('The server likely acted as command and control.','الخادم على الأرجح عمل كخادم قيادة وتحكم.')]},
 {c:'f3',h:B('Unverified associations','ارتباطات غير متحقق منها'),i:[B('Rhadamanthys label via a VT payload communicating with the IP.','تسمية Rhadamanthys عبر حمولة في VT متصلة بالعنوان.'),B('Lumma and DarkGate labels on the processed installer.','تسميات Lumma وDarkGate على المثبّت المعالَج.'),B('16 old Passive DNS names for the IP.','16 اسمًا قديمًا في Passive DNS للعنوان.'),B('Sandbox tags (long-sleeps, calls-wmi…) from an external report.','وسوم بيئة الاختبار (long-sleeps وcalls-wmi…) من تقرير خارجي.')]},
 {c:'f4',h:B('Limitations','حدود التحقيق'),i:[B('No direct link between the AutoIt code and the three sessions; the IP and domain are not in the decoded strings.','لا ربط مباشر بين كود AutoIt والجلسات الثلاث؛ العنوان والنطاق غير موجودين في النصوص المفكوكة.'),B('TLS content is unknown.','محتوى TLS مجهول.'),B('No sufficient evidence of specific data theft.','لا دليل كافٍ على سرقة بيانات محددة.'),B('Static analysis only; no evidence every extracted behaviour succeeded.','تحليل ثابت فقط؛ لا دليل على نجاح كل سلوك مستخرج.'),B('Not all device logs were available, so the timeline cannot rebuild every stage.','لم تتوفر كل سجلات الجهاز، فلا يمكن للخط الزمني إعادة بناء كل مرحلة.'),B('Stream 0 start time: the report gives 12:08:52, but the screenshots place it near the first packet; to be confirmed against the original PCAP.','وقت بداية الجلسة 0: يذكر التقرير 12:08:52، لكن اللقطات تضعها قرب أول حزمة؛ يُؤكَّد بعد مراجعة PCAP الأصلي.'),B('The attribution rests on a set of evidence and associations, not proof.','النسبة قائمة على مجموعة أدلة وارتباطات، لا على إثبات.')]}
],
recs:[B('Download software only from official sources; avoid untrusted sites and links.','نزّل البرامج من مصادرها الرسمية فقط، وتجنّب المواقع والروابط غير الموثوقة.'),B('Scan files before running them (antivirus, VirusTotal).','افحص الملفات قبل تشغيلها (مضاد الفيروسات، VirusTotal).'),B('Verify SHA-256 against the publisher’s official value.','تحقّق من SHA-256 مقابل القيمة الرسمية من الناشر.'),B('Be careful with compressed files, especially password-protected ones.','احذر الملفات المضغوطة، خاصة المحمية بكلمة مرور.'),B('Keep the operating system and antivirus up to date.','حدّث نظام التشغيل ومضاد الفيروسات باستمرار.'),B('Apply least privilege: avoid working as Administrator.','طبّق مبدأ أقل الصلاحيات وتجنّب العمل بحساب مدير.'),B('Monitor unusual connections, IPs and domains.','راقب الاتصالات والعناوين والنطاقات غير المعتادة.'),B('Train users to recognise fake download links and social engineering.','درّب المستخدمين على تمييز روابط التنزيل المزيّفة والهندسة الاجتماعية.'),B('Analyse suspicious files in an isolated sandbox VM.','حلّل الملفات المشبوهة في بيئة افتراضية معزولة.'),B('Overall: layered security that combines static and dynamic analysis with network monitoring.','إجمالًا: أمن متعدد الطبقات يجمع التحليل الثابت والديناميكي مع مراقبة الشبكة.')],
skills:['Network Traffic Analysis','PCAP Analysis','TCP Stream Analysis','TLS Certificate Analysis','Static Malware Analysis','Reverse Engineering','AutoIt Analysis','Windows API Analysis','Threat Intelligence Correlation','IOC Extraction','Digital Evidence Analysis'],
tools:[['Wireshark',B('PCAP review','مراجعة PCAP')],['TShark',B('TCP ranges, counters','نطاقات TCP والعدّادات')],['Python',B('HUGHES decoding, byte counting','فك HUGHES وعدّ البايتات')],['Binary Refinery (a3xs)',B('AutoIt decompiling','فك شيفرة AutoIt')],['VirusTotal',B('reputation & relations','السمعة والعلاقات')],['7-Zip',B('archive','الأرشيف')],['xxd',B('file headers','ترويسات الملفات')],['file / stat / sha256sum',B('type, size, hashes','النوع والحجم والبصمات')],['grep / sed / nl',B('code search','البحث في الكود')]]
};
})();
