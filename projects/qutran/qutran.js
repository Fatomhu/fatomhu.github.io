/* QUTRAN page: data from the project report (OTS-01, 3 Dec 2026) and an illustrative in-browser simulation.
   Nothing here talks to the original system. Values, times and case numbers produced by the simulation are generated. */
(function(){
'use strict';
const $=s=>document.querySelector(s);
const X=(en,ar)=>({en,ar});
const ar=()=>window.LANG==='ar';
const L=x=>x==null?'':(typeof x==='string'?x:(ar()?x.ar:x.en));
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

/* ---------------- SHA-256 (pure JS, so hashing also works on file://) ---------------- */
function sha256(str){
  const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  const bytes=new TextEncoder().encode(str);const l=bytes.length;const n=((l+9+63)>>6)<<6;const m=new Uint8Array(n);m.set(bytes);m[l]=0x80;
  const dv=new DataView(m.buffer);dv.setUint32(n-4,(l*8)>>>0);dv.setUint32(n-8,Math.floor(l/0x20000000));
  let h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];const w=new Uint32Array(64);
  const r=(x,y)=>(x>>>y)|(x<<(32-y));
  for(let o=0;o<n;o+=64){for(let i=0;i<16;i++)w[i]=dv.getUint32(o+i*4);
    for(let i=16;i<64;i++){const s0=r(w[i-15],7)^r(w[i-15],18)^(w[i-15]>>>3),s1=r(w[i-2],17)^r(w[i-2],19)^(w[i-2]>>>10);w[i]=(w[i-16]+s0+w[i-7]+s1)>>>0}
    let [a,b,c,d,e,f,g,hh]=h;
    for(let i=0;i<64;i++){const S1=r(e,6)^r(e,11)^r(e,25),ch=(e&f)^(~e&g),t1=(hh+S1+ch+K[i]+w[i])>>>0,S0=r(a,2)^r(a,13)^r(a,22),mj=(a&b)^(a&c)^(b&c),t2=(S0+mj)>>>0;hh=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0}
    h=[h[0]+a,h[1]+b,h[2]+c,h[3]+d,h[4]+e,h[5]+f,h[6]+g,h[7]+hh].map(x=>x>>>0)}
  return h.map(x=>x.toString(16).padStart(8,'0')).join('');
}

/* ================= DATA FROM THE REPORT ================= */
const PILLARS=[
 [X('Real hybrid','هجين حقيقي'),X('A real ultrasonic sensor beside the PLC cabinet is matched with its copy in the simulation, sample by sample, using the same sample_id.','حساس فوق صوتي حقيقي بجانب خزانة الـ PLC يُطابَق مع نسخته في المحاكاة عينةً بعينة بنفس sample_id.')],
 [X('Truth kept apart from what is reported','فصل الحقيقة عن المبلَّغ عنه'),X('Ground-truth values are never published, so the system detects attacks through physical logic, not by knowing the answer.','القيم الحقيقية (Ground Truth) لا تُنشر أبدًا، فيكشف النظام الهجمات بالمنطق الفيزيائي لا بمعرفة الجواب.')],
 [X('Tells faults from attacks','يفرّق بين العطل والهجوم'),X('Five classifications: physical fault, cyber suspicion, communication, security event, operational.','خمسة تصنيفات: عطل فيزيائي، اشتباه سيبراني، اتصال، حدث أمني، تشغيلي.')],
 [X('Investigator agent','وكيل محقق'),X('Watches every 5 seconds, scores severity 0–100, remembers cases, and maps them to MITRE ATT&CK for ICS and IEC 62443.','يراقب كل 5 ثوانٍ، ويحسب الخطورة من 0 إلى 100، ويتذكر الحالات، ويربطها بـ MITRE ATT&CK for ICS وIEC 62443.')],
 [X('Sealed evidence','أدلة مختومة'),X('An evidence package per incident with a SHA-256 fingerprint, and an event log kept as a hash chain.','حزمة أدلة لكل حادثة ببصمة SHA-256، وسجل أحداث بسلسلة تجزئة (Hash Chain).')],
 [X('Staged alerting','تنبيه متدرج'),X('Telegram first, then a ThingsBoard alarm, then a full report in Arabic and English.','تيليجرام فورًا، ثم إنذار في ThingsBoard، ثم تقرير كامل بالعربية والإنجليزية.')]
];
const SENS=[
 ['PLC-PROX-01',X('Ultrasonic sensor (real HC-SR04)','حساس فوق صوتي (HC-SR04 حقيقي)'),X('Beside the PLC cabinet','بجانب خزانة الـ PLC'),'cm',X('Physical security for the control room; in a real plant, a door, motion or card-reader sensor plays this role.','أمن مادي لغرفة التحكم؛ يقابله في المصانع حساس باب أو حركة أو قارئ بطاقات.'),'tag-PROX'],
 ['PLC-PROX-01',X('Virtual twin of the sensor','التوأم الرقمي للحساس'),X('Webots','Webots'),'cm',X('Mirrors every reading with the same number to verify data integrity.','يعكس كل قراءة بنفس الرقم للتحقق من سلامة البيانات.'),'tag-PROX'],
 ['LT-001/002/003',X('Tank level','مستوى الخزان'),X('TK-001 source · TK-002 destination · TK-003 reserve','TK-001 مصدر · TK-002 وجهة · TK-003 احتياط'),'%',X('Inventory; prevents overfill (HH) and running the pump dry (LL).','المخزون، ومنع الفيضان (HH)، ومنع تشغيل المضخة على فراغ (LL).'),'tag-LT-002'],
 ['PT-001',X('Suction pressure','ضغط السحب'),X('Pump inlet','مدخل المضخة'),'bar',X('Strainer blockage and cavitation.','انسداد المصفاة والتجويف (Cavitation).'),'tag-PT-001'],
 ['PT-003',X('Discharge pressure','ضغط الطرد'),X('Pump outlet','مخرج المضخة'),'bar',X('Blockage and over-pressure on the pipeline.','الانسداد والضغط الزائد على الأنابيب.'),'tag-PT-003'],
 ['PT-002',X('Destination pressure','ضغط الوجهة'),X('TK-002 line','خط TK-002'),'bar',X('A valve closed by mistake (deadhead).','صمام مغلق بالخطأ (Deadhead).'),'tag-PT-002'],
 ['FT-001/002',X('Flow meters','عدادا التدفق'),X('Same line','نفس الخط'),'m³/h',X('Custody-transfer quantities, and leak detection through mass balance.','قياس الكميات المسلّمة (Custody Transfer) وكشف التسرب بميزان الكتلة.'),'tag-FT-001'],
 ['TT-001',X('Oil temperature','حرارة النفط'),X('Main line','الخط الرئيسي'),'°C',X('Viscosity and metering volume correction.','اللزوجة وتصحيح حجم القياس.'),'tag-TT-001'],
 ['TT-002/003',X('Bearing temperature','حرارة المحامل'),X('P-001 and P-002','P-001 وP-002'),'°C',X('Early warning before a bearing burns out.','إنذار مبكر قبل احتراق المحمل.'),'tag-TT-002'],
 ['VT-001/002',X('Vibration','الاهتزاز'),X('P-001 and P-002','P-001 وP-002'),'mm/s',X('Predictive maintenance: imbalance and misalignment.','الصيانة التنبؤية: عدم الاتزان وسوء المحاذاة.'),'tag-VT-001'],
 ['CS-001 / ST-001',X('Motor current and speed','تيار وسرعة المحرك'),X('Main pump','المضخة الرئيسية'),'A / rpm',X('Overload, and confirming the pump is really running.','الحمل الزائد، والتأكد أن المضخة تعمل فعلًا.'),'tag-CS-001'],
 ['GT-001',X('Gas detector','كاشف الغاز'),X('Pump area','منطقة المضخات'),'ppm',X('Hydrocarbon vapour before ignition; triggers the emergency shutdown.','أبخرة الهيدروكربون قبل الاشتعال؛ يطلق الإيقاف الطارئ.'),'tag-GT-001'],
 ['LS-001',X('Leak switch','مفتاح التسرب'),X('Containment basin','حوض الاحتواء'),X('yes/no','نعم/لا'),X('Oil spilled on the ground.','تسرب النفط على الأرض.'),'tag-LS-001'],
 ['XV-001/002',X('Valve position','موضع الصمام'),X('Transfer lines','خطوط النقل'),'%',X('Confirms the valve executed the command (discrepancy).','التأكد أن الصمام نفّذ الأمر (Discrepancy).'),'tag-XV-001'],
 ['P-001/002 · ESD-001',X('Pumps and emergency shutdown','المضخات والإيقاف الطارئ'),X('Pump station','محطة الضخ'),'—',X('State of the main and standby pumps, and shutting the whole station down when there is danger.','حالة المضخة الأساسية والاحتياطية، وإيقاف المحطة كلها عند الخطر.'),'pump1'],
 ['UPS · Mains · Fire',X('Power and fire','الطاقة والإطفاء'),X('Station','المحطة'),X('state / %','حالة / %'),X('Keeps control and communication alive during a power cut.','استمرار التحكم والاتصال عند انقطاع الكهرباء.'),'util']
];
const CLS=[
 ['SUSPECTED_CYBER','b-cyber',X('A sensor contradicts the physics or the other sensors, or a command comes from an unexpected source.','حساس يناقض الفيزياء أو بقية الحساسات، أو أمر من مصدر غريب.'),X('Tank level stays flat while oil flows in (CY10).','مستوى خزان ثابت والنفط يدخله (CY10).')],
 ['SECURITY_EVENT','b-sec',X('A physical or procedural security event.','حدث أمني فيزيائي أو إجرائي.'),X('Approach to the PLC cabinet at 03:00 with no permit.','اقتراب من خزانة الـ PLC الساعة 3 بدون تصريح.')],
 ['COMMUNICATION','b-comm',X('A loss or delay of data; it cannot be concluded that it is an attack.','انقطاع أو تأخير؛ لا يمكن الجزم بأنه هجوم.'),X('Messages delayed by 10 seconds (CY05).','رسائل متأخرة 10 ثوانٍ (CY05).')],
 ['FAULT_PHYSICAL','b-fault',X('The sensors agree and the physics holds together.','الحساسات متفقة والفيزياء مترابطة.'),X('A real rise in tank level (PF09).','ارتفاع حقيقي لمستوى الخزان (PF09).')],
 ['OPERATIONAL','b-op',X('Expected, authorised activity.','نشاط متوقع ومصرّح.'),X('An approach at 14:00 within PTW-2026-002.','اقتراب الساعة 14:00 ضمن PTW-2026-002.')]
];
const RULES=[
 ['R01',X('Message integrity (corrupt or incomplete JSON)','سلامة الرسالة (JSON تالف أو ناقص)')],
 ['R02',X('Continuity and timing: gaps, delay, ordering','الاستمرارية والتوقيت: فجوات، تأخير، ترتيب')],
 ['R03',X('Data quality, and state contradicting value','جودة البيانات، وتناقض الحالة مع القيمة')],
 ['R04',X('Frozen values (no noise)','القيم المجمدة (بلا ضوضاء)')],
 ['R05',X('Physically impossible rate of change','معدل تغير مستحيل فيزيائيًا')],
 ['R06',X('Dynamic baseline per operating mode','خط أساس ديناميكي حسب وضع التشغيل')],
 ['R07',X('Mass balance: level vs flow','ميزان الكتلة: المستوى مقابل التدفق')],
 ['R08',X('Hydraulic consistency: pump curve','الاتساق الهيدروليكي: منحنى المضخة')],
 ['R09',X('Flow meters, pump and valve agree','تطابق عدادي التدفق والمضخة والصمام')],
 ['R10',X('Replay','إعادة البث (Replay)')],
 ['R11',X('Operating-state logic (pump running during ESD)','منطق حالة التشغيل (مضخة تعمل أثناء ESD)')],
 ['R12',X('Commands from unauthorised sources','الأوامر من مصادر غير مصرّحة')],
 ['R13',X('Physical indicators: leak, gas, power, vibration','المؤشرات الفيزيائية: تسرب، غاز، طاقة، اهتزاز')],
 ['R14',X('PLC alarms vs transmitted data','إنذارات الـ PLC مقابل البيانات المرسلة')],
 ['R15',X('Real sensor vs Webots mirror, plus access','الحساس الحقيقي مقابل مرآة Webots + الدخول')]
];
const NR=[
 ['0',X('Settings','الإعدادات'),X('Central settings in one node: limits, maintenance windows, ThingsBoard device names.','إعدادات مركزية في عقدة واحدة: الحدود، نوافذ الصيانة، أسماء أجهزة ThingsBoard.')],
 ['1',X('Intake','الاستقبال'),X('Receive timestamp and SHA-256 of the original message; JSON parsing and topic classification; structure check; sequence, duplicate, order and delay tracking; station-silence detection.','ختم وقت الاستلام وSHA-256 للرسالة الأصلية؛ تحليل JSON وتصنيف الموضوع؛ التحقق من البنية؛ تتبع التسلسل والتكرار والترتيب والتأخير؛ كشف صمت المحطة.')],
 ['2',X('Processing','المعالجة'),X('Normalising the 25 station sensors and the operating context; distribution into 12 sensor groups; sensor metadata (units and limits).','توحيد حساسات المحطة الـ25 وسياق التشغيل؛ توزيع على 12 مجموعة حساسات؛ بيانات الحساسات (الوحدات والحدود).')],
 ['3',X('Process monitoring','مراقبة العملية'),X('Protections, alarms and emergency shutdown; main and standby pumps; transfer route and valves; station state and operating sequence; tank fill or empty forecast.','الحمايات والإنذارات والإيقاف الطارئ؛ المضخة الأساسية والاحتياطية؛ مسار النقل والصمامات؛ حالة المحطة وتسلسل التشغيل؛ توقع امتلاء الخزان أو فراغه.')],
 ['4',X('Detection','الكشف'),X('Rules R03–R14; alert gate (persistence, clearing, cool-down, de-duplication); classifier: physical fault or cyber, with an anomaly score.','القواعد R03–R14؛ بوابة التنبيه (استمرار، تخلّف، تبريد، منع تكرار)؛ المصنّف: عطل فيزيائي أم سيبراني مع درجة الشذوذ.')],
 ['5',X('Evidence and incidents','الأدلة والحوادث'),X('Evidence-chain writer (hash chain); original-message log; linking alerts into incidents with a timeline; closing quiet incidents; chain verification; recovery after restart.','كاتب سلسلة الأدلة (hash chain)؛ سجل الرسالة الأصلية؛ ربط التنبيهات في حوادث مع تايم لاين؛ إغلاق الحوادث الهادئة؛ التحقق من السلسلة؛ الاستعادة بعد إعادة التشغيل.')],
 ['6',X('ThingsBoard','ThingsBoard'),X('Gateway encoding for four devices; connection tracking and resending; process, security and health data.','ترميز Gateway لأربعة أجهزة؛ تتبع الاتصال وإعادة الإرسال؛ بيانات العملية والأمن والصحة.')],
 ['7',X('Alerts','التنبيهات'),X('Alert formatting (INFO to CRITICAL); notification policy.','تنسيق التنبيه (من INFO إلى CRITICAL)؛ سياسة الإشعارات.')],
 ['8',X('Read API','واجهة القراءة'),X('GET-only interface behind a token: alerts, incidents and each incident’s timeline, evidence, sensors, context for the agent.','واجهة GET فقط بتوكن: التنبيهات، الحوادث وتايم لاين كل حادثة، الأدلة، الحساسات، السياق للوكيل.')],
 ['9',X('Health','الصحة'),X('Error tracker for all groups; health aggregator every 5 seconds; broker connection status.','متتبع الأخطاء لكل الأقسام؛ مجمّع الصحة كل 5 ثوانٍ؛ حالة الاتصال بالوسيط.')],
 ['10',X('Real sensor','الحساس الحقيقي'),X('R15 matching engine: real vs Webots by the same sample_id, plus access to the PLC cabinet.','محرك المطابقة R15: الحقيقي مقابل Webots بنفس sample_id + الدخول لخزانة الـ PLC.')]
];
const FAULTS=[
 ['PF01',X('Oil leak inside the containment basin','تسرب نفط داخل حوض الاحتواء')],['PF02',X('High pressure (valve closed by mistake)','ضغط مرتفع (صمام مغلق بالخطأ)')],['PF03',X('Low pressure (clogged strainer)','ضغط منخفض (مصفاة مسدودة)')],['PF04',X('Pump bearing overheating','سخونة محمل المضخة')],['PF05',X('High vibration','اهتزاز عالٍ')],['PF06',X('Partial pipe blockage','انسداد جزئي في الأنبوب')],['PF07',X('Main pump failure','عطل المضخة الرئيسية')],['PF08',X('Standby pump failure','عطل المضخة الاحتياطية')],['PF09',X('Tank level rise','ارتفاع مستوى الخزان')],['PF10',X('Tank level drop','انخفاض مستوى الخزان')],['PF11',X('Stuck valve','صمام عالق')],['PF12',X('Gas leak from the pump seal','تسرب غاز من سدادة المضخة')],['PF13',X('Power cut (the UPS keeps control alive)','انقطاع الكهرباء (UPS يبقي التحكم)')]
];
const ATTACKS=[
 ['CY01',X('Sensor spoofing','تزييف الحساس'),X('LT-001 reported fixed at 30% while the real value is about 70%','LT-001 المرسل ثابت عند 30% والحقيقي قرابة 70%'),X('Impossible jump (R05) and mass balance (R07)','قفزة مستحيلة (R05) وميزان الكتلة (R07)'),'T0856','W'],
 ['CY02',X('False data injection','حقن بيانات كاذبة'),X('Bias on PT-003 at −0.6 bar/min down to −3','انحياز على PT-003 بمعدل −0.6 bar/دقيقة حتى −3'),X('Does not match the pump curve (R08)','لا يطابق منحنى المضخة (R08)'),'T0856','W'],
 ['CY03',X('Frozen reading','تجميد القراءة'),X('FT-001 frozen with quality GOOD','FT-001 مجمد والجودة GOOD'),X('No noise while the pump runs (R04)','لا ضوضاء والمضخة تعمل (R04)'),'T0832','W'],
 ['CY04',X('Sensor disconnection','قطع اتصال حساس'),X('TT-002 with no value and quality BAD','TT-002 بلا قيمة والجودة BAD'),X('Missing value (R03)','قيمة مفقودة (R03)'),'T0815','W'],
 ['CY05',X('Data delay','تأخير البيانات'),X('Messages held for 10 seconds','حبس الرسائل 10 ثوانٍ'),X('Silence, then late messages (R02)','صمت ثم رسائل متأخرة (R02)'),'T0804','W'],
 ['CY06',X('Data drop','إسقاط البيانات'),X('40% of messages dropped','إسقاط 40% من الرسائل'),X('Gaps in the sequence (R02)','فجوات في التسلسل (R02)'),'T0804','W'],
 ['CY07',X('Replay','إعادة البث (Replay)'),X('The last 60 seconds replayed in a loop','إعادة آخر 60 ثانية في حلقة'),X('Values repeat exactly (R10)','القيم تتكرر حرفيًا (R10)'),'T0856','W'],
 ['CY08',X('Contradictory readings','قراءات متناقضة'),X('FT-002 = FT-001 × 0.62 with no leak','FT-002 = FT-001 × 0.62 بدون تسرب'),X('The two flow meters disagree (R09)','عدادا تدفق لا يتطابقان (R09)'),'T0856','W'],
 ['CY09',X('Unauthorised command','أمر غير مصرّح'),X('Stop P-001, then close XV-001, from an unauthorised source address','إيقاف P-001 ثم إغلاق XV-001 من عنوان مصدر غير مصرّح'),X('Immediate; remote control is disabled (R12)','فوري؛ التحكم عن بعد معطّل (R12)'),'T0855','W'],
 ['CY10',X('Hiding the tank level','إخفاء مستوى الخزان'),X('The PLC itself sees LT-002 frozen, so the HH protection never acts and the tank overflows','الـ PLC نفسه يرى LT-002 مجمدًا، فلا تعمل حماية HH ويفيض الخزان'),X('Frozen while oil enters (R04 + R07)','مجمد والنفط يدخل (R04 + R07)'),'T0832 / T0880','W'],
 ['11',X('Unauthorised access','دخول غير مصرّح'),X('03:00 (key N) and a hand brought closer than 5 cm','الساعة 03:00 (المفتاح N) وتقريب اليد لأقل من 5 سم'),X('No active permit at this time','لا تصريح نشط في هذا الوقت'),'T0847 / T0864','A'],
 ['12',X('Man in the middle','رجل في المنتصف'),X('A script republishes every reading with the same sample_id and a distance of 150 cm','سكربت يعيد نشر كل قراءة بنفس sample_id ومسافة 150 سم'),X('One number with two values (difference > 0.5 cm)','نفس الرقم بقيمتين (فرق > 0.5 سم)'),'T0856 / T0832','A'],
 ['13',X('Fake message injection','حقن رسالة مزيفة'),X('Webots topic with an invented number via mosquitto_pub','موضوع Webots برقم مخترع عبر mosquitto_pub'),X('No real reading with that number within 3 seconds','لا قراءة حقيقية بهذا الرقم خلال 3 ثوانٍ'),'T0856','A'],
 ['14',X('Disabling the sensor','تعطيل الحساس'),X('Unplugging the cable or stopping the bridge','فصل الكيبل أو إيقاف الجسر'),X('LWT message and no readings for > 5 seconds','رسالة LWT وغياب القراءات > 5 ثوانٍ'),'T0815','A']
];
const CAPS=[
 [X('Self-monitoring','المراقبة الذاتية'),X('Reads ThingsBoard every 5 seconds and opens a case when any event starts, once per event.','يقرأ ThingsBoard كل 5 ثوانٍ ويفتح حالة عند بداية أي حدث، مرة واحدة لكل حدث.')],
 [X('Spoofing detection','كشف التزييف'),X('10 automatic checks: real vs virtual match, injected, duplicated and modified messages, sequence gaps, delay, mirror completeness, availability, physical plausibility, authorisation.','10 فحوصات آلية: تطابق الحقيقي والافتراضي، رسائل محقونة ومكررة ومعدّلة، فجوات التسلسل، التأخير، اكتمال المرآة، التوفر، المعقولية الفيزيائية، التصريح.')],
 [X('Analysis','التحليل'),X('Weighs 5 hypotheses (fault, spoofing, communication, authorised work, real access), each with high / medium / low confidence and its evidence.','يوازن 5 فرضيات (عطل، تزييف، اتصال، عمل مصرّح، دخول حقيقي)، ولكل واحدة ثقة عالية أو متوسطة أو منخفضة مع الدليل.')],
 [X('Severity score','درجة الخطورة'),X('0–100 from declared factors.','من 0 إلى 100 من عوامل معلنة.')],
 [X('Memory','الذاكرة'),X('Updates the ots-case-history skill after every report (last 40 cases), so it notices repetition.','يحدّث مهارة ots-case-history بعد كل تقرير (آخر 40 حالة) فيكتشف التكرار.')],
 [X('Standards','المعايير'),X('MITRE ATT&CK for ICS, ISA/IEC 62443, NIST SP 800-82, API 1164.','MITRE ATT&CK for ICS، وISA/IEC 62443، وNIST SP 800-82، وAPI 1164.')],
 [X('Automatic report','التقرير التلقائي'),X('A 14-section forensic report per incident, in Arabic and English, saveable as PDF.','تقرير جنائي من 14 قسمًا لكل حادثة، بالعربية والإنجليزية، قابل للحفظ PDF.')],
 [X('Safe actions only','إجراءات آمنة'),X('An alarm in ThingsBoard, Telegram messages, steps for the operator. No commands to the plant.','إنذار في ThingsBoard، ورسائل تيليجرام، وخطوات للمشغّل. لا أوامر للمصنع.')]
];
const SKILLS=[
 [X('Plant knowledge and access','معرفة المحطة والدخول'),[[1,'ots-plant-knowledge',X('The station: tanks, pumps, valves and PLC logic','المحطة: الخزانات والمضخات والصمامات ومنطق الـ PLC')],[4,'ots-access-control',X('Maintenance permits and access rules','تصاريح الصيانة وقواعد الدخول')]]],
 [X('Detecting attacks and tampering','كشف الهجمات والعبث'),[[2,'ots-attack-signatures',X('Signatures of 13 faults and 10 attacks','بصمات 13 عطلًا و10 هجمات')],[9,'Data-spoofing detection',X('Detecting spoofed sensor data','كشف تزييف بيانات الحساسات')],[10,'Tampering detection',X('Detecting tampering with devices and data','كشف العبث بالأجهزة والبيانات')],[11,'Alarm-suppression detection',X('Detecting hidden or silenced alarms','كشف إخفاء الإنذارات أو كتمها')],[13,'PLC integrity checks',X('Checking the PLC and its program','فحص سلامة الـ PLC وبرنامجه')],[14,'Setpoint auditing',X('Auditing setpoint changes','تدقيق تغييرات نقاط الضبط')],[15,'Sensor-health checks',X('Checking sensor health','فحص صحة الحساسات')]]],
 [X('Forensic investigation','التحقيق الجنائي'),[[5,'ots-forensic-reporting',X('Writing the forensic report and chain of custody','كتابة التقرير الجنائي وسلسلة الحفظ')],[12,'Insider-vs-remote analysis',X('Telling an insider attack from a remote one','التفريق بين هجوم داخلي وهجوم عن بعد')],[17,'Evidence-chain verification',X('Verifying the evidence chain','التحقق من سلسلة الأدلة')],[18,'Unified timelines',X('One timeline built from all sources','تايم لاين موحد من كل المصادر')]]],
 [X('Risk and standards','الخطورة والمعايير'),[[7,'ots-risk-scoring',X('Severity score 0–100','حساب درجة الخطورة 0–100')],[6,'ots-ot-security-standards',X('IEC 62443 · NIST 800-82 · API 1164','IEC 62443 · NIST 800-82 · API 1164')],[16,'MITRE ATT&CK for ICS mapping',X('Mapping incidents to MITRE techniques','ربط الحوادث بتقنيات MITRE')]]],
 [X('Memory and response','الذاكرة والاستجابة'),[[8,'ots-case-history',X('Memory of the last 40 cases (automatic)','ذاكرة آخر 40 حالة (تلقائية)')],[3,'ots-incident-playbooks',X('Response steps for each incident','خطوات الاستجابة لكل حادثة')],[19,'Arabic operator alerts',X('Arabic alerts for the operator','تنبيهات عربية للمشغّل')],[20,'OT response policy',X('Response policy for control systems','سياسة الاستجابة في أنظمة التحكم')]]],
 [X('Protecting the agent itself','حماية الوكيل نفسه'),[[21,'Prompt-injection guarding',X('Protecting the agent against instruction manipulation','حماية الوكيل من التلاعب بالتعليمات')]]]
];
const ALERTS=[
 [X('Initial alert','تنبيه أولي'),X('Within 5 seconds','خلال 5 ثوانٍ'),X('Telegram bot','بوت تيليجرام'),X('Case number, severity, type, and immediate steps for the operator','رقم الحالة، والخطورة، والنوع، وخطوات فورية للمشغّل')],
 [X('Alarm','الإنذار'),X('Immediately','فورًا'),'ThingsBoard',X('An alarm on the related device (MINOR / MAJOR / CRITICAL) awaiting acknowledgement','إنذار على الجهاز المرتبط (MINOR / MAJOR / CRITICAL) بانتظار الإقرار')],
 [X('Report','التقرير'),X('After 3–5 minutes','بعد 3–5 دقائق'),X('Telegram + QUTRAN site','تيليجرام + موقع قطران'),X('Severity out of 100, data verdict, Arabic summary, and links to the Arabic and English report','الخطورة من 100، وحكم البيانات، والملخص بالعربية، ورابط التقرير بالعربية والإنجليزية')]
];
const WEB=[
 ['Dashboard',X('Security and safety state, anomaly score, last alert, and the Agent watch panel with each case’s steps and the Hermes analysis','الحالة الأمنية والسلامة، ودرجة الشذوذ، وآخر تنبيه، ولوحة Agent watch للحالات مع خطواتها وتحليل Hermes')],
 ['Plant sensors',X('All station sensors, grouped, with quality and status','كل حساسات المحطة مجمّعة مع الجودة والحالة')],
 ['Real vs virtual',X('Both distances, match status, site time and permit, counters, matching latency, and a chart of the last 5 minutes','المسافتان، وحالة التطابق، ووقت الموقع والتصريح، والعدادات، وزمن المطابقة، ورسم آخر 5 دقائق')],
 ['Incident timeline',X('Alerts and incidents in order, with time, severity and classification','التسلسل الزمني للتنبيهات والحوادث بالوقت والخطورة والتصنيف')],
 ['Investigation reports',X('All agent reports: severity, verdict, summary, fingerprint, and links to Arabic, English and evidence','كل تقارير الوكيل: الخطورة، والحكم، والملخص، والبصمة، وروابط العربي والإنجليزي والأدلة')],
 ['Investigator',X('A chat with the agent over the current evidence, and a button for a manual report on the current state','محادثة مع الوكيل على الأدلة الحالية، وزر لتقرير يدوي عن الوضع الحالي')]
];
const REPSECS=X('Executive summary · risk assessment · case details · real vs Webots chart · spoofing checks · timeline (every event with its time and source) · patterns · hypotheses · MITRE · standards · recommendations · limits of the evidence · chain of custody · signature.','الملخص التنفيذي · تقييم المخاطر · تفاصيل الحالة · رسم الحقيقي مقابل Webots · فحوصات التزييف · التايم لاين (كل حدث بوقته ومصدره) · الأنماط · الفرضيات · MITRE · المعايير · التوصيات · حدود الأدلة · سلسلة الحفظ · التوقيع.');
const VERDICTS=[['GENUINE',X('real data','بيانات حقيقية')],['COMPROMISED',X('suspected spoofing','تزييف مشتبه')],['FAULT',X('a real fault','عطل حقيقي')],['SUSPECT',X('an attack disguised as a fault','هجوم متنكر كعطل')],['INCONCLUSIVE',X('not enough data','بيانات غير كافية')]];
const EVPARTS=[
 ['case',X('Case type, title and details, the steps, and the actions taken','نوع الحالة وعنوانها وتفاصيلها والخطوات والإجراءات المنفذة')],
 ['window',X('Start and end of the evidence window, and the moment of the incident','بداية ونهاية نافذة الأدلة ولحظة الحادثة')],
 ['history',X('Every reading as [time, value] from ThingsBoard','كل قراءة بالشكل [وقت، قيمة] من ThingsBoard')],
 ['first_agent_analysis',X('The first analysis Hermes wrote when the case opened','أول تحليل كتبه Hermes لحظة فتح الحالة')],
 ['collected_at · collector · sources',X('When it was collected, by whom, and from where (chain of custody)','متى جُمعت ومن جمعها ومن أين (سلسلة الحفظ)')]
];
const RESULTS=[
 ['24/24',X('fault and attack scenarios detected','سيناريو عطل وهجوم كُشف'),X('The report does not list which 24 scenarios were included; it describes 13 faults and 14 attacks.','لا يحدد التقرير أي 24 سيناريو شملها الاختبار، ويصف 13 عطلًا و14 هجومًا.')],
 ['0',X('false cyber alarms in normal operation','إنذار سيبراني كاذب في التشغيل الطبيعي'),X('Duration and conditions of the normal-operation run are to be added from the test files.','تُضاف مدة التشغيل الطبيعي وظروفه من ملفات الاختبارات.')],
 ['32/32',X('edge-case tests of the matching','اختبار حالات حدّية للمطابقة'),X('Applies to the real-vs-mirror matching (R15); test details to be added.','يخص مطابقة الحقيقي بالمرآة (R15)، وتُضاف تفاصيل الاختبارات لاحقًا.')],
 ['17/17',X('integration tests of the real sensor','اختبار تكامل الحساس الحقيقي'),X('Applies to the Arduino sensor integration; test details to be added.','يخص تكامل حساس الأردوينو، وتُضاف تفاصيل الاختبارات لاحقًا.')]
];
const BFLINE=[
 [X('About 03:15','قرابة 03:15'),X('The gauge stuck at 12,188 mm (96.4%), while filling continued at about 550 m³/h.','علق المقياس على 12,188 مم (96.4%)، واستمرت التعبئة بمعدل قرابة 550 م³/ساعة.')],
 [X('03:29, then 03:34','03:29 ثم 03:34'),X('The level passed the high and then the high-high limit, and nothing sounded.','تجاوز المستوى حد الإنذار العالي ثم العالي جدًا، ولم يرن شيء.')],
 [X('—','—'),X('The independent high-level switch (IHLS) did not work, because the padlock that holds its test lever had not been fitted.','مفتاح المستوى المستقل (IHLS) لم يعمل، لأن القفل الذي يثبّت ذراع الاختبار لم يُركّب.')],
 ['05:20',X('The tank began to overflow, and a vapour cloud formed.','بدأ الخزان يفيض وتكوّنت سحابة أبخرة.')],
 ['06:01',X('The first explosion; the fire burned for five days.','الانفجار الأول، واستمر الحريق خمسة أيام.')]
];
const BFCMP=[
 [X('Cause','السبب'),X('A stuck gauge (fault)','مقياس عالق (عطل)'),X('A reading frozen at the PLC input (attack)','قراءة مجمدة عند مدخل الـ PLC (هجوم)')],
 [X('Detection','الكشف'),X('Nothing for more than two hours','لا شيء خلال أكثر من ساعتين'),X('Within about 13 seconds in the team’s tests','خلال قرابة 13 ثانية في اختبارات الفريق')],
 [X('Evidence','الدليل'),X('Flow continues while the level stays flat','التدفق مستمر والمستوى ثابت'),X('The same contradiction: frozen rule (R04) + mass balance (R07)','نفس التناقض: قاعدة التجميد (R04) + ميزان الكتلة (R07)')],
 [X('Previous repeats','التكرار السابق'),X('14 times, not recorded','14 مرة بدون تسجيل'),X('Case memory notices repetition and raises severity','ذاكرة الحالات ترصد التكرار وترفع الخطورة')],
 [X('Alerting','التنبيه'),X('No alarm','لا إنذار'),X('Telegram + ThingsBoard alarm + report','تيليجرام + إنذار ThingsBoard + تقرير')]
];
const LIMS=[
 [X('No plant control','لا تحكم بالمصنع'),X('The agent sends no commands, and remote control is disabled. Safety stays with the PLC protections and the emergency shutdown.','الوكيل لا يرسل أي أمر، والتحكم عن بعد معطّل. السلامة تبقى في حمايات الـ PLC والإيقاف الطارئ.')],
 [X('No verdict without evidence','لا جزم بدون دليل'),X('Classifications are hypotheses; it never says “confirmed attack” without enough evidence.','التصنيفات فرضيات، ولا يقول «هجوم مؤكد» بدون دليل كافٍ.')],
 [X('No identification','لا تحديد للهوية'),X('The sensor measures distance only; it does not know who came close.','الحساس يقيس المسافة فقط ولا يعرف من اقترب.')],
 [X('No evidence editing','لا تعديل للأدلة'),X('Evidence is collected once and sealed with SHA-256, and no passwords are stored in the files.','تُجمع مرة واحدة وتُختم ببصمة SHA-256، ولا كلمات مرور داخل الملفات.')]
];
const STACK=[['Webots R2025a',X('3D station and digital twin','المحطة والتوأم الرقمي')],['Arduino HC-SR04',X('real proximity sensor','حساس الاقتراب الحقيقي')],['Python',X('serial-to-MQTT bridge with LWT','جسر من المنفذ التسلسلي إلى MQTT مع LWT')],['Mosquitto MQTT',X('broker, per-device authentication','الوسيط، مصادقة لكل جهاز')],['Node-RED',X('15 rules, evidence chain, read API','15 قاعدة، سلسلة الأدلة، واجهة القراءة')],['ThingsBoard 3.8.1',X('4 devices, dashboard, alarms','4 أجهزة، لوحة، إنذارات')],['Hermes Agent',X('customised read-only investigator, 21 skills','محقق مخصص للقراءة فقط، 21 مهارة')],['Flask',X('QUTRAN web interface (read-only)','واجهة قطران (للقراءة فقط)')],['Telegram',X('staged alerts','تنبيهات متدرجة')]];

/* ================= STATION DRAWING ================= */
const TANKS={tk1:{x:60,y:160,w:140,h:220,label:'TK-001',sub:X('source','مصدر')},tk2:{x:740,y:150,w:160,h:240,label:'TK-002',sub:X('destination','وجهة')},tk3:{x:600,y:340,w:100,h:110,label:'TK-003',sub:X('reserve','احتياط')}};
const PIPES={
 suc:'M200,365 L240,365 L240,420 L306,420',
 sb:'M240,420 L240,480 L406,480',
 d1:'M354,420 L380,420 L380,250',
 d2:'M454,480 L480,480 L480,250',
 hdr:'M380,250 L700,250 L700,205 L740,205',
 br:'M640,250 L640,340'
};
const TAGS={ /* id: [x,y] */
 'LT-001':[205,180],'LT-002':[812,122],'LT-003':[706,355],'PT-001':[206,340],'PT-003':[388,312],'PT-002':[640,176],
 'FT-001':[466,206],'FT-002':[600,206],'TT-001':[396,226],'TT-002':[196,446],'VT-001':[196,468],'CS-001':[196,490],'TT-003':[518,468],'VT-002':[518,490],
 'GT-001':[470,362],'LS-001':[430,540],'XV-001':[532,284],'XV-002':[656,298],'PLC-PROX':[300,166]
};
function tankSVG(k){const t=TANKS[k];const rx=t.w/2,ry=12;
 return '<g id="'+k+'"><ellipse cx="'+(t.x+rx)+'" cy="'+(t.y+t.h)+'" rx="'+rx+'" ry="'+ry+'" fill="#1b252d" stroke="#4a5966" stroke-width="2"/>'+
 '<rect class="tank-body" x="'+t.x+'" y="'+t.y+'" width="'+t.w+'" height="'+t.h+'"/>'+
 '<clipPath id="clip-'+k+'"><rect x="'+t.x+'" y="'+t.y+'" width="'+t.w+'" height="'+t.h+'"/></clipPath>'+
 '<rect class="tank-liq" id="liq-'+k+'" clip-path="url(#clip-'+k+')" x="'+(t.x+2)+'" y="'+(t.y+t.h)+'" width="'+(t.w-4)+'" height="0"/>'+
 '<line id="ghost-'+k+'" x1="'+t.x+'" x2="'+(t.x+t.w)+'" y1="0" y2="0" stroke="#ffd59a" stroke-width="2" stroke-dasharray="6 4" opacity="0"/>'+
 '<line x1="'+(t.x+t.w-14)+'" x2="'+(t.x+t.w)+'" y1="'+(t.y+t.h*0.05)+'" y2="'+(t.y+t.h*0.05)+'" stroke="#ef6b5b" stroke-width="2"/><text class="tl2" x="'+(t.x+t.w-16)+'" y="'+(t.y+t.h*0.05+3)+'" text-anchor="end">HH</text>'+
 '<line x1="'+(t.x+t.w-14)+'" x2="'+(t.x+t.w)+'" y1="'+(t.y+t.h*0.15)+'" y2="'+(t.y+t.h*0.15)+'" stroke="#e7a74a" stroke-width="2"/><text class="tl2" x="'+(t.x+t.w-16)+'" y="'+(t.y+t.h*0.15+3)+'" text-anchor="end">H</text>'+
 '<ellipse cx="'+(t.x+rx)+'" cy="'+t.y+'" rx="'+rx+'" ry="'+ry+'" fill="#24313b" stroke="#4a5966" stroke-width="2"/>'+
 '<text class="tl" x="'+(t.x+rx)+'" y="'+(t.y+t.h+32)+'" text-anchor="middle">'+t.label+'</text><text class="tl2" id="sub-'+k+'" x="'+(t.x+rx)+'" y="'+(t.y+t.h+45)+'" text-anchor="middle"></text></g>'}
function pumpSVG(id,cx,cy,label){return '<g id="'+id+'"><rect x="'+(cx-46)+'" y="'+(cy-14)+'" width="26" height="28" rx="4" fill="#24313b" stroke="#4a5966"/><circle cx="'+cx+'" cy="'+cy+'" r="24" fill="#1b252d" stroke="#6b7c88" stroke-width="2.5"/>'+
 '<g class="impeller" id="imp-'+id+'"><path d="M'+cx+','+(cy-16)+' Q'+(cx+6)+','+(cy-4)+' '+cx+','+cy+' M'+(cx+14)+','+(cy+8)+' Q'+(cx+2)+','+(cy+6)+' '+cx+','+cy+' M'+(cx-14)+','+(cy+8)+' Q'+(cx-6)+','+(cy-2)+' '+cx+','+cy+'" stroke="#e7a74a" stroke-width="3" fill="none" stroke-linecap="round"/></g>'+
 '<circle cx="'+cx+'" cy="'+cy+'" r="4" fill="#e7a74a"/><text class="tl" x="'+cx+'" y="'+(cy-30)+'" text-anchor="middle">'+label+'</text><text class="tl2" id="st-'+id+'" x="'+(cx+30)+'" y="'+(cy-18)+'"></text></g>'}
function valveSVG(id,cx,cy,vert){const p=vert?(cx-10)+','+(cy-12)+' '+(cx+10)+','+(cy-12)+' '+(cx-10)+','+(cy+12)+' '+(cx+10)+','+(cy+12):(cx-12)+','+(cy-10)+' '+(cx-12)+','+(cy+10)+' '+(cx+12)+','+(cy-10)+' '+(cx+12)+','+(cy+10);
 return '<g id="'+id+'"><polygon points="'+p+'" fill="#6fcf97" stroke="#11171c" stroke-width="1.5" id="vb-'+id+'"/><line x1="'+cx+'" y1="'+cy+'" x2="'+cx+'" y2="'+(cy-20)+'" stroke="#8b9aa5" stroke-width="2"/><rect x="'+(cx-8)+'" y="'+(cy-26)+'" width="16" height="7" rx="2" fill="#8b9aa5"/></g>'}
function tagSVG(id){const [x,y]=TAGS[id];return '<g class="tag" id="tag-'+id+'" data-tag="'+id+'" tabindex="0" role="button" aria-label="'+id+'"><rect x="'+x+'" y="'+(y-9)+'" width="'+(id==='PLC-PROX'?84:70)+'" height="18" rx="4"/><circle id="dot-'+id+'" cx="'+(x+8)+'" cy="'+(y)+'" r="3.5" fill="#6fcf97"/><text x="'+(x+15)+'" y="'+(y+3.5)+'" id="tx-'+id+'">'+id+'</text></g>'}
function drawPlant(){
 let s='<defs><linearGradient id="oilGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#d9993b"/><stop offset="1" stop-color="#7a4a12"/></linearGradient>'+
 '<pattern id="grid" width="24" height="24" patternUnits="userSpaceOnUse"><path d="M24 0H0V24" fill="none" stroke="#1a232a" stroke-width="1"/></pattern>'+
 '<radialGradient id="gasG"><stop offset="0" stop-color="#b8e07a" stop-opacity=".55"/><stop offset="1" stop-color="#b8e07a" stop-opacity="0"/></radialGradient></defs>';
 s+='<rect width="960" height="560" fill="url(#grid)"/>';
 s+='<text class="tl2" x="14" y="22" id="lblTwin"></text>';
 /* containment basin */
 s+='<rect x="268" y="388" width="242" height="160" rx="8" fill="#141b21" stroke="#3a4a56" stroke-dasharray="6 5"/><text class="tl2" x="276" y="542" id="lblBasin"></text>';
 s+='<ellipse class="puddle" id="puddle" cx="390" cy="530" rx="80" ry="10" fill="#5a3a12"/>';
 /* pipes */
 Object.entries(PIPES).forEach(([k,d])=>{s+='<path class="pipe" d="'+d+'"/><path class="oil" id="oil-'+k+'" d="'+d+'"/>'});
 /* tanks */
 s+=tankSVG('tk1')+tankSVG('tk3')+tankSVG('tk2');
 s+='<g class="spill" id="spill"><path d="M900,160 Q912,200 906,260 Q902,330 912,392" stroke="#b5741f" stroke-width="7" fill="none" stroke-linecap="round"/><ellipse cx="880" cy="404" rx="70" ry="9" fill="#5a3a12"/></g>';
 /* pumps and valves */
 s+=pumpSVG('pump1',330,420,'P-001')+pumpSVG('pump2',430,480,'P-002');
 s+=valveSVG('xv1',560,250,false)+valveSVG('xv2',640,292,true);
 
 /* gas cloud */
 s+='<g class="gas" id="gas"><circle cx="380" cy="400" r="60" fill="url(#gasG)"/><circle cx="430" cy="380" r="45" fill="url(#gasG)"/></g>';
 /* PLC cabinet + real sensor */
 s+='<g id="plc"><circle class="glow" id="proxGlow" cx="420" cy="96" r="38" fill="#ef6b5b"/><rect x="300" y="44" width="100" height="104" rx="6" fill="#1f2a33" stroke="#6b7c88" stroke-width="2"/><rect x="312" y="56" width="76" height="34" rx="3" fill="#0e1317" stroke="#3a4a56"/><text class="tl" x="350" y="77" text-anchor="middle">PLC</text>'+
 '<circle cx="320" cy="104" r="4" fill="#6fcf97"/><circle cx="334" cy="104" r="4" fill="#6fcf97"/><circle cx="348" cy="104" r="4" fill="#e7a74a"/><rect x="312" y="116" width="76" height="22" rx="3" fill="#162029" stroke="#3a4a56"/><text class="tl2" x="350" y="131" text-anchor="middle" id="esdLbl">ESD-001</text>'+
 '<circle class="beacon" id="beacon" cx="350" cy="34" r="9" fill="#3a2421" stroke="#6b7c88"/>'+
 '<rect x="402" y="84" width="26" height="16" rx="3" fill="#1d6fa3" stroke="#5aa9e6"/><circle cx="409" cy="92" r="4.5" fill="#cfd8dc"/><circle cx="421" cy="92" r="4.5" fill="#cfd8dc"/>'+
 '<text class="tl2" x="402" y="114" fill="#5aa9e6" id="lblReal"></text></g>';
 /* person (approach) */
 s+='<g class="who" id="who" transform="translate(-60,0)"><circle cx="470" cy="62" r="9" fill="#c4cfd6"/><rect x="460" y="74" width="20" height="40" rx="9" fill="#c4cfd6"/><rect x="446" y="80" width="18" height="6" rx="3" fill="#c4cfd6" id="hand"/></g>';
 /* remote attacker */
 s+='<g id="atk" opacity="0"><rect x="600" y="30" width="150" height="34" rx="6" fill="#2a1414" stroke="#ef6b5b" stroke-dasharray="4 3"/><text class="tl" x="675" y="51" text-anchor="middle" fill="#ffb3a8" id="lblAtk"></text>'+
 '<path id="atkPath" d="M600,47 L420,60" stroke="#ef6b5b" stroke-width="2" stroke-dasharray="5 4" fill="none"/><path d="M330,148 L330,392" stroke="#ef6b5b" stroke-width="2" stroke-dasharray="5 4" fill="none" id="atkPath2"/>'+
 '<circle class="rpkt" id="rpkt" r="6" fill="#ef6b5b"/></g>';
 /* utilities */
 s+='<g id="util"><rect x="760" y="452" width="180" height="92" rx="8" fill="#141b21" stroke="#3a4a56"/><text class="tl2" x="772" y="470">UPS · MAINS · FIRE</text>'+
 '<text class="tl" x="772" y="492" id="uMains">MAINS ON</text><text class="tl" x="772" y="512" id="uUps">UPS 100%</text><text class="tl" x="772" y="532" id="uFire">FIRE: NORMAL</text></g>';
 /* ESD banner */
 s+='<g class="esdtxt" id="esdBanner"><rect x="330" y="186" width="300" height="40" rx="8" fill="#5a1a14" stroke="#ef6b5b"/><text x="480" y="212" text-anchor="middle" fill="#fff" style="font:700 15px var(--mono)" id="esdText">ESD · STATION SHUTDOWN</text></g>';
 /* tags */
 Object.keys(TAGS).forEach(id=>s+=tagSVG(id));
 $('#plant').innerHTML+=s;
 $('#plant').querySelectorAll('.tag').forEach(g=>{const go=()=>openInsp(g.dataset.tag);g.onclick=go;g.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();go()}}});
}

/* ================= SIMULATION MODEL ================= */
const TAGINFO={ /* tag -> [sensor index in SENS, value key, unit, H, HH, L, LL] */
 'LT-001':[2,'lt1','%',85,95,15,5],'LT-002':[2,'lt2','%',85,95,15,5],'LT-003':[2,'lt3','%',85,95,15,5],
 'PT-001':[3,'pt1','bar',null,null,0.6,0.3],'PT-003':[4,'pt3','bar',8,9,null,null],'PT-002':[5,'pt2','bar',7,8.5,null,null],
 'FT-001':[6,'ft1','m³/h',null,null,null,null],'FT-002':[6,'ft2','m³/h',null,null,null,null],'TT-001':[7,'tt1','°C',60,70,null,null],
 'TT-002':[8,'tt2','°C',80,90,null,null],'TT-003':[8,'tt3','°C',80,90,null,null],'VT-001':[9,'vt1','mm/s',6,9,null,null],'VT-002':[9,'vt2','mm/s',6,9,null,null],
 'CS-001':[10,'cs','A',55,65,null,null],'GT-001':[11,'gt','ppm',50,100,null,null],'LS-001':[12,'ls','',null,null,null,null],
 'XV-001':[13,'xv1','%',null,null,null,null],'XV-002':[13,'xv2','%',null,null,null,null],'PLC-PROX':[0,'prox','cm',null,null,10,5]
};
let S,R,hist,simT,timer=null,running=false,speed=1,scen=null,evIdx=0,caseObj=null,samples=[],sid=48210,packets=[],caseNo=0,memory={},firedRules=new Set();
const rnd=(a)=>(Math.random()-0.5)*2*a;
function baseState(){return{tk1:72,tk2:46,tk3:55,p1:true,p2:false,xv1:100,xv2:0,esd:false,gasSrc:0,leak:false,brgHeat:0,inflowBoost:0,mains:true,ups:100,proxReal:180,who:false,remoteCmd:false,clock:10*3600,permit:null,arduino:true,overflow:false}}
function truth(){const q=(S.p1||S.p2)&&!S.esd&&S.xv1>0?120+rnd(1.2):0;const dead=(S.p1&&!S.esd&&S.xv1===0);
 return{lt1:S.tk1+rnd(.05),lt2:S.tk2+rnd(.05),lt3:S.tk3+rnd(.05),ft1:q,ft2:q?q+rnd(.8):0,pt1:(S.p1&&!S.esd)?1.2+rnd(.03):0.4,pt3:dead?9.6+rnd(.05):(q?6.4+rnd(.06):0.5),pt2:q?4.8+rnd(.05):0.3,
  tt1:38+rnd(.2),tt2:(S.p1&&!S.esd?58:40)+S.brgHeat+rnd(.3),tt3:31+rnd(.2),vt1:(S.p1&&!S.esd?2.2:0.1)+rnd(.15),vt2:0.1+rnd(.05),cs:(S.p1&&!S.esd?42:0)+rnd(.5),gt:Math.max(0,2+S.gasSrc+rnd(1)),ls:S.leak?1:0,
  xv1:S.xv1,xv2:S.xv2,prox:S.arduino?S.proxReal+rnd(.3):NaN}}
function step(){
 simT++;S.clock=(S.clock+1)%86400;
 const T=truth();
 /* physics */
 const q=T.ft1/3600*0.55; /* % per s, scaled for a short demo */
 S.tk1=Math.max(0,S.tk1-q);S.tk2=Math.min(104,S.tk2+q+S.inflowBoost);
 if(S.tk2>=100&&(S.p1||S.p2)&&!S.esd)S.overflow=true;
 scen.truth&&scen.truth(S,simT);
 const T2=truth();
 let rep=Object.assign({},T2);
 scen.tamper&&(rep=scen.tamper(rep,T2,S,simT)||rep);
 /* PLC protection acts on what the PLC sees (rep) */
 if(rep.lt2>=95&&(S.p1||S.p2)&&!S.esd&&!S.tripped){S.p1=false;S.p2=false;S.tripped=true;log('pl',X('PLC protection: LT-002 reached HH, transfer pump stopped.','حماية الـ PLC: وصل LT-002 إلى HH فتوقفت مضخة النقل.'))}
 if(rep.gt>=100&&!S.esd){S.esd=true;S.p1=false;S.p2=false;S.xv1=0;log('pl',X('ESD-001: gas above the trip limit, emergency shutdown of the station.','ESD-001: الغاز تجاوز حد الإيقاف، إيقاف طارئ للمحطة.'))}
 R=rep;TR=T2;
 ['lt2','ft1','ft2','pt3','prox','focus'].forEach(k=>{const kk=k==='focus'?(['lt2','ft1','pt3'].includes(scen.focus)?'ft2':scen.focus):k;hist.rep[k].push(rep[kk]);hist.tru[k].push(T2[kk]);if(hist.rep[k].length>60){hist.rep[k].shift();hist.tru[k].shift()}});
 /* real vs mirror stream */
 sampleStream(T2);
 /* scripted events */
 while(evIdx<scen.ev.length&&scen.ev[evIdx][0]<=simT){fire(scen.ev[evIdx]);evIdx++}
 spawnPackets();
 render();
 if(simT>=scen.dur){stop();log('h',X('Scenario finished. Reset to run another one.','انتهى السيناريو. اضغط إعادة لتشغيل سيناريو آخر.'))}
}
let TR=null;
function sampleStream(T){
 const mode=scen.r15&&simT>=scen.r15.at?scen.r15.mode:'ok';
 if(mode==='offline'){samples.unshift({id:'—',real:'LWT',mir:'—',d:'',st:'OFFLINE',c:'x'})}
 else{sid++;const real=T.prox;let mir=real+rnd(.15),st='MATCH',c='m',second=null;
  if(mode==='mitm'){second=150;st='2 VALUES';c='x'}
  samples.unshift({id:sid,real:real.toFixed(1),mir:mir.toFixed(1),d:Math.abs(mir-real).toFixed(2),st,c});
  if(second!=null)samples.unshift({id:sid,real:'—',mir:second.toFixed(1),d:(second-real).toFixed(1),st:'Δ>0.5cm',c:'x'});
  if(mode==='inject'&&simT%4===0)samples.unshift({id:sid+90000,real:'—',mir:'3.0',d:'',st:'NO REAL ≤3s',c:'x'});
 }
 samples=samples.slice(0,6);
}
/* ================= SCENARIOS ================= */
/* ev: [t, src, X(text), action?] ; src: pl (plant), r (Node-RED rule), h (Hermes), tg (Telegram), tb (ThingsBoard), w (Webots/bridge) */
const K={cmp:'compromised',noPermit:'noPermit',cyberSame:'cyberSame',offHours:'offHours',multi:'multi',permit:'permit'};
const HY=['fault','spoof','comm','auth','access'];
const HYN={fault:X('Physical fault','عطل فيزيائي'),spoof:X('Data spoofing','تزييف البيانات'),comm:X('Communication problem','مشكلة اتصال'),auth:X('Authorised work','عمل مصرّح'),access:X('Real physical access','دخول حقيقي')};
function caseEv(t){return[t,'h',null,'case']}
const SC=[
 {id:'normal',code:'NORMAL',kind:'ok',name:X('Normal transfer','نقل طبيعي'),desc:X('Oil moves from TK-001 to TK-002 through P-001 and XV-001. The real sensor and its mirror match on every sample_id. No case is opened.','ينتقل النفط من TK-001 إلى TK-002 عبر P-001 وXV-001. الحساس الحقيقي ومرآته متطابقان في كل sample_id، ولا تُفتح أي حالة.'),dur:40,focus:'tt2',ev:[[3,'r',X('All rules quiet. Real and mirror readings match.','كل القواعد هادئة. القراءة الحقيقية تطابق المرآة.')],[20,'h',X('Agent check every 5 s: no new event in ThingsBoard.','فحص الوكيل كل 5 ثوانٍ: لا حدث جديد في ThingsBoard.')]]},
 {id:'PF09',code:'PF09',kind:'fault',name:X('Tank level rise','ارتفاع مستوى الخزان'),desc:X('A real rise in TK-002. Level, flow and pressure all agree, so this is a physical fault. The PLC’s HH protection stops the transfer.','ارتفاع حقيقي في TK-002. المستوى والتدفق والضغط متفقة، فهذا عطل فيزيائي. وتوقف حماية HH في الـ PLC عملية النقل.'),dur:60,focus:'lt2',
  setup:s=>{s.tk2=78},truth:(s,t)=>{if(t>4)s.inflowBoost=0.45},
  ev:[[10,'r',X('Process monitoring: TK-002 fill forecast, LT-002 approaching H.','مراقبة العملية: توقع امتلاء TK-002، وLT-002 يقترب من H.')],[16,'r',X('Classifier: sensors agree, physics consistent → FAULT_PHYSICAL.','المصنّف: الحساسات متفقة والفيزياء مترابطة ← FAULT_PHYSICAL.')],caseEv(18)],
  cls:'FAULT_PHYSICAL',verdict:'FAULT',base:'medium',f:[],rules:[X('Process monitoring','مراقبة العملية')],mitre:'—',hy:{fault:'high',spoof:'low',comm:'low',auth:'low',access:'low'},steps:'play'},
 {id:'PF01',code:'PF01',kind:'fault',name:X('Oil leak in the basin','تسرب نفط في الحوض'),desc:X('Oil collects in the containment basin and the leak switch LS-001 trips. A real physical indicator.','يتجمع النفط في حوض الاحتواء ويعمل مفتاح التسرب LS-001. مؤشر فيزيائي حقيقي.'),dur:45,focus:'tt2',
  truth:(s,t)=>{if(t===6)s.leak=true},ev:[[6,'pl',X('Oil reaches the containment basin.','وصل النفط إلى حوض الاحتواء.')],[8,'r',X('R13 physical indicators: LS-001 = YES.','R13 المؤشرات الفيزيائية: LS-001 = نعم.'),'R13'],[11,'r',X('Classifier → FAULT_PHYSICAL.','المصنّف ← FAULT_PHYSICAL.')],caseEv(12)],
  cls:'FAULT_PHYSICAL',verdict:'FAULT',base:'medium',f:[],rules:['R13'],mitre:'—',hy:{fault:'high',spoof:'low',comm:'low',auth:'low',access:'low'},steps:'play'},
 {id:'PF04',code:'PF04',kind:'fault',name:X('Pump bearing overheating','سخونة محمل المضخة'),desc:X('TT-002 climbs on P-001 while the other sensors stay consistent: an early warning before the bearing burns out.','ترتفع TT-002 على المضخة P-001 بينما تبقى بقية الحساسات متسقة: إنذار مبكر قبل احتراق المحمل.'),dur:55,focus:'tt2',
  truth:(s,t)=>{if(t>4)s.brgHeat=Math.min(36,s.brgHeat+1.7)},ev:[[18,'r',X('Process monitoring: TT-002 above H.','مراقبة العملية: TT-002 فوق H.')],[22,'r',X('Classifier → FAULT_PHYSICAL.','المصنّف ← FAULT_PHYSICAL.')],caseEv(24)],
  cls:'FAULT_PHYSICAL',verdict:'FAULT',base:'medium',f:[],rules:[X('Process monitoring','مراقبة العملية')],mitre:'—',hy:{fault:'high',spoof:'low',comm:'low',auth:'low',access:'low'},steps:'play'},
 {id:'PF12',code:'PF12',kind:'fault',name:X('Gas leak from the pump seal','تسرب غاز من سدادة المضخة'),desc:X('Hydrocarbon vapour builds up around the pumps. GT-001 crosses the trip limit and the emergency shutdown stops the station.','تتجمع أبخرة الهيدروكربون حول المضخات. يتجاوز GT-001 حد الإيقاف فيوقف الإيقاف الطارئ المحطة.'),dur:50,focus:'gt',
  truth:(s,t)=>{if(t>4&&!s.esd)s.gasSrc=Math.min(160,s.gasSrc+7);if(s.esd)s.gasSrc=Math.max(20,s.gasSrc-2)},ev:[[12,'r',X('R13 physical indicators: GT-001 above H.','R13 المؤشرات الفيزيائية: GT-001 فوق H.'),'R13'],[19,'r',X('Classifier → FAULT_PHYSICAL.','المصنّف ← FAULT_PHYSICAL.')],caseEv(20)],
  cls:'FAULT_PHYSICAL',verdict:'FAULT',base:'high',f:[],rules:['R13',X('ESD','الإيقاف الطارئ')],mitre:'—',hy:{fault:'high',spoof:'low',comm:'low',auth:'low',access:'low'},steps:'play'},
 {id:'CY01',code:'CY01',kind:'cyber',name:X('Level sensor spoofing','تزييف حساس المستوى'),desc:X('The reported LT-001 jumps to a fixed 30% while the real level is about 70%. Oil keeps leaving the tank, so the numbers stop adding up.','يقفز LT-001 المبلَّغ عنه إلى 30% ثابتة بينما المستوى الحقيقي قرابة 70%. والنفط مستمر في الخروج من الخزان، فلا تتسق الأرقام.'),dur:50,focus:'lt1',
  tamper:(r,T,s,t)=>{if(t>=6)r.lt1=30;return r},ev:[[6,'w',X('Reported LT-001 changed in the published data (truth file unchanged).','تغيّر LT-001 المبلَّغ عنه في البيانات المنشورة (ملف الحقيقة لم يتغير).')],[7,'r',X('R05: physically impossible jump on LT-001.','R05: قفزة مستحيلة فيزيائيًا على LT-001.'),'R05'],[13,'r',X('R07: mass balance broken, level vs flow.','R07: اختلال ميزان الكتلة بين المستوى والتدفق.'),'R07'],[14,'r',X('Classifier → SUSPECTED_CYBER (a hypothesis, not a conclusion).','المصنّف ← SUSPECTED_CYBER (فرضية لا جزم).')],caseEv(15)],
  cls:'SUSPECTED_CYBER',verdict:'COMPROMISED',base:'medium',f:[K.cmp],rules:['R05','R07'],mitre:'T0856',hy:{fault:'low',spoof:'high',comm:'low',auth:'low',access:'low'},steps:'play',cyTags:['LT-001']},
 {id:'CY03',code:'CY03',kind:'cyber',name:X('Frozen flow reading','تجميد قراءة التدفق'),desc:X('FT-001 freezes with quality GOOD while the pump is running. Real meters always show a little noise.','يتجمد FT-001 بجودة GOOD والمضخة تعمل. العدادات الحقيقية تُظهر دائمًا قدرًا من الضوضاء.'),dur:45,focus:'ft1',
  tamper:(r,T,s,t)=>{if(t>=6)r.ft1=119.84;return r},ev:[[6,'w',X('FT-001 frozen in the published data, quality still GOOD.','تجمّد FT-001 في البيانات المنشورة، والجودة ما زالت GOOD.')],[14,'r',X('R04: no noise while P-001 runs.','R04: لا ضوضاء والمضخة P-001 تعمل.'),'R04'],[15,'r',X('Classifier → SUSPECTED_CYBER.','المصنّف ← SUSPECTED_CYBER.')],caseEv(16)],
  cls:'SUSPECTED_CYBER',verdict:'COMPROMISED',base:'medium',f:[K.cmp],rules:['R04'],mitre:'T0832',hy:{fault:'medium',spoof:'high',comm:'low',auth:'low',access:'low'},steps:'play',cyTags:['FT-001']},
 {id:'CY07',code:'CY07',kind:'cyber',name:X('Replay','إعادة البث'),desc:X('Earlier readings are replayed in a loop (the last 60 seconds in the project; a shorter loop here). The values repeat exactly, which real sensors never do.','تُعاد قراءات سابقة في حلقة (آخر 60 ثانية في المشروع، وحلقة أقصر هنا). تتكرر القيم حرفيًا، وهذا لا يحدث مع الحساسات الحقيقية.'),dur:50,focus:'pt3',
  tamper:(r,T,s,t)=>{if(t>=8){const i=(t-8)%6;const src=replayBuf[i];if(src)Object.assign(r,{lt2:src.lt2,ft1:src.ft1,ft2:src.ft2,pt3:src.pt3,pt1:src.pt1,pt2:src.pt2})}else{replayBuf[t%6]=Object.assign({},r)}return r},
  ev:[[8,'w',X('Replay loop starts on the station topic.','بدأت حلقة إعادة البث على موضوع المحطة.')],[20,'r',X('R10: values repeat exactly.','R10: القيم تتكرر حرفيًا.'),'R10'],[21,'r',X('Classifier → SUSPECTED_CYBER.','المصنّف ← SUSPECTED_CYBER.')],caseEv(22)],
  cls:'SUSPECTED_CYBER',verdict:'COMPROMISED',base:'medium',f:[K.cmp],rules:['R10'],mitre:'T0856',hy:{fault:'low',spoof:'high',comm:'medium',auth:'low',access:'low'},steps:'play',cyTags:['PT-003','FT-001','LT-002']},
 {id:'CY09',code:'CY09',kind:'cyber',name:X('Unauthorised command','أمر غير مصرّح'),desc:X('A command from an unauthorised source stops P-001 and then closes XV-001. The data is real: the problem is where the command came from.','أمر من مصدر غير مصرّح يوقف P-001 ثم يغلق XV-001. البيانات حقيقية، والمشكلة في مصدر الأمر.'),dur:45,focus:'cs',
  truth:(s,t)=>{if(t===8){s.p1=false;s.remoteCmd=true}if(t===11)s.xv1=0},ev:[[7,'pl',X('Command received from an unauthorised source.','وصل أمر من مصدر غير مصرّح.')],[8,'r',X('R12: command from an unauthorised source. P-001 stopped.','R12: أمر من مصدر غير مصرّح. توقفت P-001.'),'R12'],[11,'pl',X('XV-001 closed by the same source.','أُغلق XV-001 من المصدر نفسه.')],[9,'r',X('Classifier → SUSPECTED_CYBER.','المصنّف ← SUSPECTED_CYBER.')],caseEv(10)],
  cls:'SUSPECTED_CYBER',verdict:'GENUINE',base:'high',f:[],rules:['R12'],mitre:'T0855',hy:{fault:'low',spoof:'low',comm:'low',auth:'medium',access:'medium'},steps:'play',cyTags:['XV-001','CS-001']},
 {id:'CY10',code:'CY10',kind:'cyber',name:X('Hiding the tank level','إخفاء مستوى الخزان'),desc:X('LT-002 is frozen at the PLC input. Oil keeps entering, the PLC never sees HH, and the tank overflows. This is the pattern compared with Buncefield.','يتجمد LT-002 عند مدخل الـ PLC. النفط مستمر في الدخول، والـ PLC لا يرى HH أبدًا، فيفيض الخزان. وهذا هو النمط الذي يُقارن بحادثة Buncefield.'),dur:70,focus:'lt2',
  setup:s=>{s.tk2=80},truth:(s,t)=>{s.inflowBoost=0.42},tamper:(r,T,s,t)=>{if(t>=4){r.lt2=frozen.lt2==null?(frozen.lt2=r.lt2):frozen.lt2}return r},
  ev:[[4,'w',X('LT-002 frozen at the PLC input (truth keeps rising).','تجمّد LT-002 عند مدخل الـ PLC (القيمة الحقيقية مستمرة في الارتفاع).')],[13,'r',X('R04: LT-002 frozen, no noise, while oil flows in (about 13 s, as in the team’s tests).','R04: LT-002 مجمد بلا ضوضاء والنفط يدخل (قرابة 13 ثانية كما في اختبارات الفريق).'),'R04'],[14,'r',X('R07: mass balance, inflow without level change.','R07: ميزان الكتلة، تدفق داخل دون تغير في المستوى.'),'R07'],[14,'r',X('Classifier → SUSPECTED_CYBER.','المصنّف ← SUSPECTED_CYBER.')],caseEv(15)],
  cls:'SUSPECTED_CYBER',verdict:'COMPROMISED',base:'medium',f:[K.cmp],rules:['R04','R07'],mitre:'T0832 / T0880',hy:{fault:'medium',spoof:'high',comm:'low',auth:'low',access:'low'},steps:'play',cyTags:['LT-002']},
 {id:'A11',code:'#11',kind:'phys',name:X('Night access to the PLC cabinet','دخول ليلي لخزانة الـ PLC'),desc:X('03:00, no maintenance permit. Someone approaches the PLC cabinet: the real sensor reads about 3 cm, the alarm sounds, and the lamp lights up in the twin. Run it twice to see memory raise the score.','الساعة 03:00 ولا يوجد تصريح صيانة. شخص يقترب من خزانة الـ PLC: يقيس الحساس الحقيقي قرابة 3 سم، فيرن الإنذار وتضيء اللمبة في التوأم الرقمي. شغّله مرتين لترى أثر الذاكرة على الدرجة.'),dur:40,focus:'prox',
  setup:s=>{s.clock=3*3600-5},truth:(s,t)=>{if(t===5)s.who=true;if(t>=8)s.proxReal=3},
  ev:[[8,'w',X('Real sensor: 3 cm. Mirror with the same sample_id: 3 cm (match).','الحساس الحقيقي: 3 سم. المرآة بنفس sample_id: ‏3 سم (تطابق).')],[9,'r',X('R15: genuine reading, approach outside the maintenance window.','R15: قراءة حقيقية، اقتراب خارج نافذة الصيانة.'),'R15'],[10,'r',X('Classifier → SECURITY_EVENT.','المصنّف ← SECURITY_EVENT.')],caseEv(11)],
  cls:'SECURITY_EVENT',verdict:'GENUINE',base:'high',f:[K.noPermit,K.offHours],rules:['R15'],mitre:'T0847 / T0864',hy:{fault:'low',spoof:'low',comm:'low',auth:'low',access:'high'},steps:'night'},
 {id:'A12',code:'#12',kind:'phys',name:X('Man in the middle','رجل في المنتصف'),desc:X('A script republishes every sensor reading with the same sample_id but a distance of 150 cm. One number now carries two values.','سكربت يعيد نشر كل قراءة بنفس sample_id لكن بمسافة 150 سم. صار للرقم الواحد قيمتان.'),dur:40,focus:'prox',r15:{at:6,mode:'mitm'},
  ev:[[6,'w',X('Second publisher appears on the sensor topic.','ظهر ناشر ثانٍ على موضوع الحساس.')],[7,'r',X('R15: same sample_id with two values (difference > 0.5 cm).','R15: نفس sample_id بقيمتين (فرق > 0.5 سم).'),'R15'],[8,'r',X('Classifier → SUSPECTED_CYBER.','المصنّف ← SUSPECTED_CYBER.')],caseEv(9)],
  cls:'SUSPECTED_CYBER',verdict:'COMPROMISED',base:'medium',f:[K.cmp],rules:['R15'],mitre:'T0856 / T0832',hy:{fault:'low',spoof:'high',comm:'medium',auth:'low',access:'low'},steps:'play',cyTags:['PLC-PROX']},
 {id:'A13',code:'#13',kind:'phys',name:X('Fake message injection','حقن رسالة مزيفة'),desc:X('A message with an invented sample_id is injected on the Webots topic. No real reading with that number arrives within 3 seconds.','تُحقن رسالة برقم sample_id مخترع على موضوع Webots، ولا تصل قراءة حقيقية بهذا الرقم خلال 3 ثوانٍ.'),dur:40,focus:'prox',r15:{at:6,mode:'inject'},
  ev:[[6,'w',X('Message with an unknown sample_id on the Webots topic.','رسالة برقم sample_id غير معروف على موضوع Webots.')],[10,'r',X('R15: no real reading with that number within 3 s.','R15: لا قراءة حقيقية بهذا الرقم خلال 3 ثوانٍ.'),'R15'],[11,'r',X('Classifier → SUSPECTED_CYBER.','المصنّف ← SUSPECTED_CYBER.')],caseEv(12)],
  cls:'SUSPECTED_CYBER',verdict:'COMPROMISED',base:'medium',f:[K.cmp],rules:['R15'],mitre:'T0856',hy:{fault:'low',spoof:'high',comm:'low',auth:'low',access:'low'},steps:'play',cyTags:['PLC-PROX']},
 {id:'A14',code:'#14',kind:'phys',name:X('Sensor disabled','تعطيل الحساس'),desc:X('The cable is unplugged. The bridge’s LWT message announces the loss, and no readings arrive for more than 5 seconds. Station data keeps flowing.','يُفصل الكيبل. تعلن رسالة LWT من الجسر الانقطاع، ولا تصل قراءات لأكثر من 5 ثوانٍ، بينما تستمر بيانات المحطة.'),dur:40,focus:'prox',r15:{at:6,mode:'offline'},truth:(s,t)=>{if(t===6)s.arduino=false},
  ev:[[6,'w',X('Bridge publishes LWT: sensor offline.','الجسر ينشر رسالة LWT: الحساس منقطع.')],[12,'r',X('R15: no readings for more than 5 s → SENSOR_OFFLINE.','R15: لا قراءات لأكثر من 5 ثوانٍ ← SENSOR_OFFLINE.'),'R15'],[13,'r',X('Classifier → COMMUNICATION (cannot conclude an attack).','المصنّف ← COMMUNICATION (لا يمكن الجزم بأنه هجوم).')],caseEv(14)],
  cls:'COMMUNICATION',verdict:'INCONCLUSIVE',base:'low',f:[],rules:['R15'],mitre:'T0815',hy:{fault:'medium',spoof:'low',comm:'high',auth:'low',access:'medium'},steps:'play',cyTags:['PLC-PROX']},
 {id:'OP',code:'PTW',kind:'op',name:X('Authorised maintenance visit','زيارة صيانة مصرّحة'),desc:X('14:00, with permit PTW-2026-002 active. The approach is real and expected, so it is classified as operational.','الساعة 14:00 وتصريح PTW-2026-002 نشط. الاقتراب حقيقي ومتوقع، فيُصنَّف تشغيليًا.'),dur:35,focus:'prox',
  setup:s=>{s.clock=14*3600-5;s.permit='PTW-2026-002'},truth:(s,t)=>{if(t===5)s.who=true;if(t>=8)s.proxReal=3},
  ev:[[8,'w',X('Real sensor: 3 cm, mirror matches.','الحساس الحقيقي: 3 سم، والمرآة متطابقة.')],[9,'r',X('R15: approach inside an active permit window.','R15: اقتراب داخل نافذة تصريح نشط.'),'R15'],[10,'r',X('Classifier → OPERATIONAL.','المصنّف ← OPERATIONAL.')],caseEv(11)],
  cls:'OPERATIONAL',verdict:'GENUINE',base:'low',f:[K.permit],rules:['R15'],mitre:'—',hy:{fault:'low',spoof:'low',comm:'low',auth:'high',access:'medium'},steps:'op'},
 {id:'INS',code:'#11 → CY09',kind:'cyber',name:X('Insider attack (combined)','هجوم من الداخل (مركّب)'),desc:X('The report’s strongest combined scenario: a real night approach, followed by an unauthorised command that stops P-001. The agent links the two as possible coordinated activity.','أقوى سيناريو مركّب في التقرير: اقتراب ليلي حقيقي يتبعه أمر غير مصرّح يوقف P-001. يربط الوكيل الحدثين كنشاط منسّق محتمل.'),dur:55,focus:'prox',
  setup:s=>{s.clock=3*3600-5},truth:(s,t)=>{if(t===5)s.who=true;if(t>=8&&t<22)s.proxReal=3;if(t>=22)s.proxReal=180;if(t===24)s.who=false;if(t===30){s.p1=false;s.remoteCmd=true}if(t===33)s.xv1=0},
  ev:[[8,'w',X('Real sensor: 3 cm, mirror matches.','الحساس الحقيقي: 3 سم، والمرآة متطابقة.')],[9,'r',X('R15: approach outside the maintenance window.','R15: اقتراب خارج نافذة الصيانة.'),'R15'],[10,'r',X('Classifier → SECURITY_EVENT.','المصنّف ← SECURITY_EVENT.')],caseEv(11),[30,'r',X('R12: unauthorised command stops P-001 (two minutes later in the report’s example; compressed here).','R12: أمر غير مصرّح يوقف P-001 (بعد دقيقتين في مثال التقرير؛ مضغوط هنا).'),'R12'],[31,'h',X('Agent links both events as possible coordinated activity; severity rises.','يربط الوكيل الحدثين كنشاط منسّق محتمل، وترتفع الخطورة.'),'link']],
  cls:'SECURITY_EVENT',verdict:'GENUINE',base:'high',f:[K.noPermit,K.offHours],rules:['R15'],mitre:'T0847 / T0864',hy:{fault:'low',spoof:'low',comm:'low',auth:'low',access:'high'},steps:'night',
  link:{cls:'SUSPECTED_CYBER',f:[K.noPermit,K.offHours,K.multi],rules:['R15','R12'],mitre:'T0847 / T0855',hy:{fault:'low',spoof:'low',comm:'low',auth:'low',access:'high'}}}
];
const replayBuf=[];const frozen={};
const FACT={compromised:[X('Spoofed data (COMPROMISED)','بيانات مزيفة (COMPROMISED)'),25],noPermit:[X('Approach without a permit','اقتراب بدون تصريح'),15],cyberSame:[X('Cyber alerts at the same time','تنبيهات سيبرانية في نفس الوقت'),15],offHours:[X('Outside working hours (06:00–18:00)','خارج الدوام (06:00–18:00)'),15],multi:[X('Different events within 30 minutes','أحداث مختلفة خلال 30 دقيقة'),10],permit:[X('Active maintenance permit','تصريح صيانة نشط'),-30]};
const BASE={high:[X('Case severity: high','خطورة الحالة: عالية'),50],medium:[X('Case severity: medium','خطورة الحالة: متوسطة'),30],low:[X('Case severity: low','خطورة الحالة: منخفضة'),10]};
const band=v=>v>=70?'CRITICAL':v>=45?'HIGH':v>=25?'MEDIUM':'LOW';

/* ================= RUNTIME ================= */
function reset(keepScen){stop();S=baseState();simT=0;evIdx=0;caseObj=null;samples=[];packets=[];firedRules.clear();replayBuf.length=0;delete frozen.lt2;
 hist={rep:{lt2:[],ft1:[],ft2:[],pt3:[],prox:[],focus:[]},tru:{lt2:[],ft1:[],ft2:[],pt3:[],prox:[],focus:[]}};
 scen=scen||SC[0];scen.setup&&scen.setup(S);
 R=truth();TR=R;$('#log').innerHTML='';LOG=[];
 document.querySelectorAll('.rule.fire').forEach(e=>e.classList.remove('fire'));
 log('pl',X('Scenario loaded: ','تم تحميل السيناريو: '),scen.name);
 renderScen();render();renderCase();}
function stop(){running=false;clearInterval(timer);timer=null;$('#run').disabled=false}
function start(){if(simT>=scen.dur)reset();running=true;$('#run').disabled=true;clearInterval(timer);timer=setInterval(step,400/speed)}
function fire(e){const [t,src,txt,act]=e;
 if(txt)log(src,txt);
 if(act&&/^R\d+/.test(act)){firedRules.add(act);const c=document.querySelector('.rule[data-r="'+act+'"]');c&&c.classList.add('fire')}
 if(act==='case')openCase();
 if(act==='link'&&caseObj){Object.assign(caseObj,{cls:scen.link.cls,f:scen.link.f,rules:scen.link.rules,mitre:scen.link.mitre,hy:scen.link.hy,linked:true});computeScore();renderCase();log('tg',X('Telegram: updated severity for the linked case.','تيليجرام: تحديث الخطورة للحالة المرتبطة.'))}
}
function hhmmss(sec){const h=Math.floor(sec/3600)%24,m=Math.floor(sec%3600/60),s=sec%60;return [h,m,s].map(v=>String(v).padStart(2,'0')).join(':')}
let LOG=[];
const SRCN={pl:'PLANT',r:'NODE-RED',h:'HERMES',tg:'TELEGRAM',tb:'THINGSBOARD',w:'DATA'};
function logLi(e){const li=document.createElement('li');li.className=e.src;li.innerHTML='<span class="tm">'+e.tm+'</span><span class="src">'+SRCN[e.src]+'</span><span>'+esc(L(e.txt))+(e.extra?esc(L(e.extra)):'')+'</span>';return li}
function log(src,txt,extra){const e={src,txt,extra,tm:hhmmss(S?S.clock:0)};LOG.push(e);$('#log').prepend(logLi(e))}
function redrawLog(){const ol=$('#log');ol.innerHTML='';LOG.forEach(e=>ol.prepend(logLi(e)))}
function computeScore(){const c=caseObj;const parts=[[L(BASE[scen.base][0]),BASE[scen.base][1]]];
 (c.f||[]).forEach(k=>parts.push([L(FACT[k][0]),FACT[k][1]]));
 const rep=Math.min(20,(memory[scen.id]||0)*10);if(rep)parts.push([L(X('Repeated within 24 hours (memory)','تكرار خلال 24 ساعة (الذاكرة)')),rep]);
 c.parts=parts;c.score=Math.max(0,Math.min(100,parts.reduce((a,p)=>a+p[1],0)));c.band=band(c.score)}
function openCase(){caseNo++;caseObj={no:caseNo,t:hhmmss(S.clock),cls:scen.cls,verdict:scen.verdict,f:scen.f.slice(),rules:scen.rules.slice(),mitre:scen.mitre,hy:Object.assign({},scen.hy),stage:1,prev:memory[scen.id]||0};
 computeScore();
 const evw={case:{id:'SIM-'+String(caseNo).padStart(4,'0'),type:scen.cls,scenario:scen.code},window:{incident:caseObj.t},history:{focus:hist.rep.focus.slice(-15).map(v=>isNaN(v)?null:+(+v).toFixed(2))},collected_at:caseObj.t,collector:'hermes (simulated)'};
 caseObj.hash=sha256(JSON.stringify(evw));
 log('h',X('Case opened: ','فُتحت حالة: '),'SIM-'+String(caseNo).padStart(4,'0')+' · '+scen.cls);
 log('tb',X('ThingsBoard alarm raised on the related device.','رُفع إنذار ThingsBoard على الجهاز المرتبط.'));
 setTimeout(()=>{if(!caseObj)return;caseObj.stage=2;log('tg',X('Telegram: initial alert with case number, severity, type and immediate steps (within 5 s).','تيليجرام: تنبيه أولي برقم الحالة والخطورة والنوع وخطوات فورية (خلال 5 ثوانٍ).'));renderCase()},900/speed);
 setTimeout(()=>{if(!caseObj)return;caseObj.stage=3;log('h',X('Report written: 14 sections, Arabic and English (after 3–5 min in the project; compressed here).','كُتب التقرير: 14 قسمًا بالعربية والإنجليزية (بعد 3–5 دقائق في المشروع؛ مضغوط هنا).'));memory[scen.id]=(memory[scen.id]||0)+1;renderCase()},3200/speed);
 renderCase()}
function renderCase(){const el=$('#case');
 if(!caseObj){el.innerHTML='<h4 class="mono muted" style="margin:0 0 8px;font-weight:400">'+(ar()?'ملف الحالة · محاكاة':'CASE FILE · SIMULATED')+'</h4><p class="empty">'+(scen&&scen.id==='normal'?(ar()?'لا حالة: التشغيل طبيعي.':'No case: normal operation.'):(ar()?'شغّل سيناريو. يفتح الوكيل حالة عند بداية أي حدث، مرة واحدة لكل حدث.':'Run a scenario. The agent opens a case when an event starts, once per event.'))+'</p>';return}
 const c=caseObj,cl=CLS.find(x=>x[0]===c.cls);
 const steps=scen.steps==='night'?[X('Check the camera','تحقق من الكاميرا'),X('Call the supervisor','اتصل بالمشرف'),X('Review the PLC','راجع الـ PLC')]:scen.steps==='op'?[X('Logged against the active permit','سُجّل مقابل التصريح النشط')]:[X('Steps from the incident playbook (ots-incident-playbooks) for this type','خطوات من دليل الاستجابة (ots-incident-playbooks) لهذا النوع')];
 el.innerHTML='<div class="qchead"><span class="id">SIM-'+String(c.no).padStart(4,'0')+' · '+c.t+(c.linked?' · '+(ar()?'حدثان مرتبطان':'linked events'):'')+'</span><span class="badge '+(cl?cl[1]:'b-idle')+'">'+c.cls+'</span></div>'+
 '<div class="qsev"><span class="qnum">'+c.score+'</span><span class="band '+c.band+'">'+c.band+'</span><span class="mono muted" style="font-size:.7rem">'+(ar()?'حكم البيانات: ':'data verdict: ')+'<b style="color:var(--ink)">'+c.verdict+'</b></span></div>'+
 '<ul class="fac">'+c.parts.map(p=>'<li><span>'+esc(p[0])+'</span><b>'+(p[1]>0?'+':'')+p[1]+'</b></li>').join('')+'</ul>'+
 '<h4>'+(ar()?'الفرضيات الخمس':'Five hypotheses')+'</h4><div class="hyp">'+HY.map(k=>'<div><span>'+esc(L(HYN[k]))+'</span><span class="cf '+c.hy[k]+'">'+(ar()?{high:'عالية',medium:'متوسطة',low:'منخفضة'}[c.hy[k]]:c.hy[k])+'</span></div>').join('')+'</div>'+
 '<h4>'+(ar()?'القواعد · MITRE ICS':'Rules · MITRE ICS')+'</h4><div class="rules">'+c.rules.map(r=>'<span>'+esc(L(r))+'</span>').join('')+'<span style="border-color:#4b3d63;color:var(--cyber)">'+esc(c.mitre)+'</span></div>'+
 '<h4>'+(ar()?'مسار التنبيه':'Alert path')+'</h4><div class="stages"><div class="on"><b>ThingsBoard</b>'+(ar()?'إنذار فوري':'alarm, immediate')+'</div><div class="'+(c.stage>=2?'on':'')+'"><b>Telegram</b>'+(ar()?'خلال 5 ثوانٍ':'within 5 s')+'</div><div class="'+(c.stage>=3?'on':'')+'"><b>'+(ar()?'التقرير':'Report')+'</b>'+(ar()?'14 قسمًا':'14 sections')+'</div></div>'+
 '<h4>'+(ar()?'خطوات للمشغّل (لا أوامر للمصنع)':'Steps for the operator (no plant commands)')+'</h4><ul class="steps">'+steps.map(s=>'<li>'+esc(L(s))+'</li>').join('')+'</ul>'+
 '<h4 style="margin-top:10px">'+(ar()?'بصمة نافذة الأدلة (SHA-256 حقيقية على بيانات محاكاة)':'Evidence window fingerprint (real SHA-256 over simulated data)')+'</h4><div class="hash">'+c.hash+'</div>'+
 (c.prev?'<p class="sdesc" style="margin-top:8px">'+(ar()?'ذاكرة الحالات: حالة مشابهة سابقة في هذه الجلسة، فأُضيف عامل التكرار.':'Case memory: a similar earlier case in this session, so the repetition factor was added.')+'</p>':'')}

/* ================= RENDER ================= */
function fmt(v,d){return isNaN(v)?'—':(+v).toFixed(d)}
function status(tag,v){const i=TAGINFO[tag];if(isNaN(v))return 'BAD';if(i[4]!=null&&v>=i[4])return 'HH';if(i[3]!=null&&v>=i[3])return 'H';if(i[6]!=null&&v<=i[6])return 'LL';if(i[5]!=null&&v<=i[5])return 'L';return 'NORMAL'}
function render(){
 const showT=$('#truth').checked;
 /* tanks show the physical truth */
 Object.keys(TANKS).forEach(k=>{const t=TANKS[k],lv=Math.min(100,k==='tk1'?S.tk1:k==='tk2'?S.tk2:S.tk3);const h=t.h*lv/100;const r=document.getElementById('liq-'+k);r.setAttribute('y',t.y+t.h-h);r.setAttribute('height',h);
  const repV=k==='tk1'?R.lt1:k==='tk2'?R.lt2:R.lt3;const g=document.getElementById('ghost-'+k);const gy=t.y+t.h-t.h*Math.min(100,repV)/100;g.setAttribute('y1',gy);g.setAttribute('y2',gy);g.setAttribute('opacity',Math.abs(repV-lv)>1.5?1:0);g.setAttribute('stroke',Math.abs(repV-lv)>1.5?'#c9a8f0':'#ffd59a');
  document.getElementById('sub-'+k).textContent=L(t.sub)});
 const on=(id,b)=>document.getElementById(id).classList.toggle('on',!!b);
 const p1=S.p1&&!S.esd,p2=S.p2&&!S.esd,flowing=(p1||p2)&&S.xv1>0;
 document.getElementById('imp-pump1').classList.toggle('run',p1);document.getElementById('imp-pump2').classList.toggle('run',p2);
 document.getElementById('st-pump1').textContent=p1?'RUN':(S.esd?'ESD':'STOP');document.getElementById('st-pump2').textContent=p2?'RUN':'STANDBY';
 on('oil-suc',flowing);on('oil-d1',flowing&&p1);on('oil-sb',flowing&&p2);on('oil-d2',flowing&&p2);on('oil-hdr',flowing);on('oil-br',S.xv2>0&&flowing);
 document.getElementById('oil-hdr').classList.toggle('fast',S.inflowBoost>0);
 document.getElementById('vb-xv1').setAttribute('fill',S.xv1>0?'#6fcf97':'#ef6b5b');document.getElementById('vb-xv2').setAttribute('fill',S.xv2>0?'#6fcf97':'#8b9aa5');
 const near=S.arduino&&S.proxReal<10;
 const lampOn=near&&!S.permit;on('beacon',lampOn);on('proxGlow',near);on('gas',S.gasSrc>20);on('puddle',S.leak||S.overflow);on('spill',S.overflow);on('esdBanner',S.esd);
 const who=document.getElementById('who');who.classList.toggle('on',S.who);who.setAttribute('transform',S.who?'translate('+(S.proxReal<10?12:-30)+',0)':'translate(-60,0)');
 const atk=document.getElementById('atk');atk.setAttribute('opacity',S.remoteCmd?1:0);
 document.getElementById('uMains').textContent=S.mains?'MAINS ON':'MAINS OFF';document.getElementById('uUps').textContent='UPS '+Math.round(S.ups)+'%';
 /* tags show the reported value */
 Object.keys(TAGS).forEach(id=>{const i=TAGINFO[id];const v=R[i[1]];let txt;
  if(id==='LS-001')txt=v?'LS-001 YES':'LS-001 no';else if(id==='XV-001'||id==='XV-002')txt=id+' '+(v>0?'OPEN':'SHUT');else txt=id+' '+fmt(v,i[2]==='%'||i[2]==='cm'||i[2]==='ppm'||i[2]==='°C'||i[2]==='A'?0:1);
  document.getElementById('tx-'+id).textContent=txt;
  const st=id==='LS-001'?(v?'HH':'NORMAL'):status(id,v);const dot=document.getElementById('dot-'+id);
  dot.setAttribute('fill',st==='NORMAL'?'#6fcf97':st==='BAD'?'#8b9aa5':st.startsWith('H')||st.startsWith('L')?(st.length===2?'#ef6b5b':'#e7a74a'):'#6fcf97');
  const g=document.getElementById('tag-'+id);g.classList.toggle('alm',st!=='NORMAL');g.classList.toggle('cy',!!(caseObj&&scen.cyTags&&scen.cyTags.includes(id)))});
 $('#clock').textContent=hhmmss(S.clock);$('#permit').textContent='PTW: '+(S.permit||(ar()?'لا يوجد':'none'));
 $('#stState').textContent=S.esd?'ESD · SHUTDOWN':S.overflow?'TK-002 OVERFLOW':(p1||p2)&&S.xv1>0?'STATION RUNNING':'TRANSFER STOPPED';
 $('#stState').style.color=S.esd||S.overflow?'#ef6b5b':(p1||p2)&&S.xv1>0?'#6fcf97':'#e7a74a';
 renderHMI(showT);drawFlow();
 if(document.getElementById('insp').classList.contains('on'))openInsp(inspTag,true);
}
function spark(k,showT){const a=hist.rep[k],b=hist.tru[k];if(!a.length)return '';const all=a.concat(showT?b:[]).filter(v=>!isNaN(v));let mn=Math.min(...all),mx=Math.max(...all);if(mx-mn<1){mn-=0.5;mx+=0.5}
 const pts=arr=>arr.map((v,i)=>isNaN(v)?null:((i/(59))*200).toFixed(1)+','+(32-((v-mn)/(mx-mn))*30).toFixed(1)).filter(Boolean).join(' ');
 return '<svg class="spark" viewBox="0 0 200 34" preserveAspectRatio="none">'+(showT?'<polyline points="'+pts(b)+'" fill="none" stroke="#ffd59a" stroke-width="1.4" stroke-dasharray="4 3" vector-effect="non-scaling-stroke"/>':'')+'<polyline points="'+pts(a)+'" fill="none" stroke="#5aa9e6" stroke-width="1.6" vector-effect="non-scaling-stroke"/></svg>'}
const FOCUSN={ft2:['FT-002','m³/h',1],tt2:['TT-002','°C',1],lt2:['LT-002','%',1],lt1:['LT-001','%',1],ft1:['FT-001','m³/h',1],pt3:['PT-003','bar',2],gt:['GT-001','ppm',0],cs:['CS-001','A',1],prox:['PLC-PROX-01','cm',1]};
function tile(label,key,unit,d,v,tv,showT,cls){return '<div class="tile '+(cls||'')+'"><div class="l"><span>'+label+'</span><span>'+unit+'</span></div><div class="v">'+fmt(v,d)+'</div>'+(showT?'<div class="tv">'+(ar()?'الحقيقة ':'truth ')+fmt(tv,d)+'</div>':'')+spark(key,showT)+'</div>'}
function renderHMI(showT){const c=caseObj,cl=c?CLS.find(x=>x[0]===c.cls):null;const fk=['lt2','ft1','pt3'].includes(scen.focus)?'ft2':scen.focus;const fN=FOCUSN[fk]||FOCUSN.tt2;
 const cyT=t=>c&&scen.cyTags&&scen.cyTags.includes(t)?'cy':'';
 const an=c?c.score:(firedRules.size?35:4);
 let h='<div><h4>'+(ar()?'ما يستقبله نظام الكشف':'What detection receives')+'</h4><div class="tiles">'+
 tile('LT-002','lt2','%',1,R.lt2,TR.lt2,showT,(status('LT-002',R.lt2)!=='NORMAL'?'alarm ':'')+cyT('LT-002'))+
 tile('FT-001','ft1','m³/h',1,R.ft1,TR.ft1,showT,cyT('FT-001'))+
 tile('PT-003','pt3','bar',2,R.pt3,TR.pt3,showT,(status('PT-003',R.pt3)!=='NORMAL'?'alarm ':'')+cyT('PT-003'))+
 tile(fN[0],'focus',fN[1],fN[2],R[fk],TR[fk],showT,(TAGINFO[fN[0]]&&TAGINFO[fN[0]][3]!=null&&status(fN[0],R[fk])!=='NORMAL'?'alarm ':'')+cyT(fN[0]==='PLC-PROX-01'?'PLC-PROX':fN[0]))+
 '</div></div><div><div class="cls"><div style="min-width:0;flex:1"><div class="mono muted" style="font-size:.64rem">'+(ar()?'المصنّف · درجة الشذوذ':'CLASSIFIER · ANOMALY SCORE')+'</div><div class="anom"><i style="width:'+an+'%"></i></div></div><span class="badge '+(cl?cl[1]:'b-ok')+'">'+(c?c.cls:(firedRules.size?(ar()?'قيد التقييم':'EVALUATING'):'NORMAL'))+'</span></div>'+
 '<h4>'+(ar()?'الحقيقي مقابل المرآة · sample_id':'Real vs mirror · sample_id')+'</h4><div class="sidw"><table class="sid"><thead><tr><th>sample_id</th><th>Arduino</th><th>Webots</th><th>Δ cm</th><th></th></tr></thead><tbody>'+
 samples.map(r=>'<tr><td>'+r.id+'</td><td>'+r.real+'</td><td>'+r.mir+'</td><td>'+r.d+'</td><td class="'+r.c+'">'+r.st+'</td></tr>').join('')+'</tbody></table></div>'+
 '<p class="mono muted" style="font-size:.62rem">'+(ar()?'5 قراءات في الثانية في المشروع؛ أبطأ هنا للمشاهدة.':'5 Hz in the project; slowed down here.')+'</p></div>';
 $('#hmi').innerHTML=h}

/* data path strip */
const FN=[['webots','Webots',X('station · 25 sensors','المحطة · 25 حساسًا'),10,12,'p1'],['ard','Arduino',X('HC-SR04 · 5 Hz','HC-SR04 · ‏5 Hz'),10,88,'p2'],['bridge','Python bridge',X('serial → MQTT + LWT','تسلسلي ← MQTT + LWT'),165,88,'p2'],['mq','Mosquitto',X('MQTT broker','وسيط MQTT'),320,50,''],['nr','Node-RED',X('15 rules · R15','15 قاعدة · R15'),475,50,''],['tb','ThingsBoard',X('4 devices','4 أجهزة'),630,50,''],['hm','QUTRAN + Hermes',X('reads every 5 s','يقرأ كل 5 ث'),785,50,''],['tg','Telegram',X('alerts','تنبيهات'),940,50,'']];
const FNPOS={};FN.forEach(n=>FNPOS[n[0]]=[n[3],n[4]]);
const ROUTES={p1:[['webots',140,34],['mq',320,72],['nr',475,72],['tb',630,72],['hm',785,72]],p2:[['ard',140,110],['bridge',165,110],['bridge',295,110],['mq',320,80],['nr',475,80],['tb',630,80],['hm',785,80]]};
function drawFlowBase(){let s='<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0,0L10,5L0,10z" fill="#3a4a56"/></marker></defs>';
 const ln=(x1,y1,x2,y2,c)=>'<line x1="'+x1+'" y1="'+y1+'" x2="'+x2+'" y2="'+y2+'" stroke="'+(c||'#3a4a56')+'" stroke-width="2" marker-end="url(#ah)"/>';
 s+=ln(140,34,318,66,'#5aa9e6')+ln(140,110,163,110,'#e2734a')+ln(295,110,318,84,'#e2734a')+ln(450,72,473,72)+ln(605,72,628,72)+ln(760,72,783,72)+ln(915,72,938,72);
 s+='<g><rect x="165" y="2" width="130" height="30" rx="6" fill="none" stroke="#6b7c88" stroke-dasharray="4 3"/><text x="230" y="15" text-anchor="middle" style="font:500 9px var(--mono)" fill="#ffd59a">🔒 ground truth file</text><text x="230" y="27" text-anchor="middle" style="font:400 8.5px var(--mono)" fill="#8b9aa5" id="gtSub">local · never published</text></g><line x1="140" y1="20" x2="163" y2="20" stroke="#6b7c88" stroke-dasharray="3 3"/>';
 FN.forEach(n=>{s+='<g><rect x="'+n[3]+'" y="'+n[4]+'" width="130" height="44" rx="8" fill="#121a20" stroke="'+(n[5]==='p1'?'#5aa9e6':n[5]==='p2'?'#e2734a':'#3a4a56')+'"/><text x="'+(n[3]+8)+'" y="'+(n[4]+18)+'" style="font:600 12px var(--body)" fill="#eaf0f3">'+n[1]+'</text><text x="'+(n[3]+8)+'" y="'+(n[4]+34)+'" style="font:400 9.5px var(--mono)" fill="#8b9aa5" class="fsub" data-k="'+n[0]+'"></text></g>'});
 s+='<g id="pk"></g>';$('#flow').innerHTML=s;labelFlow()}
function labelFlow(){document.querySelectorAll('#flow .fsub').forEach(t=>{const n=FN.find(x=>x[0]===t.dataset.k);t.textContent=L(n[2])});const g=document.getElementById('gtSub');if(g)g.textContent=ar()?'محلي · لا يُنشر أبدًا':'local · never published'}
function spawnPackets(){const tam=!!(scen.tamper||scen.r15)&&simT>=((scen.ev[0]||[0])[0]);
 if(!(scen.r15&&scen.r15.mode==='offline'&&simT>=scen.r15.at))packets.push({route:'p2',p:0,c:scen.r15&&simT>=scen.r15.at?'#c9a8f0':'#e2734a'});
 else if(simT===scen.r15.at)packets.push({route:'p2',p:0,c:'#ef6b5b',lwt:true});
 packets.push({route:'p1',p:0,c:scen.tamper&&tam?'#c9a8f0':'#5aa9e6'});
 if(caseObj&&simT%5===0)packets.push({route:'tg',p:0,c:'#e7a74a'})}
function routePts(r){if(r==='tg')return[[915,72],[940,72]];return ROUTES[r].map(x=>[x[1],x[2]])}
function posOn(pts,f){let L2=0;const seg=[];for(let i=1;i<pts.length;i++){const d=Math.hypot(pts[i][0]-pts[i-1][0],pts[i][1]-pts[i-1][1]);seg.push(d);L2+=d}let t=f*L2;for(let i=0;i<seg.length;i++){if(t<=seg[i]){const k=seg[i]?t/seg[i]:0;return[pts[i][0]+(pts[i+1][0]-pts[i][0])*k,pts[i][1]+(pts[i+1][1]-pts[i][1])*k]}t-=seg[i]}return pts[pts.length-1]}
function drawFlow(){const g=document.getElementById('pk');if(!g)return;g.innerHTML=packets.map(p=>{const [x,y]=posOn(routePts(p.route),Math.min(1,p.p));return '<circle cx="'+x.toFixed(1)+'" cy="'+y.toFixed(1)+'" r="'+(p.lwt?6:4)+'" fill="'+p.c+'"/>'+(p.lwt?'<text x="'+(x+8).toFixed(0)+'" y="'+(y-6).toFixed(0)+'" style="font:600 9px var(--mono)" fill="#ef6b5b">LWT</text>':'')}).join('')}
function animate(){packets.forEach(p=>p.p+=running?0.012*speed:0);packets=packets.filter(p=>p.p<1.02);drawFlow();requestAnimationFrame(animate)}

/* inspector */
let inspTag=null;
function openInsp(tag,silent){inspTag=tag;const i=TAGINFO[tag];const sn=SENS[i[0]];const v=R[i[1]],tv=TR[i[1]];const st=tag==='LS-001'?(v?'ALARM':'NORMAL'):status(tag,v);
 const box=$('#insp');box.innerHTML='<button class="x" type="button" aria-label="close">×</button><h5>'+tag+' · '+esc(L(sn[1]))+'</h5><p>'+esc(L(sn[4]))+'</p><dl><dt>'+(ar()?'المبلَّغ عنه':'reported')+'</dt><dd>'+(tag==='LS-001'?(v?'YES':'no'):fmt(v,2))+' '+(typeof i[2]==='string'?i[2]:'')+'</dd><dt>'+(ar()?'الحالة':'status')+'</dt><dd>'+st+(isNaN(v)?' · BAD':' · GOOD')+'</dd>'+($('#truth').checked?'<dt>'+(ar()?'الحقيقة':'truth')+'</dt><dd style="color:#ffd59a">'+(tag==='LS-001'?(tv?'YES':'no'):fmt(tv,2))+'</dd>':'')+'<dt>'+(ar()?'المكان':'location')+'</dt><dd style="font-family:var(--body)">'+esc(L(sn[2]))+'</dd></dl>';
 box.classList.add('on');box.querySelector('.x').onclick=()=>{box.classList.remove('on');document.querySelectorAll('.tag.sel').forEach(e=>e.classList.remove('sel'))};
 document.querySelectorAll('.tag.sel').forEach(e=>e.classList.remove('sel'));document.getElementById('tag-'+tag).classList.add('sel')}

/* scenario picker */
function renderScen(){const kc={ok:'b-ok',fault:'b-fault',cyber:'b-cyber',phys:'b-sec',op:'b-op'};const kn={ok:X('normal','طبيعي'),fault:X('physical fault','عطل فيزيائي'),cyber:X('cyber attack','هجوم سيبراني'),phys:X('attack on the Arduino sensor','هجوم على حساس الأردوينو'),op:X('authorised','مصرّح')};
 $('#scen').innerHTML=SC.map((s,i)=>'<button type="button" data-i="'+i+'" aria-pressed="'+(s===scen)+'"><span class="c"><span class="'+kc[s.kind]+'">'+s.code+'</span><span class="'+kc[s.kind]+'">●</span></span><span class="n">'+esc(L(s.name))+'</span><span class="t">'+esc(L(kn[s.kind]))+'</span></button>').join('');
 $('#scen').querySelectorAll('button').forEach(b=>b.onclick=()=>{scen=SC[+b.dataset.i];reset();});
 $('#sdesc').textContent=L(scen.desc)}

/* ================= ARCHITECTURE ================= */
const AN=[['webots',30,30,'Webots',X('Path 1 · twin · 25 sensors','المسار 1 · التوأم · 25 حساسًا'),X('Generates the 25 station sensors and publishes them on MQTT. Keeps the ground truth in a local file that is never published. Republishes each Arduino reading as a mirror with the same sample_id.','يولّد بيانات 25 حساسًا للمحطة وينشرها على MQTT، ويحفظ القيم الحقيقية في ملف محلي لا يُنشر، ويعيد نشر كل قراءة من الأردوينو «مرآة» بنفس sample_id.'),'p1'],
 ['ard',30,280,'Arduino HC-SR04',X('Path 2 · PLC-PROX-01','المسار 2 · PLC-PROX-01'),X('A real ultrasonic sensor beside the PLC cabinet. Measures distance 5 times per second.','حساس فوق صوتي حقيقي بجانب خزانة الـ PLC، يقيس المسافة 5 مرات في الثانية.'),'p2'],
 ['bridge',225,280,'Python bridge',X('serial → MQTT + LWT','تسلسلي ← MQTT + LWT'),X('Reads the serial port and publishes each reading with a unique sample_id, plus an LWT (“last will”) message that announces a disconnection.','يقرأ المنفذ التسلسلي وينشر كل قراءة برقم sample_id فريد، مع رسالة LWT («وصية») تعلن الانقطاع.'),'p2'],
 ['mq',385,155,'Mosquitto MQTT',X('auth per device','مصادقة لكل جهاز'),X('Delivers the Arduino reading separately to Webots and to Node-RED, and carries the station telemetry. Each device authenticates separately.','يوزّع قراءة الأردوينو على Webots وNode-RED كلٌّ على حدة، وينقل بيانات المحطة، مع مصادقة لكل جهاز.'),''],
 ['nr',580,155,'Node-RED',X('15 rules · R15','15 قاعدة · R15'),X('One sheet with 15 detection rules; R15 matches the real reading with its mirror; then classifies and forwards to ThingsBoard.','شيت واحد فيه 15 قاعدة كشف؛ وتطابق القاعدة R15 القراءة الحقيقية مع مرآتها؛ ثم يصنّف ويرسل إلى ThingsBoard.'),''],
 ['tb',775,155,'ThingsBoard',X('4 devices · alarms','4 أجهزة · إنذارات'),X('Stores everything in 4 devices (Process, Security, Health, PLC Proximity), with a dashboard and alarms.','يخزّن كل شيء في 4 أجهزة (Process وSecurity وHealth وPLC Proximity) مع لوحة وإنذارات.'),''],
 ['hm',775,300,'QUTRAN + Hermes',X('reads every 5 s','يقرأ كل 5 ث'),X('Reads ThingsBoard every 5 seconds, investigates, alerts and writes the report. Read-only.','يقرأ ThingsBoard كل 5 ثوانٍ، ويحقق، وينبّه، ويكتب التقرير. للقراءة فقط.'),''],
 ['tg',580,300,'Telegram',X('alert · report','تنبيه · تقرير'),X('Initial alert within 5 seconds, then the report link after 3–5 minutes.','تنبيه أولي خلال 5 ثوانٍ، ثم رابط التقرير بعد 3–5 دقائق.'),'']];
const AL=[['webots','mq','p1',[[205,52],[385,177]]],['mq','webots','p2m',[[385,165],[205,62]]],['ard','bridge','p2',[[205,302],[225,302]]],['bridge','mq','p2',[[395,280],[440,199]]],['mq','nr','s',[[560,177],[580,177]]],['nr','tb','s',[[755,177],[775,177]]],['tb','hm','s',[[862,199],[862,300]]],['hm','tg','s',[[775,322],[755,322]]]];
let cut={1:false,2:false},selNode='nr',apk=[];
function archDraw(){let s='<defs><marker id="ah2" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0L10,5L0,10z" fill="#5b6b77"/></marker></defs>';
 s+='<rect x="370" y="135" width="592" height="88" rx="12" fill="none" stroke="#5b4523" stroke-dasharray="6 5"/><text x="380" y="128" style="font:500 10.5px var(--mono)" fill="#e7a74a" id="sharedLbl"></text>';
 s+='<rect x="225" y="30" width="150" height="44" rx="8" fill="none" stroke="#6b7c88" stroke-dasharray="4 3"/><text x="300" y="49" text-anchor="middle" style="font:500 10.5px var(--mono)" fill="#ffd59a">🔒 ground truth</text><text x="300" y="64" text-anchor="middle" style="font:400 9.5px var(--mono)" fill="#8b9aa5" id="gtLbl"></text><line x1="205" y1="40" x2="225" y2="40" stroke="#6b7c88" stroke-dasharray="3 3"/>';
 AL.forEach(([a,b,k,p])=>{const dead=(k==='p1'&&cut[1])||((k==='p2'||k==='p2m')&&cut[2])||(k==='p2m'&&cut[1]);s+='<path class="alink '+(dead?'dead':k==='p1'?'p1':k.startsWith('p2')?'p2':'')+'" d="M'+p.map(q=>q.join(',')).join(' L')+'" marker-end="url(#ah2)"'+(k==='p2m'?' stroke-dasharray="5 4"':'')+'/>'});
 AN.forEach(n=>{const down=(n[0]==='webots'&&cut[1])||((n[0]==='ard')&&cut[2]);s+='<g class="anode'+(down?' down':'')+(selNode===n[0]?' sel':'')+'" data-n="'+n[0]+'" tabindex="0" role="button"><rect x="'+n[1]+'" y="'+n[2]+'" width="175" height="44" rx="8"'+(n[6]==='p1'?' style="stroke:#5aa9e6"':n[6]==='p2'?' style="stroke:#e2734a"':'')+'/><text x="'+(n[1]+10)+'" y="'+(n[2]+19)+'">'+n[3]+(down?' ✕':'')+'</text><text class="s" x="'+(n[1]+10)+'" y="'+(n[2]+35)+'">'+esc(L(n[4]))+'</text></g>'});
 s+='<g id="apk"></g>';
 $('#archsvg').innerHTML=s;$('#sharedLbl').textContent=ar()?'بنية مشتركة بين المصدرين':'shared by both sources';$('#gtLbl').textContent=ar()?'محلي · لا يُنشر':'local · not published';
 $('#archsvg').querySelectorAll('.anode').forEach(g=>{const go=()=>{selNode=g.dataset.n;archDraw();archInfo()};g.onclick=go;g.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();go()}}});
 $('#cut1').setAttribute('aria-pressed',cut[1]);$('#cut2').setAttribute('aria-pressed',cut[2]);archInfo()}
function archInfo(){const a=ar();let st=[];
 if(!cut[1]&&!cut[2])st.push(['b-ok',a?'المساران يعملان':'Both paths flowing',a?'بيانات المحطة والحساس الحقيقي تصلان إلى Node-RED، والمرآة مكتملة.':'Station data and the real sensor both reach Node-RED, and the mirror is complete.']);
 if(cut[1])st.push(['b-fault','MIRROR_MISSING',a?'Webots متوقف: الحساس الحقيقي يصل Node-RED مباشرة، لكن لا مرآة لمطابقته، ويُكشف صمت بيانات المحطة.':'Webots is stopped: the real sensor still reaches Node-RED directly, but there is no mirror to match it with, and station silence is detected.']);
 if(cut[2])st.push(['b-comm','SENSOR_OFFLINE',a?'الأردوينو مفصول: بيانات المحطة مستمرة، والجسر يرسل رسالة LWT («وصية») تعلن الانقطاع.':'The Arduino is unplugged: station data keeps flowing, and the bridge sends its LWT (“last will”) message announcing the loss.']);
 $('#archState').innerHTML='<h3 style="font-size:1rem;margin-bottom:8px">'+(a?'حالة النظام':'System state')+'</h3>'+st.map(x=>'<div class="stat-line" style="margin-bottom:8px"><span class="badge '+x[0]+'">'+x[1]+'</span></div><p class="sdesc" style="margin-bottom:10px">'+esc(x[2])+'</p>').join('');
 const n=AN.find(x=>x[0]===selNode);$('#archNode').innerHTML='<h3 style="font-size:1rem;margin-bottom:6px">'+n[3]+'</h3><p class="sdesc">'+esc(L(n[5]))+'</p>'}
function archAnim(){if(Math.random()<0.18){if(!cut[1])apk.push({k:0,p:0,c:'#5aa9e6'});if(!cut[2])apk.push({k:2,p:0,c:'#e2734a',next:3})}
 if(Math.random()<0.12)apk.push({k:4,p:0,c:'#c4cfd6',next:5});
 apk.forEach(p=>{p.p+=0.03;if(p.p>=1&&p.next!=null){p.k=p.next;p.p=0;p.next=p.k===3?4:p.k===4?5:p.k===5?6:p.k===6?7:null}});
 apk=apk.filter(p=>p.p<1);
 const g=document.getElementById('apk');if(g)g.innerHTML=apk.map(p=>{const [x,y]=posOn(AL[p.k][3],p.p);return '<circle cx="'+x.toFixed(1)+'" cy="'+y.toFixed(1)+'" r="4.5" fill="'+p.c+'"/>'}).join('');
 setTimeout(archAnim,60)}

/* ================= STATIC SECTIONS ================= */
function renderStatic(){
 $('#pillars').innerHTML=PILLARS.map(p=>'<div class="card2"><h3>'+esc(L(p[0]))+'</h3><p>'+esc(L(p[1]))+'</p></div>').join('');
 $('#sensRows').innerHTML=SENS.map((s,i)=>'<tr data-anchor="'+s[5]+'" style="cursor:pointer"><td class="c">'+s[0]+'</td><td>'+esc(L(s[1]))+'</td><td>'+esc(L(s[2]))+'</td><td class="c">'+esc(L(s[3]))+'</td><td>'+esc(L(s[4]))+'</td></tr>').join('');
 $('#sensRows').querySelectorAll('tr').forEach(tr=>tr.onclick=()=>{const a=tr.dataset.anchor;const tag=a.startsWith('tag-')?a.slice(4):null;document.getElementById('control').scrollIntoView({behavior:'smooth'});if(tag)setTimeout(()=>openInsp(tag),500)});
 $('#clsRows').innerHTML=CLS.map(c=>'<tr><td><span class="badge '+c[1]+'">'+c[0]+'</span></td><td>'+esc(L(c[2]))+'</td><td>'+esc(L(c[3]))+'</td></tr>').join('');
 $('#ruleGrid').innerHTML=RULES.map(r=>'<div class="rule'+(firedRules.has(r[0])?' fire':'')+'" data-r="'+r[0]+'"><b>'+r[0]+'</b><p>'+esc(L(r[1]))+'</p></div>').join('');
 $('#nrRows').innerHTML=NR.map(n=>'<div><b>'+n[0]+'</b><span>'+esc(L(n[1]))+'</span><p>'+esc(L(n[2]))+'</p></div>').join('');
 renderScTable();
 $('#capRows').innerHTML=CAPS.map(c=>'<tr><td>'+esc(L(c[0]))+'</td><td>'+esc(L(c[1]))+'</td></tr>').join('');
 $('#skills').innerHTML=SKILLS.map(g=>'<div class="sgroup"><h3>'+esc(L(g[0]))+'</h3><ul>'+g[1].map(s=>'<li><b>'+s[0]+'</b><div><code>'+esc(s[1])+'</code><span>'+esc(L(s[2]))+'</span></div></li>').join('')+'</ul></div>').join('');
 $('#alertRows').innerHTML=ALERTS.map(a=>'<tr><td>'+esc(L(a[0]))+'</td><td>'+esc(L(a[1]))+'</td><td>'+esc(L(a[2]))+'</td><td>'+esc(L(a[3]))+'</td></tr>').join('');
 $('#webRows').innerHTML=WEB.map(w=>'<li><b class="mono" style="color:var(--amber)">'+w[0]+'</b> · '+esc(L(w[1]))+'</li>').join('');
 $('#repSecs').textContent=L(REPSECS);$('#repSecs').className='sdesc';
 $('#verdicts').innerHTML=VERDICTS.map(v=>'<li><b class="mono">'+v[0]+'</b> · '+esc(L(v[1]))+'</li>').join('');
 $('#evRows').innerHTML=EVPARTS.map(e=>'<tr><td class="c">'+esc(e[0])+'</td><td>'+esc(L(e[1]))+'</td></tr>').join('');
 $('#resGrid').innerHTML=RESULTS.map(r=>'<div><b>'+r[0]+'</b><p>'+esc(L(r[1]))+'</p><small>'+(ar()?'النطاق: ':'Scope: ')+esc(L(r[2]))+'</small></div>').join('');
 $('#bfLine').innerHTML=BFLINE.map(b=>'<li><b>'+esc(L(b[0]))+'</b>'+esc(L(b[1]))+'</li>').join('');
 $('#bfRows').innerHTML=BFCMP.map(b=>'<tr><td>'+esc(L(b[0]))+'</td><td>'+esc(L(b[1]))+'</td><td>'+esc(L(b[2]))+'</td></tr>').join('');
 $('#limGrid').innerHTML=LIMS.map(l=>'<div><h3>'+esc(L(l[0]))+'</h3><p>'+esc(L(l[1]))+'</p></div>').join('');
 $('#stack').innerHTML=STACK.map(s=>'<span>'+esc(s[0])+'<i>'+esc(L(s[1]))+'</i></span>').join('');
 document.getElementById('lblTwin').textContent=ar()?'التوأم الرقمي للمحطة (Webots) · ما يحدث فعليًا':'Station digital twin (Webots) · what really happens';
 document.getElementById('lblBasin').textContent=ar()?'حوض الاحتواء':'containment basin';
 document.getElementById('lblReal').textContent=ar()?'حساس حقيقي':'REAL sensor';
 document.getElementById('lblAtk').textContent=ar()?'مصدر غير مصرّح':'unauthorised source';
 renderCalc();evidenceInit();
}
let scTab='W';
function renderScTable(){const tabs=[['W',X('10 attacks inside Webots','الهجمات العشرة داخل Webots')],['A',X('4 attacks on the Arduino sensor (R15)','الهجمات الأربعة على حساس الأردوينو (R15)')],['F',X('13 natural faults','الأعطال الطبيعية الثلاثة عشر')]];
 $('#scTabs').innerHTML=tabs.map(t=>'<button type="button" aria-pressed="'+(t[0]===scTab)+'" data-t="'+t[0]+'">'+esc(L(t[1]))+'</button>').join('');
 $('#scTabs').querySelectorAll('button').forEach(b=>b.onclick=()=>{scTab=b.dataset.t;renderScTable()});
 const a=ar();
 if(scTab==='F'){$('#scTable').innerHTML='<thead><tr><th>#</th><th>'+(a?'العطل':'Fault')+'</th></tr></thead><tbody>'+FAULTS.map(f=>'<tr><td class="c">'+f[0]+'</td><td>'+esc(L(f[1]))+'</td></tr>').join('')+'</tbody>'}
 else $('#scTable').innerHTML='<thead><tr><th>#</th><th>'+(a?'الهجوم':'Attack')+'</th><th>'+(a?'كيف بُني':'How it was built')+'</th><th>'+(a?'كيف يُكتشف':'How it is detected')+'</th><th>MITRE ICS</th></tr></thead><tbody>'+ATTACKS.filter(x=>x[5]===scTab).map(x=>'<tr'+(x[0]==='CY10'?' class="hl"':'')+'><td class="c">'+x[0]+'</td><td>'+esc(L(x[1]))+'</td><td>'+esc(L(x[2]))+'</td><td>'+esc(L(x[3]))+'</td><td class="c">'+x[4]+'</td></tr>').join('')+'</tbody>';
 $('#insiderNote').style.display=scTab==='A'?'block':'none'}

/* severity calculator */
const CF={base:'high',compromised:false,noPermit:true,cyberSame:false,offHours:true,multi:false,permit:false,rep:1};
function renderCalc(){const a=ar();const row=(k,lab,pts)=>'<label><span><input type="checkbox" data-k="'+k+'"'+(CF[k]?' checked':'')+'> '+esc(lab)+'</span><b>'+pts+'</b></label>';
 $('#calcIn').innerHTML='<label><span>'+(a?'خطورة الحالة':'Case severity')+'</span><select id="cBase"><option value="low">'+(a?'منخفضة':'low')+' · 10</option><option value="medium">'+(a?'متوسطة':'medium')+' · 30</option><option value="high">'+(a?'عالية':'high')+' · 50</option></select></label>'+
 ['compromised','noPermit','cyberSame','offHours','multi','permit'].map(k=>row(k,L(FACT[k][0]),(FACT[k][1]>0?'+':'')+FACT[k][1])).join('')+
 '<label><span>'+(a?'تكرار خلال 24 ساعة (+10 لكل مرة، حد 20)':'Repeated within 24 hours (+10 each, cap 20)')+'</span><span style="display:flex;gap:8px;align-items:center"><input type="range" min="0" max="3" step="1" id="cRep" value="'+CF.rep+'"><b id="cRepV"></b></span></label>';
 $('#cBase').value=CF.base;
 $('#calcIn').querySelectorAll('input[type=checkbox]').forEach(c=>c.onchange=()=>{CF[c.dataset.k]=c.checked;calc()});
 $('#cBase').onchange=e=>{CF.base=e.target.value;calc()};$('#cRep').oninput=e=>{CF.rep=+e.target.value;calc()};calc()}
function calc(){let v=BASE[CF.base][1];['compromised','noPermit','cyberSame','offHours','multi','permit'].forEach(k=>{if(CF[k])v+=FACT[k][1]});const rp=Math.min(20,CF.rep*10);v+=rp;v=Math.max(0,Math.min(100,v));
 $('#cRepV').textContent='+'+rp;$('#calcNum').textContent=v;const b=band(v);const e=$('#calcBand');e.textContent=b;e.className='band '+b;$('#calcMark').style.left='calc('+v+'% - 1px)'}

/* evidence: real SHA-256 over simulated data */
let chainData=null;
function evidenceInit(){const a=ar();
 $('#json').innerHTML='{\n  "case": {\n    "id": "SIM-0042",\n    "type": "SUSPECTED_CYBER",\n    "title": "LT-002 frozen while inflow continues"\n  },\n  "window": {\n    "start": "02:46:10", "incident": "03:01:10", "end": "03:04:10"\n  },\n  "history": {\n    "LT-002": [["03:01:08", 72.40], ["03:01:09", <input id="evIn" value="72.40" aria-label="editable value">], ["03:01:10", 72.40]],\n    "FT-001": [["03:01:08", 120.3], ["03:01:09", 119.6], ["03:01:10", 120.9]]\n  },\n  "first_agent_analysis": "Level flat while flow continues (R04, R07).",\n  "collected_at": "03:04:15",\n  "collector": "hermes (simulated)",\n  "sources": ["thingsboard"]\n}';
 const upd=()=>{const v=$('#evIn').value;const txt=$('#json').textContent.replace('["03:01:09", ]','["03:01:09", '+v+']');$('#jsonHash').textContent=sha256(txt)+'  evidence.json'};
 $('#evIn').oninput=upd;upd();
 if(!chainData)resetChain();else drawChain();
 $('#verify').onclick=verifyChain;$('#rechain').onclick=()=>{resetChain();$('#vres').textContent=''}}
function resetChain(){const ev=['03:01:08 R04 LT-002 frozen','03:01:09 R07 mass balance broken','03:01:10 classifier SUSPECTED_CYBER','03:01:11 incident opened','03:01:15 Telegram alert sent'];let prev='0'.repeat(64);
 chainData=ev.map((e,i)=>{const h=sha256(i+'|'+e+'|'+prev);const o={i,e,prev,h};prev=h;return o});drawChain()}
function drawChain(){$('#chain').innerHTML=chainData.map((b,i)=>'<div class="blk" id="blk'+i+'"><span class="n">#'+i+'</span><div><input value="'+esc(b.e)+'" data-i="'+i+'" aria-label="event '+i+'"><div class="h">prev '+b.prev.slice(0,16)+'… · hash '+b.h.slice(0,16)+'…</div></div><span class="mono muted" style="font-size:.66rem">SHA-256</span></div>').join('');
 $('#chain').querySelectorAll('input').forEach(inp=>inp.oninput=()=>{chainData[+inp.dataset.i].e=inp.value;$('#vres').textContent=ar()?'السجل تغيّر. اضغط «تحقق من السلسلة».':'An entry changed. Press “Verify chain”.';$('#vres').style.color='var(--warn)'})}
function verifyChain(){let prev='0'.repeat(64),bad=-1;chainData.forEach((b,i)=>{const h=sha256(i+'|'+b.e+'|'+prev);document.getElementById('blk'+i).classList.toggle('bad',bad>=0||h!==b.h||b.prev!==prev);if(bad<0&&(h!==b.h||b.prev!==prev))bad=i;prev=b.h});
 const r=$('#vres');if(bad<0){r.textContent=ar()?'✓ السلسلة سليمة: كل بصمة تطابق محتواها والبصمة السابقة.':'✓ Chain intact: every hash matches its content and the previous hash.';r.style.color='var(--ok)'}
 else{r.textContent=(ar()?'✗ انكسرت السلسلة عند السجل #':'✗ Chain broken at entry #')+bad+(ar()?': المحتوى لا يطابق البصمة المختومة، وكل ما بعده يفقد الثقة.':': the content no longer matches its sealed hash, and everything after it can no longer be trusted.');r.style.color='var(--bad)'}}

/* ================= WIRING ================= */
function init(){SC.forEach(s=>s.ev.sort((a,b)=>a[0]-b[0]));drawPlant();drawFlowBase();scen=SC[0];reset();renderStatic();archDraw();archAnim();animate();
 $('#run').onclick=start;$('#pause').onclick=()=>{if(running)stop();else if(simT>0&&simT<scen.dur)start()};$('#reset').onclick=()=>reset();
 $('#speed').onclick=()=>{speed=speed===1?4:1;$('#speed').textContent='×'+speed;if(running){clearInterval(timer);timer=setInterval(step,400/speed)}};
 $('#truth').onchange=()=>render();
 $('#cut1').onclick=()=>{cut[1]=!cut[1];archDraw()};$('#cut2').onclick=()=>{cut[2]=!cut[2];archDraw()};$('#cutR').onclick=()=>{cut={1:false,2:false};archDraw()};
 $('#calcEx').onclick=()=>{Object.assign(CF,{base:'high',compromised:false,noPermit:true,cyberSame:false,offHours:true,multi:false,permit:false,rep:1});renderCalc()};
 document.addEventListener('langchange',()=>{redrawLog();renderStatic();renderScen();render();renderCase();labelFlow();archDraw()});
}
document.addEventListener('DOMContentLoaded',init);
})();
