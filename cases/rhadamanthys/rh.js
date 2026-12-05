/* Renderers for the Rhadamanthys case page. Pure display logic over window.RH; nothing here runs or rebuilds malware. */
(function(){
const $=s=>document.querySelector(s),L=o=>window.CL(o),E=s=>window.cesc(s);
const ar=()=>window.LANG==='ar',U=(en,a)=>ar()?a:en;
const R=window.RH,fmt=n=>n.toLocaleString('en-US');
let stage=0,allStages=false,padMode='del',api=6,injStep=1,fsel='a3x',tsel='attr',tcpS='all',tcpScale='lin',iocCat='all',tlSel=0;
const evBtns=ids=>ids&&ids.length?'<div class="evrow">'+ids.map(id=>'<button class="copy" type="button" data-ev="'+id+'">'+U('evidence','الدليل')+' · '+id+' · '+U('p. ','ص ')+CASE.evidence[id].page+'</button>').join('')+'</div>':'';

function top(){
  $('#caseId').textContent=window.RH_CASE_NO;
  $('#caseInfo').innerHTML=R.caseInfo.map(r=>'<div><dt>'+E(L(r[0]))+'</dt><dd>'+E(L(r[1]))+'</dd></div>').join('');
  $('#hls').innerHTML=R.highlights.map(h=>'<a class="hl" href="'+h.h+'" style="--c:'+h.c+'"><span class="n">'+h.n+'</span><b>'+E(L(h.t))+'</b><p>'+E(L(h.p))+'</p><span class="go">'+U('Open section ↓','افتح القسم ↓')+'</span></a>').join('');
  $('#chainLine').innerHTML=R.chain.map(c=>'<span>'+E(L(c))+'</span>').join('<i>'+(ar()?'←':'→')+'</i>');
}

function stageHTML(s,i){
  const th=s.ev.length?'<div class="thumbs">'+s.ev.map(id=>evThumb(id)).join('')+'</div>':'<p style="color:var(--muted);font-size:.85rem">'+U('No screenshot: this stage comes from the case data.','لا توجد لقطة: هذه المرحلة مأخوذة من بيانات القضية.')+'</p>';
  return '<article class="stage" id="stg'+i+'"><div style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;align-items:baseline"><span class="k">'+U('Stage','المرحلة')+' '+(i+1)+' / 10 · '+E(L(s.t))+'</span>'+(s.chips.length?'<div class="evrow">'+s.chips.map(c=>'<code>'+E(c)+'</code>').join('')+'</div>':'')+'</div>'+
  '<div class="q">'+E(L(s.q))+'</div>'+th+
  '<div class="s4"><div class="o"><h4>'+U('What the team observed','ما لاحظه الفريق')+'</h4><ul>'+s.o.map(x=>'<li>'+E(L(x))+'</li>').join('')+'</ul></div>'+
  '<div class="i"><h4>'+U('Interpretation','التفسير')+'</h4><p>'+E(L(s.i))+'</p></div>'+
  '<div class="c"><h4>'+U('Conclusion','الاستنتاج')+'</h4><p>'+E(L(s.c))+'</p></div>'+
  '<div class="n"><h4>'+U('What this cannot prove','ما لا يمكن إثباته')+'</h4><ul>'+s.n.map(x=>'<li>'+E(L(x))+'</li>').join('')+'</ul></div></div></article>';
}
function journey(){
  $('#steps').innerHTML=R.stages.map((s,i)=>'<button type="button" data-st="'+i+'" aria-pressed="'+(!allStages&&i===stage)+'" class="'+(i<stage?'done':'')+'"><span>'+String(i+1).padStart(2,'0')+'</span><b>'+E(L(s.t))+'</b></button>').join('');
  $('#stage').innerHTML=allStages?R.stages.map(stageHTML).join(''):stageHTML(R.stages[stage],stage)+
    '<div style="display:flex;justify-content:space-between;margin-top:10px"><button class="btn sm" type="button" data-mv="-1"'+(stage?'':' disabled')+'>'+U('← Previous','السابق →')+'</button><button class="btn sm" type="button" data-mv="1"'+(stage<9?'':' disabled')+'>'+U('Next stage →','المرحلة التالية ←')+'</button></div>';
  $('#allStages').textContent=allStages?U('Show one stage at a time','اعرض مرحلة واحدة كل مرة'):U('Show all ten stages','اعرض المراحل العشر كلها');
}

function padding(){
  const D=950651898,P=32101434,pct=P/D*100;
  $('#padCtl').innerHTML=[['del',U('As delivered','كما سُلِّم')],['clean',U('After removing padding','بعد إزالة الحشو')]].map(b=>'<button type="button" data-pad="'+b[0]+'" aria-pressed="'+(padMode===b[0])+'">'+b[1]+'</button>').join('');
  const del=padMode==='del';
  $('#padReal').style.width=del?Math.max(pct,1.2)+'%':'100%';
  $('#padL').textContent=del?fmt(P)+' B':'32,101,434 B · 100%';
  $('#padR').textContent=del?fmt(D-P)+' B '+U('padding','حشو'):'';
  $('#padTxt').innerHTML=del?U('Of 950,651,898 bytes, only 32,101,434 (<b>≈3.4%</b>) remain after removing the null-byte padding; the other <b>918,550,464 bytes (≈96.6%)</b> are padding. Size limits in many scanners and upload services make such a file easy to skip.','من 950,651,898 بايت لا يبقى بعد إزالة الحشو إلا 32,101,434 (<b>نحو 3.4%</b>)، أما <b>918,550,464 بايت (نحو 96.6%)</b> فحشو. حدود الحجم في كثير من الماسحات وخدمات الرفع تجعل مثل هذا الملف سهل التجاوز.'):U('The processed file the team analysed: 32,101,434 bytes, a new SHA-256, and 41/71 detections on VirusTotal.','الملف المعالَج الذي حلّله الفريق: 32,101,434 بايت، ببصمة SHA-256 جديدة، و41/71 كشفًا في VirusTotal.');
  $('#hashCards').innerHTML=[
    [U('As delivered','كما سُلِّم'),'950,651,898 B','cb0d93731fcdf83c28b4debe3556c12270196ca4aadc04385ed6959d865a4c76','Item not found',U('The padded original was not found on VirusTotal.','الملف الأصلي المحشو غير موجود في VirusTotal.')],
    [U('After removing padding','بعد إزالة الحشو'),'32,101,434 B','eae2f1b0f822cd81954fb2d6237d0a8dbf8e8b759912561ce1c00862c552d02d','41/71',U('trojan.nsis/badcab; vendor labels differ (e.g. Lumma, DarkGate) and are not enough to name the family.','trojan.nsis/badcab؛ تسميات المحركات مختلفة (مثل Lumma وDarkGate) ولا تكفي لتحديد العائلة.')]
  ].map(c=>'<div class="hcard"><span class="k">'+c[0]+'</span><h4 class="mono">'+c[1]+'</h4><div class="h">SHA-256 '+c[2]+'</div><div class="vt">'+c[3]+'</div><small>'+c[4]+'</small></div>').join('');
}

const NW=210,NH=56;
function fgraph(){
  const nodes=Object.fromEntries(R.files.map(f=>[f.id,f]));
  const cx=f=>f.x+NW/2,cy=f=>f.y+NH/2;
  let s='<defs><marker id="fa" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0L10,5L0,10z" fill="#6b5249"/></marker></defs>';
  R.fedges.forEach(e=>{const a=nodes[e[0]],b=nodes[e[1]];let x1=cx(a),y1=cy(a),x2=cx(b),y2=cy(b);
    if(Math.abs(y1-y2)<5){if(a.x<b.x){x1=a.x+NW;x2=b.x}else{x1=a.x;x2=b.x+NW}}else if(Math.abs(x1-x2)<5){y1=a.y+NH;y2=b.y}else{y1=a.y+NH;y2=b.y}
    s+='<line class="fe" x1="'+x1+'" y1="'+y1+'" x2="'+x2+'" y2="'+y2+'" marker-end="url(#fa)"/><text class="fel" text-anchor="'+(Math.abs(y1-y2)<5?'middle':'start')+'" x="'+((x1+x2)/2+(Math.abs(y1-y2)<5?0:8))+'" y="'+((y1+y2)/2-7)+'">'+E(L(e[2]))+'</text>'});
  R.files.forEach(f=>{s+='<g class="fn'+(f.rec?' rec':'')+(f.id===fsel?' sel':'')+'" data-f="'+f.id+'" tabindex="0" role="button" aria-label="'+f.n+'"><rect x="'+f.x+'" y="'+f.y+'" width="'+NW+'" height="'+NH+'" rx="9"/><text x="'+(f.x+12)+'" y="'+(f.y+23)+'">'+E(f.n)+'</text><text class="t" x="'+(f.x+12)+'" y="'+(f.y+42)+'">'+E(L(f.t))+'</text></g>'});
  $('#fgsvg').innerHTML=s;
  const f=nodes[fsel];
  $('#fdet').innerHTML='<div><span class="k">'+E(f.n)+(f.rec?' · '+U('rebuilt during the investigation','أُعيد بناؤه أثناء التحقيق'):'')+'</span><p style="margin-top:6px;color:var(--soft);font-size:.92rem">'+E(L(f.d))+'</p></div><div><dl class="kvg"><div><dt>'+U('Extension suggests','يوحي الامتداد')+'</dt><dd>'+E(L(f.ext))+'</dd></div><div><dt>'+U('Actual type','النوع الفعلي')+'</dt><dd>'+E(L(f.real))+'</dd></div></dl><div style="margin-top:8px">'+evBtns(f.ev)+'</div></div>';
  $('#ftRows').innerHTML=R.files.map(f=>'<tr><td><code>'+E(f.n)+'</code></td><td>'+E(L(f.ext))+'</td><td>'+E(L(f.real))+'</td><td>'+E(L(f.role))+'</td></tr>').join('');
}

function re(){
  $('#rePath').innerHTML=R.repath.map(r=>'<div><b>'+E(r.b)+'</b><p>'+E(L(r.p))+'</p></div>').join('');
  $('#apiList').innerHTML=R.apis.map((a,i)=>'<button type="button" data-api="'+i+'" aria-pressed="'+(i===api)+'">'+a.n+'<i>'+(a.s?U('step ','خطوة ')+a.s:U('recon','استطلاع'))+'</i></button>').join('');
  const a=R.apis[api];
  $('#apiDet').innerHTML='<span class="k">'+(a.s?U('Injection step ','خطوة الحقن ')+a.s+' / 7':U('Discovery','الاستكشاف'))+'</span><h3>'+a.n+'</h3><dl><dt>'+U('What it does','وظيفتها العامة')+'</dt><dd>'+E(L(a.g))+'</dd><dt>'+U('Evidence in the report','الدليل في التقرير')+'</dt><dd>'+E(L(a.e))+'</dd><dt>'+U('Why it matters','أهميتها للمحقق')+'</dt><dd>'+E(L(a.w))+'</dd></dl>'+evBtns(a.ev);
  injStep=a.s;inject();
  $('#techs').innerHTML=R.techs.map(t=>'<div><span class="pill p-'+t.v+'">'+E(L(t.l))+'</span><h4>'+E(L(t.h))+'</h4><p>'+E(L(t.p))+'</p></div>').join('');
}
function inject(){
  /* static, non-executable illustration of the sequence recovered from code */
  const lbl=['recon','CreateProcessW','VirtualAllocExNuma','NtWriteVirtualMemory','GetThreadContext','NtSetContextThread','NtProtectVirtualMemory','NtResumeThread'];
  let s='<rect x="20" y="20" width="250" height="250" rx="14" fill="#20150f" stroke="#4a352d"/><text x="40" y="48" fill="#f7ebe6" font-family="IBM Plex Mono" font-size="13" font-weight="600">AutoIt process (Armed.scr)</text>'+
  '<rect x="40" y="70" width="210" height="60" rx="8" fill="#2a1c17" stroke="#6b5249"/><text x="54" y="96" fill="#d9c3bb" font-family="IBM Plex Mono" font-size="11">local PE buffer</text><text x="54" y="114" fill="#8f766d" font-family="IBM Plex Mono" font-size="10">SizeOfHeaders, sections</text>'+
  '<rect x="40" y="150" width="210" height="100" rx="8" fill="#2a1c17" stroke="#6b5249"/><text x="54" y="176" fill="#d9c3bb" font-family="IBM Plex Mono" font-size="11">decoded API names</text><text x="54" y="194" fill="#8f766d" font-family="IBM Plex Mono" font-size="10">HUGHES → ntdll / kernel32</text>'+
  '<rect x="730" y="20" width="250" height="250" rx="14" fill="#20150f" stroke="#d98b9a" stroke-dasharray="6 5"/><text x="750" y="48" fill="#f7ebe6" font-family="IBM Plex Mono" font-size="13" font-weight="600">new process (suspended)</text><text x="750" y="66" fill="#8f766d" font-family="IBM Plex Mono" font-size="10">CREATE_SUSPENDED | NO_WINDOW</text>'+
  '<rect x="750" y="90" width="210" height="70" rx="8" fill="'+(injStep>=3?'#4a2a30':'#2a1c17')+'" stroke="#6b5249"/><text x="764" y="116" fill="#d9c3bb" font-family="IBM Plex Mono" font-size="11">allocated memory</text><text x="764" y="134" fill="#8f766d" font-family="IBM Plex Mono" font-size="10">'+(injStep>=3?'PE written (100-byte chunks)':'reserved, empty')+'</text>'+
  '<rect x="750" y="180" width="210" height="70" rx="8" fill="'+(injStep>=5?'#4a2a30':'#2a1c17')+'" stroke="#6b5249"/><text x="764" y="206" fill="#d9c3bb" font-family="IBM Plex Mono" font-size="11">main thread</text><text x="764" y="224" fill="#8f766d" font-family="IBM Plex Mono" font-size="10">'+(injStep>=7?'resumed':injStep>=5?'context changed':'suspended')+'</text>';
  for(let i=0;i<8;i++){const x=315+i*55,y=i%2?190:110;
    s+='<g class="inj-s'+(i===injStep?' on':'')+'" data-inj="'+i+'" role="button" tabindex="0" aria-label="'+lbl[i]+'"><circle cx="'+x+'" cy="'+y+'" r="17"/><text class="n" x="'+x+'" y="'+(y+4)+'" text-anchor="middle" fill="#f7ebe6" font-family="IBM Plex Mono" font-size="12" font-weight="600">'+i+'</text><text x="'+x+'" y="'+(i%2?y+34:y-26)+'" text-anchor="middle" fill="#b89c93" font-family="IBM Plex Mono" font-size="9">'+lbl[i].replace('Virtual','V.').replace('Thread','Thr.')+'</text></g>';
    if(i<7)s+='<line x1="'+(x+15)+'" y1="'+y+'" x2="'+(x+40)+'" y2="'+((i+1)%2?110:190)+'" stroke="#6b5249" stroke-width="1.4"/>'}
  s+='<path d="M270,145 C290,145 290,110 298,110" fill="none" stroke="#6b5249"/><path d="M700,190 C715,190 715,145 730,145" fill="none" stroke="#6b5249"/>';
  $('#injsvg').innerHTML=s;
  $('#injNote').innerHTML='<b style="color:var(--tag)">'+injStep+'</b> · '+E(L(R.inj[injStep]))+'';
}

function network(){
  $('#netStats').innerHTML=R.netStats.map(n=>'<div><b>'+n[0]+'</b><span>'+E(L(n[1]))+'</span></div>').join('');
  const X=t=>60+t/88.7*880,rep={0:39,1:74,2:84};
  let s='<line x1="60" y1="180" x2="940" y2="180" stroke="#4a352d"/>';
  [0,10,20,30,40,50,60,70,80,88.7].forEach(t=>{s+='<line x1="'+X(t)+'" y1="176" x2="'+X(t)+'" y2="184" stroke="#6b5249"/><text x="'+X(t)+'" y="200" text-anchor="middle" fill="#8f766d" font-family="IBM Plex Mono" font-size="10">+'+t+'s</text>'});
  s+='<text x="60" y="216" fill="#8f766d" font-family="IBM Plex Mono" font-size="10">12:08:13</text><text x="940" y="216" text-anchor="end" fill="#8f766d" font-family="IBM Plex Mono" font-size="10">12:09:42</text>';
  /* stream 0 span read from the Wireshark screenshots (frame 3 → RST ≈ +41.1 s) */
  s+='<rect x="'+X(0)+'" y="34" width="'+(X(41.1)-X(0))+'" height="10" rx="4" fill="#7cc7d9" opacity=".35"/><text x="'+X(0)+'" y="28" fill="#7cc7d9" font-family="IBM Plex Mono" font-size="10">stream 0 · frames 3 → 2055 (RST ≈ +41.1 s) · Wireshark screenshots</text>';
  s+='<rect x="'+X(83.577)+'" y="54" width="'+(X(88.7)-X(83.577))+'" height="10" rx="4" fill="#7cc7d9" opacity=".35"/><text x="'+(X(83.577)-6)+'" y="63" text-anchor="end" fill="#7cc7d9" font-size="10">stream 2 · SYN +83.577 s</text>';
  R.streams.forEach((st,i)=>{const x=X(rep[st.s]),y=100+i*26;
    s+='<g class="tlm'+(tlSel===i?' on':'')+'" data-tl="'+i+'" role="button" tabindex="0" aria-label="Stream '+st.s+'"><rect x="'+(x-200)+'" y="'+(y-12)+'" width="212" height="'+(192-y)+'" fill="transparent" pointer-events="all"/><line x1="'+x+'" y1="'+y+'" x2="'+x+'" y2="180" stroke="#d98b9a" stroke-dasharray="2 3"/><circle cx="'+x+'" cy="'+y+'" r="8" fill="#d98b9a"/><text x="'+(x-12)+'" y="'+(y+4)+'" text-anchor="end" fill="#f7ebe6" font-size="11">Stream '+st.s+' · '+st.tm+(st.s===0?' ?':'')+' EDT</text></g>'});
  $('#tlsvg').innerHTML=s;
  const st=R.streams[tlSel];
  $('#tlDet').innerHTML='<div><span class="k">Stream '+st.s+' · '+st.tm+' EDT · '+U('client port ','منفذ العميل ')+st.port+' → 443</span><p style="margin-top:6px;color:var(--soft);font-size:.92rem">'+E(L(st.d))+'</p><p class="mono" style="font-size:.74rem;color:var(--muted);margin-top:6px">'+E(L(st.f))+'</p>'+evBtns(st.ev)+'</div>'+
   '<div><p style="font-size:.84rem;color:var(--soft)">'+(st.s===0?U('Start time to be confirmed against the original PCAP (see limitations).','وقت البداية يُؤكَّد بعد مراجعة PCAP الأصلي (انظر الحدود).'):st.s===2?U('Matches the screenshots: SYN at +83.577 s ≈ 12:09:37.','يطابق اللقطات: SYN عند 83.577 ث ≈ 12:09:37.'):'')+'</p></div>';
}

function tcp(){
  const rows=R.tcp.filter(r=>tcpS==='all'||r.s==+tcpS),max=Math.max(...rows.map(r=>r.cap));
  $('#tcpCtl').innerHTML=[['all',U('All streams','كل الجلسات')],['0','Stream 0'],['1','Stream 1'],['2','Stream 2']].map(b=>'<button type="button" data-tcp="'+b[0]+'" aria-pressed="'+(tcpS===b[0])+'">'+b[1]+'</button>').join('')+
    '<span style="flex:1"></span>'+[['lin',U('Linear','خطي')],['log',U('Log scale','لوغاريتمي')]].map(b=>'<button type="button" data-sc="'+b[0]+'" aria-pressed="'+(tcpScale===b[0])+'">'+b[1]+'</button>').join('');
  const w=v=>v<=0?0:tcpScale==='log'?Math.log10(v)/Math.log10(max)*100:v/max*100;
  const dir=d=>d==='c2s'?U('host → server','الجهاز ← الخادم'):U('server → host','الخادم ← الجهاز');
  const bar=(v,c,l)=>'<div class="bline"><div class="tr" title="'+l+'"><i style="width:'+w(v)+'%;background:'+c+'"></i></div><span>'+fmt(v)+'</span></div>';
  $('#tcpBars').innerHTML='<div class="plegend"><span><i style="background:#8f766d"></i>'+U('captured','الملتقط')+'</span><span><i style="background:var(--tag)"></i>'+U('unique','الفريد')+'</span><span><i style="background:var(--no)"></i>'+U('repeated','المكرر')+'</span></div>'+
    rows.map(r=>'<div class="brow"><div class="l">Stream '+r.s+'<br>'+dir(r.dir)+'</div><div class="bstack">'+bar(r.cap,'#8f766d','captured')+bar(r.uni,'var(--tag)','unique')+bar(r.rep,'var(--no)','repeated')+'</div></div>').join('');
  $('#tcpTot').innerHTML=[['2,175,045',U('unique bytes, server → host','بايت فريدة من الخادم إلى الجهاز')],['193,684',U('unique bytes, host → server','بايت فريدة من الجهاز إلى الخادم')],['2,368,729',U('total unique bytes','إجمالي البايتات الفريدة')],['238,656',U('repeated bytes, all in stream 0 (server → host)','بايت مكررة، كلها في الجلسة 0 من الخادم')]].map(t=>'<div><b>'+t[0]+'</b><span>'+t[1]+'</span></div>').join('');
  $('#tcpRows').innerHTML=R.tcp.map(r=>'<tr><td>'+r.s+'</td><td>'+dir(r.dir)+'</td><td class="mono">'+fmt(r.cap)+'</td><td class="mono">'+fmt(r.uni)+'</td><td class="mono">'+fmt(r.rep)+'</td><td class="mono">'+r.r+'</td></tr>').join('');
  $('#ackNotes').innerHTML=R.acks.map(a=>'<li>'+E(L(a))+'</li>').join('');
  $('#tcpNo').innerHTML=R.tcpNo.map(a=>'<li>'+E(L(a))+'</li>').join('');
  /* schematic of the method, not real packets */
  const segs=[[40,180,0],[180,330,0],[260,420,1],[420,560,0],[480,600,1],[600,760,0]];
  let s='<text x="20" y="18" fill="#8f766d" font-family="IBM Plex Mono" font-size="10">'+U('schematic: how overlapping [seq, seq+len) ranges are merged','مخطط توضيحي: كيف تُدمج النطاقات المتداخلة [seq, seq+len)')+'</text>';
  segs.forEach((g,i)=>{s+='<rect x="'+g[0]+'" y="'+(30+(i%3)*18)+'" width="'+(g[1]-g[0])+'" height="12" rx="3" fill="'+(g[2]?'#f07a7a':'#8f766d')+'" opacity=".8"/>'});
  s+='<text x="780" y="52" fill="#b89c93" font-family="IBM Plex Mono" font-size="10">'+U('segments + retransmissions','مقاطع + إعادة إرسال')+'</text><rect x="40" y="100" width="720" height="14" rx="3" fill="#d98b9a"/><text x="780" y="111" fill="#b89c93" font-family="IBM Plex Mono" font-size="10">'+U('union = unique bytes','الاتحاد = البايتات الفريدة')+'</text><text x="40" y="140" fill="#8f766d" font-family="IBM Plex Mono" font-size="10">'+U('summing segment lengths counts the red overlaps twice','جمع أطوال المقاطع يحسب التداخل الأحمر مرتين')+'</text>';
  $('#seqsvg').innerHTML=s;
}

function cert(){
  $('#certDl').innerHTML=R.cert.map(c=>'<dt>'+c[0]+'</dt><dd'+(c[2]?' class="hl"':'')+'>'+E(typeof c[1]==='string'?c[1]:L(c[1]))+'</dd>').join('');
  $('#certMatch').innerHTML=R.certMatch.map(m=>'<div class="mrow'+(m[2]?' vt':'')+'"><span class="tick">✓</span><span>'+E(L(m[0]))+'</span><span class="pill '+(m[2]?'p-ti':'p-conf')+'">'+m[1]+'</span></div>').join('')+
    '<p style="font-size:.8rem;color:var(--muted)">SHA-1 80906717e4c4eee3543de73ad0b389068268bd1b</p>';
}

function ti(){
  const N=Object.fromEntries(R.tinodes.map(n=>[n.id,n])),H=58,c=n=>[n.x+n.w/2,n.y+H/2];
  let s='';
  R.tiedges.forEach(e=>{const a=N[e[0]],b=N[e[1]];const[x1,y1]=c(a),[x2,y2]=c(b);
    s+='<line class="te '+e[2]+'" x1="'+x1+'" y1="'+y1+'" x2="'+x2+'" y2="'+y2+'"/>';
    const f=e[4]||.5,mx=x1+(x2-x1)*f,my=y1+(y2-y1)*f;s+='<rect x="'+(mx-64)+'" y="'+(my-9)+'" width="128" height="17" rx="4" fill="#1b1210" opacity=".9"/><text class="tel" x="'+mx+'" y="'+(my+3)+'" text-anchor="middle">'+E(L(e[3]))+'</text>'});
  R.tinodes.forEach(n=>{s+='<g class="tn'+(n.id===tsel?' sel':'')+'" data-ti="'+n.id+'" role="button" tabindex="0" aria-label="'+E(L(n.n))+'"><rect x="'+n.x+'" y="'+n.y+'" width="'+n.w+'" height="'+H+'" rx="10" fill="#20150f" stroke="'+n.c+'"/><text x="'+(n.x+12)+'" y="'+(n.y+24)+'">'+E(L(n.n))+'</text><text class="s" x="'+(n.x+12)+'" y="'+(n.y+43)+'">'+E(typeof n.s==='string'?n.s:L(n.s))+'</text></g>'});
  $('#tisvg').innerHTML=s;
  const n=N[tsel],rel=R.tiedges.filter(e=>e[0]===tsel||e[1]===tsel);
  const kind={d:['p-conf',U('direct evidence','دليل مباشر')],t:['p-ti',U('TI association','ارتباط استخباراتي')],x:['p-no',U('not established','غير مثبت')]};
  $('#tiDet').innerHTML='<div><span class="k">'+E(L(n.n))+'</span><p style="margin-top:6px;color:var(--soft);font-size:.92rem">'+E(L(n.d))+'</p></div><div style="display:grid;gap:6px">'+rel.map(e=>'<div class="mrow" style="grid-template-columns:1fr auto"><span>'+E(L(N[e[0]].n))+' — '+E(L(e[3]))+' — '+E(L(N[e[1]].n))+'</span><span class="pill '+kind[e[2]][0]+'">'+kind[e[2]][1]+'</span></div>').join('')+'</div>';
  $('#vtRows').innerHTML=R.vt.map(v=>'<tr><td><code>'+E(typeof v[0]==='string'?v[0]:L(v[0]))+'</code></td><td class="mono"><b>'+v[1]+'</b></td><td>'+E(L(v[2]))+(v[3]?' <button class="copy" type="button" data-ev="'+v[3]+'">'+v[3]+'</button>':'')+'</td></tr>').join('');
}

function mitre(){
  const conf={H:['p-conf',U('High','عالية')],M:['p-inf',U('Medium','متوسطة')]};
  const ob={obs:['p-conf',U('Observed in files','مرصود في الملفات')],code:['p-inf',U('Inferred from code','مستنتج من الكود')],inf:['p-ti',U('Inferred','مستنتج')]};
  $('#miRows').innerHTML=R.mitre.map(m=>'<tr><td class="mono"><b>'+m[0]+'</b></td><td>'+E(L(m[1]))+'</td><td>'+E(L(m[2]))+'</td><td>'+E(typeof m[3]==='string'?m[3]:L(m[3]))+'</td><td><span class="pill '+conf[m[4]][0]+'">'+conf[m[4]][1]+'</span></td><td><span class="pill '+ob[m[5]][0]+'">'+ob[m[5]][1]+'</span></td></tr>').join('')+
    '<tr><td colspan="6" style="color:var(--muted);font-size:.84rem">'+E(L(R.mitreNo))+' '+U('All rows are additional analysis (not in the report).','كل الصفوف تحليل إضافي (غير موجود في التقرير).')+'</td></tr>';
}

function iocs(){
  const q=($('#iocQ').value||'').toLowerCase();
  $('#iocQ').placeholder=U('Search value or context…','ابحث في القيمة أو السياق…');
  $('#iocF').innerHTML=[['all',U('All','الكل')]].concat(Object.entries(R.iocCats).map(([k,v])=>[k,L(v)])).map(b=>'<button type="button" data-ic="'+b[0]+'" aria-pressed="'+(iocCat===b[0])+'">'+E(b[1])+'</button>').join('');
  const rows=R.iocs.filter(r=>(iocCat==='all'||r[0]===iocCat)&&(!q||(r[1]+' '+L(r[2])+' '+L(R.iocCats[r[0]])).toLowerCase().includes(q)));
  $('#iocRows').innerHTML=rows.length?rows.map(r=>'<tr><td>'+E(L(R.iocCats[r[0]]))+'</td><td><code>'+E(r[1])+'</code></td><td>'+E(L(r[2]))+'</td><td><button class="copy" type="button" data-copy="'+E(r[1])+'">'+U('copy','نسخ')+'</button></td></tr>').join(''):'<tr><td colspan="4" style="color:var(--muted)">'+U('No match.','لا نتائج.')+'</td></tr>';
}

function end(){
  $('#findGrid').innerHTML=R.findings.map(f=>'<div class="'+f.c+'"><h3>'+E(L(f.h))+'</h3><ul>'+f.i.map(x=>'<li>'+E(L(x))+'</li>').join('')+'</ul></div>').join('');
  $('#recs').innerHTML=R.recs.map(r=>'<li>'+E(L(r))+'</li>').join('');
  $('#skillTags').innerHTML=R.skills.map(s=>'<span>'+s+'</span>').join('');
  $('#toolTags').innerHTML=R.tools.map(t=>'<span>'+E(t[0])+'<i>'+E(L(t[1]))+'</i></span>').join('');
}

window.renderCasePage=function(){top();journey();padding();fgraph();re();network();tcp();cert();ti();mitre();iocs();end()};

document.addEventListener('click',e=>{
  const g=(a)=>e.target.closest('['+a+']');let b;
  if(b=g('data-st')){allStages=false;stage=+b.dataset.st;journey();$('#stage').scrollIntoView({block:'nearest',behavior:'smooth'})}
  else if(b=g('data-mv')){stage=Math.max(0,Math.min(9,stage+(+b.dataset.mv)));journey();$('#steps').scrollIntoView({block:'nearest'})}
  else if(e.target.id==='allStages'){allStages=!allStages;journey()}
  else if(b=g('data-pad')){padMode=b.dataset.pad;padding()}
  else if(b=g('data-f')){fsel=b.dataset.f;fgraph()}
  else if(b=g('data-api')){api=+b.dataset.api;re()}
  else if(b=g('data-inj')){injStep=+b.dataset.inj;api=Math.max(0,R.apis.findIndex(a=>a.s===injStep));re()}
  else if(b=g('data-tl')){tlSel=+b.dataset.tl;network()}
  else if(b=g('data-tcp')){tcpS=b.dataset.tcp;tcp()}
  else if(b=g('data-sc')){tcpScale=b.dataset.sc;tcp()}
  else if(b=g('data-ti')){tsel=b.dataset.ti;ti()}
  else if(b=g('data-ic')){iocCat=b.dataset.ic;iocs()}
  else if(b=g('data-copy')){const v=b.dataset.copy,done=()=>{b.textContent=U('copied','نُسخ');setTimeout(()=>b.textContent=U('copy','نسخ'),1200)};
    if(navigator.clipboard)navigator.clipboard.writeText(v).then(done,()=>{});else done()}
});
document.addEventListener('keydown',e=>{if((e.key==='Enter'||e.key===' ')&&e.target.matches('g[role=button]')){e.preventDefault();e.target.dispatchEvent(new MouseEvent('click',{bubbles:true}))}});
document.addEventListener('input',e=>{if(e.target.id==='iocQ')iocs()});
})();
