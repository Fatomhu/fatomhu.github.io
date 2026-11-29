/* Shared helpers for case pages: bilingual pick, zoomable evidence viewer, Q&A, optional challenge, gallery.
   A page defines window.CASE = {evidence:{id:{src,cap:{en,ar},note?:{en,ar}}}, qa:[...], challenge:{...}} before this script. */
(function(){
  const $=s=>document.querySelector(s);
  const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
  const L=o=>o==null?'':typeof o==='string'?o:(window.LANG==='ar'&&o.ar!=null?o.ar:o.en);
  const ar=()=>window.LANG==='ar';
  window.CL=L;window.cesc=esc;

  /* evidence viewer: zoom with buttons, click or keys; arrows move between evidence */
  const lb=document.createElement('dialog');lb.id='lb';lb.setAttribute('aria-labelledby','lbT');
  lb.innerHTML='<div class="lbh"><span class="mono" id="lbT" style="color:var(--tag)"></span><div class="lbtools"><button class="btn sm" id="lbP" type="button" aria-label="Previous evidence">‹</button><button class="btn sm" id="lbN" type="button" aria-label="Next evidence">›</button><button class="btn sm" id="lbO" type="button" aria-label="Zoom out">－</button><span class="mono" id="lbZv" style="min-width:42px;text-align:center;align-self:center">100%</span><button class="btn sm" id="lbZ" type="button" aria-label="Zoom in">＋</button><button class="btn sm" id="lbX" type="button" aria-label="Close">✕</button></div></div><div class="lbb" id="lbB"><img id="lbI" alt=""></div><div class="lbc"><p id="lbC" style="font-weight:500;color:var(--ink)"></p><p id="lbNote" style="margin-top:6px"></p><p class="mono" style="margin-top:8px;color:var(--muted);font-size:.7rem" id="lbHint"></p></div>';
  document.addEventListener('DOMContentLoaded',()=>document.body.appendChild(lb));
  let z=1,curId=null;
  const ids=()=>Object.keys(CASE.evidence);
  const setZ=()=>{const i=lb.querySelector('#lbI');i.style.width=(z*100)+'%';i.style.maxWidth=z>1?'none':'100%';i.style.cursor=z<3?'zoom-in':'zoom-out';lb.querySelector('#lbZv').textContent=Math.round(z*100)+'%'};
  function show(id){const e=CASE.evidence[id];if(!e)return;curId=id;z=1;const img=lb.querySelector('#lbI');img.src=e.src;img.alt=L(e.cap);
    lb.querySelector('#lbT').textContent=(ar()?'دليل':'EVIDENCE')+' · '+id+' · '+(ids().indexOf(id)+1)+'/'+ids().length;
    lb.querySelector('#lbC').textContent=L(e.cap);lb.querySelector('#lbNote').innerHTML=e.note?L(e.note):'';
    lb.querySelector('#lbHint').textContent=ar()?'اضغط على الصورة للتكبير · الأسهم للتنقل · Esc للإغلاق':'Click the image to zoom · arrow keys to move · Esc to close';setZ();lb.querySelector('#lbB').scrollTo(0,0)}
  window.openEvidence=function(id){show(id);if(!lb.open){lb.showModal?lb.showModal():lb.setAttribute('open','')}};
  const step=d=>{const a=ids();show(a[(a.indexOf(curId)+d+a.length)%a.length])};
  document.addEventListener('click',e=>{const b=e.target.closest('[data-ev]');if(b){e.preventDefault();openEvidence(b.getAttribute('data-ev'));return}
    if(e.target.id==='lbX'||e.target===lb)lb.close();
    if(e.target.id==='lbZ'){z=Math.min(4,z+.5);setZ()}if(e.target.id==='lbO'){z=Math.max(1,z-.5);setZ()}
    if(e.target.id==='lbI'){z=z>=3?1:z+1;setZ()}
    if(e.target.id==='lbP')step(-1);if(e.target.id==='lbN')step(1)});
  document.addEventListener('keydown',e=>{if(!lb.open)return;const rtl=ar();
    if(e.key==='ArrowRight'){e.preventDefault();step(rtl?-1:1)}if(e.key==='ArrowLeft'){e.preventDefault();step(rtl?1:-1)}
    if(e.key==='+'||e.key==='='){z=Math.min(4,z+.5);setZ()}if(e.key==='-'){z=Math.max(1,z-.5);setZ()}});

  window.evThumb=function(id,cls){const e=CASE.evidence[id];return '<figure class="'+(cls||'')+'"><button class="ev-img" type="button" data-ev="'+id+'" aria-label="'+(ar()?'كبّر الدليل ':'Enlarge evidence ')+id+'"><img loading="lazy" src="'+e.src+'" alt="'+esc(L(e.cap))+'"></button><figcaption class="cap"><span class="mono" style="color:var(--tag)">'+id+'</span> '+esc(L(e.cap))+'</figcaption></figure>'};

  function renderQA(){const box=$('#qa');if(!box||!CASE.qa)return;const open=[...box.querySelectorAll('details')].map(d=>d.open);
    box.innerHTML=CASE.qa.map((q,i)=>'<details'+(open[i]?' open':'')+'><summary><span class="n">Q'+(i+1)+'</span><span>'+esc(L(q.q))+'</span></summary><div class="ans"><p>'+L(q.a)+'</p>'+(q.ev&&q.ev.length?'<div class="ev">'+q.ev.map(id=>'<button type="button" data-ev="'+id+'">'+(ar()?'الدليل':'evidence')+' · '+id+'</button>').join('')+'</div>':'')+'</div></details>').join('')}
  let chosen=null,revealed=false;
  function renderChallenge(){const c=CASE.challenge,box=$('#challenge');if(!box||!c)return;const on=revealed||chosen!=null;
    box.innerHTML='<div style="display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:baseline"><span class="k">'+(ar()?'دورك · اختياري':'Your call · optional')+'</span>'+(on?'':'<button class="btn sm" type="button" id="skipC">'+(ar()?'تخطَّ واعرض استنتاجي':'Skip and show my finding')+'</button>')+'</div><h3>'+esc(L(c.q))+'</h3><div class="choices">'+c.options.map((o,i)=>'<button type="button" data-i="'+i+'" class="'+(!on?'':(i===c.answer?'right':(i===chosen?'wrong':'')))+'">'+esc(L(o))+'</button>').join('')+'</div><div class="reveal'+(on?' on':'')+'">'+L(c.reveal)+'</div>';
    box.querySelectorAll('.choices button').forEach(b=>b.onclick=()=>{chosen=+b.dataset.i;renderChallenge()});
    const s=box.querySelector('#skipC');if(s)s.onclick=()=>{revealed=true;renderChallenge()}}
  function renderGallery(){const g=$('#gallery');if(!g)return;g.innerHTML=ids().map(id=>evThumb(id)).join('')}
  window.renderCaseCommon=function(){renderQA();renderChallenge();renderGallery()};
  document.addEventListener('langchange',()=>{window.renderCaseCommon();if(window.renderCasePage)window.renderCasePage()});
})();
