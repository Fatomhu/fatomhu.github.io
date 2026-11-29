/* Bilingual support: elements carry data-i18n="key"; each page defines window.I18N = {en:{...}, ar:{...}}.
   Keys whose value contains markup use data-i18n-html. English is the default. */
(function(){
  var KEY='fa-lang';
  function get(){try{return localStorage.getItem(KEY)||'en'}catch(e){return 'en'}}
  function set(l){try{localStorage.setItem(KEY,l)}catch(e){}}
  function apply(lang){
    var d=(window.I18N&&window.I18N[lang])||{};
    document.documentElement.lang=lang;
    document.documentElement.dir=lang==='ar'?'rtl':'ltr';
    document.querySelectorAll('[data-i18n]').forEach(function(el){
      var k=el.getAttribute('data-i18n');
      if(!el.hasAttribute('data-en'))el.setAttribute('data-en',el.innerHTML);
      var v=lang==='en'?el.getAttribute('data-en'):d[k];
      if(v!=null)el.innerHTML=v;
    });
    document.querySelectorAll('.langbtn').forEach(function(b){b.textContent=lang==='ar'?'English':'العربية';b.setAttribute('lang',lang==='ar'?'en':'ar')});
    window.LANG=lang;
    document.dispatchEvent(new CustomEvent('langchange',{detail:lang}));
  }
  window.t=function(k,fallback){var d=(window.I18N&&window.I18N[window.LANG||'en'])||{};return (window.LANG==='ar'&&d[k]!=null)?d[k]:(fallback!=null?fallback:k)};
  document.addEventListener('DOMContentLoaded',function(){
    document.querySelectorAll('.langbtn').forEach(function(b){b.addEventListener('click',function(){var l=(window.LANG==='ar')?'en':'ar';set(l);apply(l)})});
    apply(get());
  });
})();
