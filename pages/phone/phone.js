(function () {
  var AUTO = /^([LD][0-9a-f]{0,2}_|bank[0-9a-f]+$|q$|hits$|showbytes$|named$)/;
  var names = null;

  function build() {
    if (names) return names;
    names = [];
    document.querySelectorAll('main [id]').forEach(function (el) {
      if (AUTO.test(el.id)) return;
      var holder = el.classList.contains('lb') && el.parentElement.classList.contains('eq') ? el.parentElement : el;
      var note = holder.nextElementSibling, prev = holder.previousElementSibling, text = '';
      if (note && note.matches('p.c')) text = note.textContent;
      else if (prev && prev.matches('p.c')) {
        while (prev.previousElementSibling && prev.previousElementSibling.matches('p.c')) prev = prev.previousElementSibling;
        text = prev.textContent;
      }
      var bank = el.closest('details.bank');
      names.push({ id: el.id, low: el.id.toLowerCase(), text: text, where: bank ? bank.id.replace('bank', 'bank ') : 'RAM' });
    });
    return names;
  }

  function reveal(id) {
    var el = document.getElementById(id);
    if (!el) return;
    for (var p = el.closest('details'); p; p = p.parentElement && p.parentElement.closest('details')) p.open = true;
    requestAnimationFrame(function () {
      el.scrollIntoView({ block: 'start' });
      document.querySelectorAll('.hit').forEach(function (h) { h.classList.remove('hit'); });
      el.classList.add('hit');
    });
  }

  document.addEventListener('click', function (e) {
    var a = e.target.closest('a[href^="#"]');
    if (!a) return;
    var id = decodeURIComponent(a.getAttribute('href').slice(1));
    if (!document.getElementById(id)) return;
    e.preventDefault();
    try { history.pushState(null, '', '#' + id); } catch (err) {}
    reveal(id);
  });
  window.addEventListener('popstate', function () { if (location.hash) reveal(location.hash.slice(1)); });
  if (location.hash) reveal(decodeURIComponent(location.hash.slice(1)));

  var q = document.getElementById('q'), hits = document.getElementById('hits');
  function show(list, more) {
    hits.textContent = '';
    list.forEach(function (n) {
      var li = document.createElement('li'), a = document.createElement('a'), s = document.createElement('small');
      a.href = '#' + n.id;
      a.textContent = n.id + '  ·  ' + n.where;
      s.textContent = n.text;
      a.appendChild(s); li.appendChild(a); hits.appendChild(li);
    });
    if (more > 0) {
      var li = document.createElement('li');
      li.textContent = more + ' more. Keep typing to narrow it down.';
      li.style.cssText = 'font-size:.8rem;color:var(--dim);padding:.3em .7em';
      hits.appendChild(li);
    }
  }
  function search() {
    var t = q.value.trim().toLowerCase();
    if (!t) { hits.textContent = ''; return; }
    var all = build().filter(function (n) { return n.low.indexOf(t) >= 0 || n.text.toLowerCase().indexOf(t) >= 0; });
    all.sort(function (a, b) { return (a.low.indexOf(t) < 0) - (b.low.indexOf(t) < 0) || a.low.indexOf(t) - b.low.indexOf(t); });
    show(all.slice(0, 25), all.length - 25);
  }
  q.addEventListener('input', search);

  document.getElementById('named').addEventListener('click', function () {
    var all = build().filter(function (n) { return n.where !== 'RAM'; });
    var n = all[Math.floor(Math.random() * all.length)];
    if (n) { try { history.pushState(null, '', '#' + n.id); } catch (err) {} reveal(n.id); }
  });
  document.getElementById('showbytes').addEventListener('change', function (e) {
    document.body.classList.toggle('bytes', e.target.checked);
  });
})();
