/* Правила сайта: поля по выбранному действию и живая проверка (что не так и что получится в nginx). */
(function () {
  var form = document.getElementById('rule');
  if (!form) return;
  var meta = document.querySelector('meta[name=csrf]');
  var csrf = meta ? meta.content : '';
  var box = document.getElementById('rule-preview'), words = document.getElementById('rule-words'), ngx = document.getElementById('rule-ngx'), state = document.getElementById('rule-state');
  var touched = {};
  function action() { var r = form.querySelector('input[name=action]:checked'); return r ? r.value : 'proxy'; }
  function show() {
    var a = action();
    Array.prototype.forEach.call(form.querySelectorAll('.rule-opts'), function (el) { el.hidden = el.getAttribute('data-action') !== a; });
    var path = form.querySelector('input[name=path]'), m = form.querySelector('select[name=match]').value;
    path.placeholder = m === 'regex' ? '\\.(bak|sql)$' : (m === 'prefix' ? '/api/' : '/old-page.html');
  }
  var timer = null, seq = 0;
  function check() {
    var my = ++seq;
    var body = new FormData(form);
    fetch(form.getAttribute('data-preview'), { method: 'POST', headers: { 'X-CSRF': csrf }, body: body, credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        if (my !== seq || !d || d.error) return;
        var errs = d.errors || {}, a = action(), bad = 0;
        Array.prototype.forEach.call(form.querySelectorAll('.rule-err'), function (el) {
          var key = el.getAttribute('data-for'), wrap = el.closest('.rule-opts');
          var visible = !wrap || wrap.getAttribute('data-action') === a;
          var msg = visible && errs[key] && (touched[key] || touched.all) ? errs[key] : '';
          el.textContent = msg;
          el.hidden = !msg;
        });
        Object.keys(errs).forEach(function () { bad++; });
        box.hidden = bad > 0 || !d.ngx;
        words.textContent = d.words || '';
        ngx.textContent = (d.ngx || '').trim();
        state.textContent = bad ? 'Есть что поправить: ' + bad + '.' : 'Поля в порядке. При сохранении nginx проверит всё целиком, а панель сравнит ответ сайта до и после.';
        state.className = bad ? 'bad-text' : 'muted';
      })
      .catch(function () {});
  }
  function later(ev) {
    if (ev && ev.target && ev.target.name) {
      var n = ev.target.name;
      touched[n === 'target_r' ? 'target' : n] = true;
    }
    clearTimeout(timer);
    timer = setTimeout(check, 250);
  }
  form.addEventListener('input', later);
  form.addEventListener('change', function (ev) { show(); later(ev); });
  form.addEventListener('submit', function () { touched.all = true; });
  show();
  if (form.querySelector('input[name=path]').value) { touched.all = true; check(); }
})();
