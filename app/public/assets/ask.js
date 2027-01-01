/* Окно «Спросить»: вопрос по текущей странице подключённому ИИ. Только ответы по справке, без выполнения команд. */
(function () {
  var open = document.getElementById('ask-open'), win = document.getElementById('ask-win');
  if (!open || !win) return;
  var log = document.getElementById('ask-log'), form = document.getElementById('ask-form'), input = document.getElementById('ask-input');
  var meta = document.querySelector('meta[name=csrf]'), csrf = meta ? meta.content : '';
  var qs = new URLSearchParams(location.search), page = qs.get('p') || 'overview', tab = qs.get('t') || '';
  var key = 'dewiar-ask:' + page + ':' + tab, history = [], busy = false;
  try { history = JSON.parse(sessionStorage.getItem(key) || '[]') || []; } catch (e) { history = []; }
  function keep() { try { sessionStorage.setItem(key, JSON.stringify(history.slice(-8))); } catch (e) {} }
  function add(cls, text) {
    var el = document.createElement('div');
    el.className = 'ask-msg ' + cls;
    String(text).split(/\n{2,}/).forEach(function (part) { // ответ модели показываем только как текст
      var p = document.createElement('p');
      p.textContent = part.replace(/\*\*/g, '');
      el.appendChild(p);
    });
    log.appendChild(el);
    log.scrollTop = log.scrollHeight;
    return el;
  }
  /* Это окно сервер не видит. Под последним ответом всегда лежит кнопка, которая переносит тот же вопрос помощнику,
     который видит сервер: вопрос подставляется в его поле, отправляет человек сам. Правило простое и от ответа модели не зависит. */
  function hand(q) {
    var old = log.querySelector('.ask-hand');
    if (old) old.remove();
    if (!q) return;
    var b = document.createElement('button');
    b.type = 'button';
    b.className = 'ask-hand';
    b.setAttribute('data-ask', q);
    b.textContent = 'Нужно посмотреть на сервере? Задать этот вопрос ИИ-помощнику →';
    log.appendChild(b);
    log.scrollTop = log.scrollHeight;
  }
  function lastQuestion() {
    for (var i = history.length - 1; i >= 0; i--) { if (history[i].role === 'user') return history[i].content; }
    return '';
  }
  history.forEach(function (m) { add(m.role === 'assistant' ? 'bot' : 'user', m.content); });
  hand(lastQuestion());
  function show(on) {
    win.hidden = !on;
    open.hidden = on;
    if (on) { input.focus(); log.scrollTop = log.scrollHeight; }
  }
  function send(q) {
    q = String(q || '').trim();
    if (!q || busy) return;
    busy = true;
    var chips = log.querySelector('.ask-chips');
    if (chips) chips.remove();
    hand('');
    add('user', q);
    input.value = '';
    var wait = add('bot wait', 'Думаю…');
    fetch('?p=ai&do=quick', { method: 'POST', headers: { 'X-CSRF': csrf, 'Content-Type': 'application/json' },
      body: JSON.stringify({ q: q, p: page, t: tab, title: win.getAttribute('data-title') || '', history: history.slice(-6) }) })
      .then(function (r) { return r.json(); })
      .catch(function () { return { ok: false, error: 'Нет ответа от панели. Проверьте соединение и повторите.' }; })
      .then(function (res) {
        busy = false;
        wait.remove();
        if (!res || !res.ok) { // первая строка — объяснение панели; дословный ответ поставщика показываем коротко
          var err = String((res && res.error) || 'Помощник не ответил.').split('\n'), rest = err.slice(1).join(' ').trim();
          add('bot bad', err[0] + (rest ? '\n\n' + (rest.length > 200 ? rest.slice(0, 200) + '…' : rest) : ''));
          return;
        }
        add('bot', res.text);
        hand(q);
        history.push({ role: 'user', content: q }, { role: 'assistant', content: res.text });
        keep();
        input.focus();
      });
  }
  open.addEventListener('click', function () { show(true); });
  document.getElementById('ask-close').addEventListener('click', function () { show(false); });
  form.addEventListener('submit', function (ev) { ev.preventDefault(); send(input.value); });
  log.addEventListener('click', function (ev) { var b = ev.target.closest('.ask-chips button'); if (b) send(b.textContent); });
  document.addEventListener('keydown', function (ev) { if (ev.key === 'Escape' && !win.hidden && !document.querySelector('dialog[open]')) show(false); });
})();
