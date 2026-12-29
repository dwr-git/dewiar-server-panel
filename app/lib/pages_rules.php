<?php
/**
 * Сайты → сайт → Правила сайта: особое поведение отдельных адресов задаётся полями, а не правкой текста nginx.
 * Здесь же история настроек сайта: что менялось, чем отличается и кнопка возврата к любому состоянию.
 * Саму запись и проверки делает помощник (helper_rules.php).
 */

const RULE_MATCH = ['exact' => 'Точно этот адрес', 'prefix' => 'Всё, что начинается с', 'regex' => 'По шаблону (регулярное выражение)'];
const RULE_ACTION = ['proxy' => ['Передать на другой адрес', 'Запрос уходит приложению или другому серверу, посетитель этого не видит.'],
    'redirect' => ['Переадресовать', 'Браузер посетителя переходит на другой адрес.'], 'deny' => ['Закрыть доступ', 'Сервер отвечает отказом всем.']];

/** Построчное сравнение двух текстов: список [знак, строка], знак — ' ', '+', '-'. Длинные файлы сравниваются грубо. */
function text_diff(string $a, string $b): array
{
    $x = $a === '' ? [] : explode("\n", rtrim($a, "\n"));
    $y = $b === '' ? [] : explode("\n", rtrim($b, "\n"));
    $n = count($x);
    $m = count($y);
    if ($n * $m > 4000000) {
        return array_merge(array_map(function ($l) {
            return ['-', $l];
        }, $x), array_map(function ($l) {
            return ['+', $l];
        }, $y));
    }
    $L = array_fill(0, $n + 1, array_fill(0, $m + 1, 0));
    for ($i = $n - 1; $i >= 0; $i--) {
        for ($j = $m - 1; $j >= 0; $j--) {
            $L[$i][$j] = $x[$i] === $y[$j] ? $L[$i + 1][$j + 1] + 1 : max($L[$i + 1][$j], $L[$i][$j + 1]);
        }
    }
    $out = [];
    $i = $j = 0;
    while ($i < $n && $j < $m) {
        if ($x[$i] === $y[$j]) {
            $out[] = [' ', $x[$i]];
            $i++;
            $j++;
        } elseif ($L[$i + 1][$j] >= $L[$i][$j + 1]) {
            $out[] = ['-', $x[$i++]];
        } else {
            $out[] = ['+', $y[$j++]];
        }
    }
    while ($i < $n) {
        $out[] = ['-', $x[$i++]];
    }
    while ($j < $m) {
        $out[] = ['+', $y[$j++]];
    }
    return $out;
}

/** Разница в виде разметки: изменённые строки и по две соседние вокруг, остальное свёрнуто. */
function diff_html(array $d): string
{
    $keep = [];
    foreach ($d as $i => $r) {
        if ($r[0] !== ' ') {
            for ($k = max(0, $i - 2); $k <= min(count($d) - 1, $i + 2); $k++) {
                $keep[$k] = true;
            }
        }
    }
    $h = '';
    $gap = false;
    foreach ($d as $i => $r) {
        if (!isset($keep[$i])) {
            $gap = true;
            continue;
        }
        if ($gap && $h !== '') {
            $h .= '<span class="df-gap">⋯</span>';
        }
        $gap = false;
        $h .= '<span class="df-' . ($r[0] === '+' ? 'add' : ($r[0] === '-' ? 'del' : 'same')) . '">' . ($r[0] === ' ' ? ' ' : $r[0]) . ' ' . e($r[1]) . "</span>\n";
    }
    return $h;
}

/** Правило из полей формы. */
function rule_from_post(): array
{
    return ['id' => (string) ($_POST['id'] ?? ''), 'on' => true, 'name' => (string) ($_POST['name'] ?? ''), 'match' => (string) ($_POST['match'] ?? 'exact'), 'path' => (string) ($_POST['path'] ?? ''),
        'action' => (string) ($_POST['action'] ?? 'proxy'), 'target' => (string) (($_POST['action'] ?? '') === 'redirect' ? ($_POST['target_r'] ?? '') : ($_POST['target'] ?? '')),
        'timeout' => (int) ($_POST['timeout'] ?? 0), 'stream' => !empty($_POST['stream']), 'ws' => !empty($_POST['ws']), 'body' => (int) ($_POST['body'] ?? 0), 'host' => !empty($_POST['host']),
        'code' => (int) (($_POST['action'] ?? '') === 'redirect' ? ($_POST['code_r'] ?? 302) : ($_POST['code_d'] ?? 403)), 'query' => !empty($_POST['query'])];
}

function page_rules(): void
{
    $domain = strtolower(trim((string) ($_GET['d'] ?? '')));
    $q = rawurlencode($domain);
    $self = '?p=rules&d=' . $q;
    $data = $domain !== '' ? (helper_json(['rules-get', $domain])['data'] ?? null) : null;
    if (!is_array($data)) {
        ob_start();
        echo '<p class="alert">Сайт не найден. Откройте страницу сайта и нажмите «Правила сайта».</p>';
        layout('Правила сайта', 'domains', (string) ob_get_clean());
        return;
    }
    $rules = array_map(function ($r) {
        return array_diff_key($r, ['words' => 1, 'ngx' => 1]);
    }, (array) $data['rules']);
    $user = (string) ($_SESSION['user'] ?? '');

    if (($_GET['op'] ?? '') === 'preview' && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') { // живая проверка полей: ничего не меняет
        header('Content-Type: application/json; charset=utf-8');
        if (!csrf_ok()) {
            echo json_encode(['error' => 'csrf']);
            return;
        }
        $new = rule_from_post();
        $list = array_values(array_filter($rules, function ($r) use ($new) {
            return $r['id'] !== $new['id'];
        }));
        $new['id'] = preg_match('/^[a-f0-9]{8}$/', $new['id']) ? $new['id'] : 'ffffffff';
        $list[] = $new;
        $r = json_decode(helper(['rules-preview'], (string) json_encode(['rules' => $list]))[1], true) ?: [];
        $mine = array_values(array_filter((array) ($r['rules'] ?? []), function ($x) use ($new) {
            return $x['id'] === $new['id'];
        }))[0] ?? null;
        echo json_encode(['errors' => (array) ($r['errors'][$new['id']] ?? []), 'words' => $mine['words'] ?? '', 'ngx' => $mine['ngx'] ?? ''], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        return;
    }

    $result = null;
    $keep = null; // правило из неудавшегося сохранения: форма показывает введённое
    $op = form_post();
    if ($op === '!csrf') {
        $result = [1, 'Сессия устарела, обновите страницу'];
    } elseif (in_array($op, ['rule', 'delete', 'toggle'], true)) {
        $list = $rules;
        $note = '';
        if ($op === 'rule') {
            $new = rule_from_post();
            $label = $new['name'] !== '' ? $new['name'] : $new['path'];
            $found = false;
            foreach ($list as $i => $r) {
                if ($r['id'] === $new['id']) {
                    $new['on'] = $r['on'];
                    $list[$i] = $new;
                    $found = true;
                }
            }
            if (!$found) {
                $new['id'] = '';
                $list[] = $new;
            }
            $note = ($found ? 'Изменено правило «' : 'Добавлено правило «') . $label . '»';
            $keep = $new;
        } else {
            $id = (string) ($_POST['id'] ?? '');
            foreach ($list as $i => $r) {
                if ($r['id'] === $id) {
                    $label = $r['name'] !== '' ? $r['name'] : $r['path'];
                    if ($op === 'delete') {
                        unset($list[$i]);
                        $note = 'Удалено правило «' . $label . '»';
                    } else {
                        $list[$i]['on'] = !$r['on'];
                        $note = ($r['on'] ? 'Выключено правило «' : 'Включено правило «') . $label . '»';
                    }
                }
            }
        }
        if ($note !== '') {
            session_write_close();
            $result = helper(['rules-save', $domain, $user], (string) json_encode(['rules' => array_values($list), 'note' => $note]));
            session_start();
            audit('Правила сайта', "$domain: $note", $result[0] === 0);
            if ($result[0] === 0) {
                $_SESSION['flash'] = $result;
                header('Location: ' . $self);
                return;
            }
        }
    } elseif ($op === 'tune') {
        session_write_close();
        $result = helper(['proxy-tune', $domain, $user], (string) json_encode(['body' => (int) ($_POST['body'] ?? 64), 'apply' => true]));
        session_start();
        audit('Настройки сайта-приложения', $domain, $result[0] === 0);
        if ($result[0] === 0) {
            $_SESSION['flash'] = $result;
            header('Location: ' . $self . '#app');
            return;
        }
    } elseif ($op === 'restore') {
        session_write_close();
        $result = helper(['rules-restore', $domain, (string) ($_POST['id'] ?? ''), $user]);
        session_start();
        audit('История настроек: возврат', $domain, $result[0] === 0);
        if ($result[0] === 0) {
            $_SESSION['flash'] = $result;
            header('Location: ' . $self . '#history');
            return;
        }
    }
    if ($result === null) {
        $result = flash_take();
    }
    if ($result !== null && $result[0] === 0) {
        $data = helper_json(['rules-get', $domain])['data'] ?? $data;
    }

    ob_start();
    echo '<p class="rules-back"><a href="?p=site&amp;d=' . e($q) . '">← ' . e($domain) . '</a></p>';
    if ($result) {
        echo '<section class="panel"><p class="' . ($result[0] === 0 ? 'ok-msg' : 'alert') . '">' . ($result[0] === 0 ? 'Готово.' : 'Не сохранено.') . '</p><pre class="code">' . e(trim($result[1])) . '</pre>'
            . ($result[0] !== 0 ? '<p class="explain">' . ai_explain_btn("Dewiar Server Panel не приняла правило для сайта $domain. Вот ответ:\n\n" . mb_substr(trim($result[1]), -1500) . "\n\nОбъясни простыми словами, в чём причина и что исправить.") . '</p>' : '') . '</section>';
    }

    // Список правил
    echo '<section class="panel" id="rules"><h2>Правила сайта <span class="badge">' . count((array) $data['rules']) . '</span></h2>'
        . '<p class="muted rules-lead">Правило меняет поведение сайта для отдельного адреса: передать запрос приложению, переадресовать или закрыть. Перед сохранением панель проверяет поля, затем nginx проверяет всё целиком, '
        . 'затем панель запрашивает сайт до и после. Не прошло — прежние настройки возвращаются сами. <a href="?p=help#rules">Подробнее</a></p>';
    if (!$data['rules']) {
        echo '<p class="rules-empty">Правил пока нет. Сайт работает по своим обычным настройкам.</p>';
    }
    $edit = (string) ($_GET['e'] ?? '');
    foreach ((array) $data['rules'] as $r) {
        echo '<div class="rule' . ($r['on'] ? '' : ' off') . '"><div class="rule-main"><b>' . e($r['name'] !== '' ? $r['name'] : $r['path']) . '</b>' . ($r['on'] ? '' : ' <span class="badge none">выключено</span>')
            . '<p>' . e((string) $r['words']) . '</p><details><summary>Как это записано в nginx</summary><pre class="code">' . e(trim((string) $r['ngx'])) . '</pre></details></div><div class="rule-acts">'
            . '<a class="btn small" href="' . e($self . '&e=' . $r['id']) . '#rule-form">Изменить</a>'
            . '<form method="post" action="' . e($self) . '">' . csrf_field() . '<input type="hidden" name="op" value="toggle"><input type="hidden" name="domain" value="' . e($domain) . '"><input type="hidden" name="id" value="' . e($r['id']) . '">'
            . '<button class="btn small" type="submit">' . ($r['on'] ? 'Выключить' : 'Включить') . '</button></form>'
            . '<form method="post" action="' . e($self) . '" data-confirm="Удалить правило «' . e($r['name'] !== '' ? $r['name'] : $r['path']) . '»? Вернуть его можно будет через историю настроек.">' . csrf_field()
            . '<input type="hidden" name="op" value="delete"><input type="hidden" name="domain" value="' . e($domain) . '"><input type="hidden" name="id" value="' . e($r['id']) . '"><button class="btn small danger" type="submit">Удалить</button></form></div></div>';
    }
    echo '</section>';

    // Форма: новое правило или правка
    $f = $keep ?? (array_values(array_filter($rules, function ($r) use ($edit) {
        return $r['id'] === $edit;
    }))[0] ?? ['id' => '', 'name' => '', 'match' => 'exact', 'path' => '', 'action' => 'proxy', 'target' => '', 'timeout' => 0, 'stream' => false, 'ws' => false, 'body' => 0, 'host' => true, 'code' => 0, 'query' => true]);
    $isEdit = (string) $f['id'] !== '' && array_filter($rules, function ($r) use ($f) {
        return $r['id'] === $f['id'];
    });
    echo '<section class="panel form rule-panel" id="rule-form"><h2>' . ($isEdit ? 'Изменить правило' : 'Новое правило') . '</h2>'
        . '<form method="post" action="' . e($self) . '#rule-form" id="rule" data-preview="' . e($self . '&op=preview') . '">' . csrf_field() . '<input type="hidden" name="op" value="rule"><input type="hidden" name="domain" value="' . e($domain) . '">'
        . '<input type="hidden" name="id" value="' . e((string) $f['id']) . '">'
        . '<label><span>Название <span class="muted">(для себя, необязательно)</span></span><input name="name" maxlength="60" value="' . e((string) $f['name']) . '" placeholder="например, Облако приложения"></label>'
        . '<fieldset class="rule-step"><legend>1. Какой адрес</legend><div class="rule-row"><label>Совпадение<select name="match">';
    foreach (RULE_MATCH as $k => $v) {
        echo '<option value="' . $k . '"' . ($f['match'] === $k ? ' selected' : '') . '>' . e($v) . '</option>';
    }
    echo '</select></label><label class="grow">Адрес на сайте<input name="path" class="mono" required value="' . e((string) $f['path']) . '" placeholder="/api/ или /old-page.html" autocomplete="off" spellcheck="false"></label></div>'
        . '<p class="rule-err" data-for="path"></p></fieldset>'
        . '<fieldset class="rule-step"><legend>2. Что сделать</legend><div class="rule-actions">';
    foreach (RULE_ACTION as $k => [$name, $about]) {
        echo '<label class="rule-action"><input type="radio" name="action" value="' . $k . '"' . ($f['action'] === $k ? ' checked' : '') . '><span><b>' . e($name) . '</b><small>' . e($about) . '</small></span></label>';
    }
    $isP = $f['action'] === 'proxy';
    $isR = $f['action'] === 'redirect';
    echo '</div>'
        . '<div class="rule-opts" data-action="proxy"' . ($isP ? '' : ' hidden') . '><label>Куда передавать<input name="target" class="mono" value="' . e($isP ? (string) $f['target'] : '') . '" placeholder="http://127.0.0.1:3000" autocomplete="off" spellcheck="false"></label><p class="rule-err" data-for="target"></p>'
        . '<div class="rule-row"><label>Ждать ответа, секунд<input name="timeout" type="number" min="5" max="3600" value="' . ($f['timeout'] ? (int) $f['timeout'] : '') . '" placeholder="60"></label>'
        . '<label>Размер загрузки, МБ<input name="body" type="number" min="1" max="4096" value="' . ($f['body'] ? (int) $f['body'] : '') . '" placeholder="как у сайта"></label></div><p class="rule-err" data-for="timeout"></p><p class="rule-err" data-for="body"></p>'
        . '<label class="check"><input type="checkbox" name="stream" value="1"' . (!empty($f['stream']) ? ' checked' : '') . '><span>Отдавать ответ сразу, без накопления <span class="muted">(потоковые ответы, ответы ИИ по частям, большие загрузки)</span></span></label>'
        . '<label class="check"><input type="checkbox" name="ws" value="1"' . (!empty($f['ws']) ? ' checked' : '') . '><span>WebSocket <span class="muted">(чаты, живые обновления)</span></span></label>'
        . '<label class="check"><input type="checkbox" name="host" value="1"' . (!empty($f['host']) ? ' checked' : '') . '><span>Передавать приложению имя сайта <span class="muted">(обычно нужно)</span></span></label></div>'
        . '<div class="rule-opts" data-action="redirect"' . ($isR ? '' : ' hidden') . '><label>Куда переадресовать<input name="target_r" class="mono" value="' . e($isR ? (string) $f['target'] : '') . '" placeholder="/new-page или https://example.com/page" autocomplete="off" spellcheck="false"></label><p class="rule-err" data-for="target"></p>'
        . '<div class="rule-row"><label>Как<select name="code_r"><option value="302"' . ((int) $f['code'] !== 301 ? ' selected' : '') . '>временно (302)</option><option value="301"' . ((int) $f['code'] === 301 ? ' selected' : '') . '>навсегда (301): браузеры запоминают</option></select></label></div>'
        . '<label class="check"><input type="checkbox" name="query" value="1"' . (!empty($f['query']) ? ' checked' : '') . '><span>Сохранять параметры после знака вопроса</span></label></div>'
        . '<div class="rule-opts" data-action="deny"' . ($f['action'] === 'deny' ? '' : ' hidden') . '><div class="rule-row"><label>Что ответить<select name="code_d"><option value="403"' . ((int) $f['code'] !== 404 ? ' selected' : '') . '>доступ запрещён (403)</option><option value="404"'
        . ((int) $f['code'] === 404 ? ' selected' : '') . '>такой страницы нет (404)</option></select></label></div></div></fieldset>'
        . '<div class="rule-preview" id="rule-preview" hidden><b>Что получится</b><p id="rule-words"></p><pre class="code" id="rule-ngx"></pre></div>'
        . '<div class="form-foot"><span class="muted" id="rule-state">Поля проверяются по мере ввода.</span><span class="rm-acts">' . ($isEdit || $keep ? '<a class="btn" href="' . e($self) . '#rule-form">Отмена</a>' : '')
        . '<button class="btn primary" type="submit">' . ($isEdit ? 'Сохранить правило' : 'Добавить правило') . '</button></span></div></form></section>';

    // Сайт-приложение, созданный в панели: обновление настроек и размер загрузки
    if (!empty($data['proxy'])) {
        $px = (array) $data['proxy'];
        $old = (int) $px['gen'] < 2;
        $want = isset($_GET['tune']) ? max(1, min(4096, (int) $_GET['tune'])) : ((int) $px['body'] ?: 64);
        echo '<section class="panel" id="app"><h2>Сайт-приложение' . ($old ? ' <span class="badge warn">настройки можно обновить</span>' : '') . '</h2><p class="muted rules-lead">Запросы сайта уходят приложению на ' . e((string) $px['url']) . '. '
            . ($old ? 'Сайт создан до версии 0.60.0 и работает на прежних настройках: потоковые ответы (например, ответы ИИ) приходят одним куском в конце, WebSocket не соединяется, запрос дольше минуты обрывается, '
                . 'а файл больше 1 МБ не загружается. Новые сайты-приложения этих ограничений не имеют. Этот сайт панель сама не переписывает: посмотрите, что изменится, и решите.'
                : 'Ответы отдаются по частям, работает WebSocket, запрос может идти до 5 минут. Здесь меняется наибольший размер загружаемого файла.') . '</p>'
            . '<form method="get" action="" class="tune-form"><input type="hidden" name="p" value="rules"><input type="hidden" name="d" value="' . e($domain) . '">'
            . '<label>Размер загрузки, МБ<input type="number" name="tune" min="1" max="4096" value="' . $want . '"></label><button class="btn" type="submit" formaction="#app">Показать, что изменится</button></form>';
        if (isset($_GET['tune'])) {
            $t = json_decode(helper(['proxy-tune', $domain, $user], (string) json_encode(['body' => $want]))[1], true);
            if (!is_array($t)) {
                echo '<p class="alert">Не удалось подготовить новые настройки.</p>';
            } elseif ($t['current'] === $t['new']) {
                echo '<p class="muted">Изменений нет: сайт уже настроен так.</p>';
            } else {
                echo (!empty($t['manual']) ? '<p class="alert">В файле сайта есть правки, сделанные вручную. Строки, отмеченные красным, будут убраны. Прежний файл останется в истории настроек, а особое поведение для отдельных адресов лучше задать правилами выше: правила панель не стирает.</p>' : '')
                    . '<p class="hist-file">' . 'Файл настроек сайта' . '</p><pre class="code diff">' . diff_html(text_diff((string) $t['current'], (string) $t['new'])) . '</pre>'
                    . '<form method="post" action="' . e($self) . '#app">' . csrf_field() . '<input type="hidden" name="op" value="tune"><input type="hidden" name="domain" value="' . e($domain) . '"><input type="hidden" name="body" value="' . $want . '">'
                    . '<div class="form-foot"><span class="muted">Панель проверит nginx и сравнит ответ сайта до и после. Не прошло — оставит как сейчас.</span><button class="btn primary" type="submit">' . ($old ? 'Обновить настройки' : 'Применить') . '</button></div></form>';
            }
        }
        echo '</section>';
    }

    // История настроек
    $hist = (array) $data['history'];
    $open = (string) ($_GET['h'] ?? '');
    echo '<section class="panel" id="history"><h2>История настроек <span class="badge">' . count($hist) . '</span></h2>'
        . '<p class="muted rules-lead">Каждое изменение настроек сайта через панель оставляет здесь состояние: правила, правки в редакторе настроек, перезапись настроек самой панелью. К любому можно вернуться. '
        . 'Возврат проходит те же проверки и сам становится записью в истории, так что и его можно отменить.</p>';
    if (!$hist) {
        echo '<p class="rules-empty">История начнётся с первого изменения.</p>';
    }
    foreach ($hist as $i => $h) {
        echo '<div class="hist' . ($h['id'] === $open ? ' on' : '') . '"><div class="hist-when"><b>' . date('d.m.Y', (int) $h['time']) . '</b><small>' . date('H:i:s', (int) $h['time']) . '</small></div><div class="hist-what"><b>' . e((string) $h['note']) . '</b>'
            . ($h['user'] !== '' ? '<small>' . e((string) $h['user']) . '</small>' : '') . ($i === 0 ? ' <span class="badge ok">сейчас</span>' : '') . '</div><div class="rm-acts"><a class="btn small" href="' . e($self . '&h=' . $h['id']) . '#history">Что изменилось</a>'
            . ($i === 0 ? '' : '<form method="post" action="' . e($self) . '#history" data-confirm="Вернуть настройки сайта к состоянию от ' . date('d.m.Y H:i', (int) $h['time']) . '? Панель проверит nginx и сайт; если что-то не так, оставит как сейчас.">' . csrf_field()
                . '<input type="hidden" name="op" value="restore"><input type="hidden" name="domain" value="' . e($domain) . '"><input type="hidden" name="id" value="' . e($h['id']) . '"><button class="btn small" type="submit">Вернуть это состояние</button></form>') . '</div></div>';
        if ($h['id'] === $open) {
            $d = helper_json(['rules-history', $domain, $open])['data'] ?? null;
            echo '<div class="hist-diff">';
            if (!is_array($d)) {
                echo '<p class="muted">Это состояние не удалось прочитать.</p>';
            } else {
                $any = false;
                foreach ((array) $d['snap']['files'] as $path => $content) {
                    $before = is_array($d['prev']) ? ($d['prev']['files'][$path] ?? null) : null;
                    if (!is_array($d['prev']) || $before === $content) {
                        continue;
                    }
                    $any = true;
                    $short = strpos($path, '/etc/dewiar-panel/rules/') === 0 ? 'Правила (данные панели)' : (strpos($path, '/etc/nginx/dewiar-rules/') === 0 ? 'Правила (файл для nginx)' : $path);
                    if (strpos($path, '/etc/dewiar-panel/rules/') === 0) {
                        continue; // это те же правила в виде данных: читать разницу удобнее по файлу для nginx
                    }
                    echo '<p class="hist-file">' . e($short) . ($before === null ? ' <span class="badge ok">появился</span>' : ($content === null ? ' <span class="badge none">убран</span>' : '')) . '</p><pre class="code diff">' . diff_html(text_diff((string) $before, (string) $content)) . '</pre>';
                }
                echo is_array($d['prev']) ? ($any ? '' : '<p class="muted">Файлы настроек в этом состоянии такие же, как в предыдущем.</p>') : '<p class="muted">Это самое раннее состояние в истории: сравнивать его не с чем.</p>';
            }
            echo '</div>';
        }
    }
    echo '</section><script src="' . e(asset('rules.js')) . '" defer></script>';
    layout('Правила сайта', 'domains', (string) ob_get_clean(), 'Особое поведение для отдельных адресов сайта и история его настроек с возвратом.');
}
