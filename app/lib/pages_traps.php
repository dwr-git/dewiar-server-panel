<?php
/**
 * Безопасность → Ловушки: приманки с ложными данными для тех, кто ищет на сайтах забытые файлы и страницы входа.
 * Страница показывает, как это работает, какие подделки отдаются, на каких сайтах они стоят и кто на них попался.
 * Всю работу делает помощник (helper_traps.php): только правила, модель в ответах атакующим не участвует.
 */

const TRAPS_MODES = ['auto' => ['Сами, если подключён ИИ', 'Ловушки включаются, когда в панели подключён ИИ-помощник.'], 'on' => ['Включены', 'Работают и без ИИ-помощника.'],
    'off' => ['Выключены', 'Приманки убираются со всех сайтов.']];

function page_security_traps(): void
{
    $user = (string) ($_SESSION['user'] ?? '');
    $self = '?p=security&t=traps';
    $result = null;
    $op = can('admin') ? form_post() : null;
    if ($op === '!csrf') {
        $result = [1, 'Сессия устарела, обновите страницу'];
    } elseif ($op !== null && strpos($op, 'traps_') === 0) {
        session_write_close();
        $d = strtolower(trim((string) ($_POST['domain'] ?? '')));
        if ($op === 'traps_mode' && isset(TRAPS_MODES[(string) ($_POST['mode'] ?? '')])) {
            $result = helper(['traps-set', $user], (string) json_encode(['mode' => (string) $_POST['mode']]));
        } elseif ($op === 'traps_opt' && in_array($_POST['key'] ?? '', ['block', 'slow'], true)) {
            $result = helper(['traps-set', $user], (string) json_encode([(string) $_POST['key'] => !empty($_POST['on'])]));
        } elseif ($op === 'traps_bait') {
            $result = helper(['traps-set', $user], (string) json_encode(['bait' => (string) ($_POST['bait'] ?? ''), 'on' => !empty($_POST['on'])]));
        } elseif ($op === 'traps_site') {
            $result = helper(['traps-site', $d, !empty($_POST['on']) ? 'on' : 'off', $user]);
        } elseif ($op === 'traps_all') {
            $result = helper(['traps-all', $user]);
        } elseif ($op === 'traps_jokes') {
            $result = helper(['traps-jokes']);
        } elseif ($op === 'traps_clear') {
            $result = helper(['traps-clear']);
        }
        session_start();
        if ($result !== null) {
            audit('Ловушки', substr($op, 6) . ($d !== '' ? " $d" : ''), $result[0] === 0);
            if ($result[0] === 0) {
                $_SESSION['flash'] = $result;
                header('Location: ' . $self);
                return;
            }
        }
    }
    $result = $result ?? flash_take();
    $t = helper_json(['traps'])['data'] ?? null;
    ob_start();
    if (!is_array($t)) {
        echo '<p class="alert">Не удалось получить состояние ловушек.</p>';
        layout('Безопасность', 'security-traps', (string) ob_get_clean());
        return;
    }
    if ($result) {
        echo '<section class="panel"><p class="' . ($result[0] === 0 ? 'ok-msg' : 'alert') . '">' . ($result[0] === 0 ? 'Готово.' : 'Не выполнено.') . '</p><pre class="code">' . e(trim($result[1])) . '</pre></section>';
    }
    $admin = can('admin');
    $post = function (string $op, array $fields, string $label, string $cls = '', string $confirm = '') use ($self): string {
        $h = '<form method="post" action="' . e($self) . '"' . ($confirm !== '' ? ' data-confirm="' . e($confirm) . '"' : '') . '>' . csrf_field() . '<input type="hidden" name="op" value="' . e($op) . '">';
        foreach ($fields as $k => $v) {
            $h .= '<input type="hidden" name="' . e($k) . '" value="' . e((string) $v) . '">';
        }
        return $h . '<button class="btn small ' . $cls . '" type="submit">' . e($label) . '</button></form>';
    };
    $sitesOn = array_values(array_filter((array) $t['sites'], function ($s) {
        return !empty($s['on']);
    }));
    $active = !empty($t['active']);
    $state = !$active ? ($t['mode'] === 'off' ? ['off', 'Ловушки выключены', 'Тем, кто ищет на сайтах забытые файлы с паролями, сервер отвечает обычным отказом.']
            : ['off', 'Ловушки ждут ИИ-помощника', 'В режиме «Сами» они включаются, когда в панели подключён ИИ-помощник. Можно включить и без него: выберите «Включены».'])
        : ['ok', 'Ловушки расставлены', 'Сайтов с приманками: ' . count($sitesOn) . ' из ' . count((array) $t['sites']) . '. За неделю: гостей ' . (int) $t['week_ips'] . ', обращений к приманкам ' . (int) $t['week'] . ', заблокировано стражем ' . (int) $t['week_blocked'] . '.'];
    echo '<section class="panel guard-hero guard-' . $state[0] . '"><div class="guard-orb trap-orb" aria-hidden="true"></div><div class="guard-now"><h2>' . e($state[1]) . '</h2><p>' . e($state[2]) . '</p>';
    if ($active && !empty($t['block']) && $t['guard'] !== 'block') {
        echo '<p class="guard-hint">Попавшихся сейчас никто не блокирует: это делает страж в режиме «Сообщать и блокировать». <a href="?p=security&amp;t=guard">Открыть стража</a></p>';
    } elseif ($active && !empty($t['block']) && empty($t['can_block'])) {
        echo '<p class="alert">' . e((string) $t['why']) . '</p>';
    }
    if ($admin) {
        echo '<div class="trap-modes">';
        foreach (TRAPS_MODES as $k => [$name, $about]) {
            echo $t['mode'] === $k ? '<span class="btn small on" title="' . e($about) . '">' . e($name) . '</span>'
                : $post('traps_mode', ['mode' => $k], $name, '', $k === 'off' ? 'Выключить ловушки и убрать приманки со всех сайтов?' : '');
        }
        echo '</div>';
    }
    echo '</div></section>';

    // Как это работает
    echo '<section class="panel"><h2>Как это работает</h2><ol class="trap-how">'
        . '<li><b>Приманка.</b> На сайте появляются адреса, куда обычный посетитель не ходит: <code>/.env</code>, <code>/backup.sql</code>, вход в WordPress там, где WordPress нет. Их перебирают сканеры и программы для взлома.</li>'
        . '<li><b>Подделка.</b> По этим адресам сервер отдаёт заранее написанные файлы: ненастоящие пароли, «дамп базы» с шутками, «сведения о PHP» про Windows 95. Сканер записывает это в отчёт как находку. Настоящего с вашего сервера в подделках нет.</li>'
        . '<li><b>Сигнал.</b> Обращение к приманке — точный признак атаки. Вы получаете сообщение в Telegram, а страж закрывает адрес после второй приманки, не дожидаясь, пока накопится статистика.</li>'
        . '<li><b>Только правила.</b> Атакующим отвечает nginx готовыми файлами. ИИ-помощник в этом не участвует и запросов атакующих не читает, поэтому уговорить или обмануть его нельзя. Его роль — по вашей кнопке написать шутки для подделок.</li>'
        . '<li><b>Без вреда.</b> Панель ничего не делает на стороне гостя: только отвечает на его же запросы к вашему серверу. Приманка не ставится туда, где на сайте есть настоящий файл или страница.</li></ol>'
        . '<p class="muted">Метка этой установки: <code>' . e((string) $t['mark']) . '</code>. Она есть в каждой подделке: по ней вы и честные проверяющие отличите ловушку от настоящей находки. '
        . 'Логин в подделках: <code>' . e((string) $t['canary']) . '</code>. Он ненастоящий; если им попробуют войти в панель, вы узнаете об этом сразу. <a href="?p=help#traps">Подробнее</a></p></section>';

    // Отчёт
    $all = (array) $t['hits'];
    $ownN = count(array_filter($all, function ($h) {
        return !empty($h['own']);
    }));
    $showOwn = !empty($_GET['own']);
    $hits = $showOwn ? $all : array_values(array_filter($all, function ($h) {
        return empty($h['own']);
    }));
    echo '<section class="panel" id="report"><h2>Что они у нас «нашли» <span class="badge">' . count($hits) . '</span></h2>';
    if (!$hits && $ownN) {
        echo '<p class="muted">Чужих гостей пока не было. Обращений из вашей сети: ' . $ownN . '. <a href="' . e($self) . '&amp;own=1#report">Показать</a></p>';
    }
    if (!$hits && !$ownN) {
        echo '<p class="rules-empty">Пока никто не попался. Сканеры обходят адреса постоянно, так что первые гости обычно появляются в течение суток.</p>';
    } elseif ($hits) {
        $names = array_column((array) $t['baits'], 'title', 'id') + ['canary' => 'Вход с логином из подделки'];
        $gets = array_column((array) $t['baits'], 'gets', 'id') + ['canary' => 'отказ во входе'];
        echo '<div class="scroll-x"><table class="trap-hits"><thead><tr><th>Когда</th><th>Гость</th><th>Сайт</th><th>За чем пришёл</th><th>Что унёс</th><th>Итог</th></tr></thead><tbody>';
        foreach (array_slice($hits, 0, 60) as $h) {
            echo '<tr' . (!empty($h['own']) ? ' class="own"' : '') . '><td class="nowrap">' . date('d.m H:i:s', (int) $h['t']) . '</td><td class="mono nowrap">' . e((string) $h['ip']) . '</td><td>' . e((string) $h['site']) . '</td><td><span class="mono">'
                . e((string) $h['path']) . '</span><small>' . e((string) ($names[$h['bait']] ?? '')) . '</small></td><td>' . e((string) ($gets[$h['bait']] ?? '')) . '</td><td>'
                . (!empty($h['own']) ? '<span class="badge none">ваша сеть</span>' : (!empty($h['blocked']) ? '<span class="badge ok">заблокирован</span>' : '<span class="badge warn">записан</span>')) . '</td></tr>';
        }
        echo '</tbody></table></div><div class="form-foot"><span class="muted">Показаны последние ' . min(60, count($hits)) . '. ' . ($showOwn ? 'Вместе с обращениями из вашей сети: они не считаются атакой. <a href="' . e($self) . '#report">Скрыть их</a>'
            : ($ownN ? 'Обращения из вашей сети и с адресов, с которых вы работаете в панели, не считаются атакой: их ' . $ownN . '. <a href="' . e($self) . '&amp;own=1#report">Показать</a>' : '')) . '</span><span class="rm-acts">'
            . ai_explain_btn('В Dewiar Server Panel сработали ловушки (приманки с ложными данными). За неделю: обращений ' . (int) $t['week'] . ', разных адресов ' . (int) $t['week_ips'] . ', заблокировано ' . (int) $t['week_blocked']
                . '. Чаще всего приходили за: ' . implode(', ', array_slice(array_keys(array_count_values(array_column($hits, 'path'))), 0, 6)) . '. Объясни простыми словами, что ищут такие сканеры и что мне стоит проверить на своих сайтах.', 'Разобрать с ИИ-помощником')
            . ($admin ? $post('traps_clear', [], 'Очистить отчёт', '', 'Очистить список срабатываний?') : '') . '</span></div>';
    }
    echo '</section>';

    // Подделки
    echo '<section class="panel" id="baits"><h2>Подделки</h2><p class="muted rules-lead">Что получает тот, кто пришёл по адресу приманки. Любую можно выключить.</p>';
    foreach ((array) $t['baits'] as $b) {
        echo '<div class="rule' . ($b['on'] ? '' : ' off') . '"><div class="rule-main"><b>' . e((string) $b['title']) . '</b>' . ($b['on'] ? '' : ' <span class="badge none">выключена</span>') . ((int) $b['hits'] ? ' <span class="badge warn">за неделю: ' . (int) $b['hits'] . '</span>' : '')
            . '<p><span class="mono">' . e(implode('  ', (array) $b['paths'])) . '</span> → ' . e((string) $b['gets']) . '</p><details><summary>Показать подделку</summary><pre class="code trap-sample">' . e((string) $b['sample']) . (mb_strlen((string) $b['sample']) >= 700 ? "\n…" : '') . '</pre></details></div>'
            . ($admin ? '<div class="rule-acts">' . $post('traps_bait', ['bait' => $b['id'], 'on' => $b['on'] ? '' : '1'], $b['on'] ? 'Выключить' : 'Включить') . '</div>' : '') . '</div>';
    }
    if ($admin) {
        echo '<div class="trap-opts"><div><b>Шутки в подделках</b><p class="muted">' . ((int) $t['own_jokes'] ? 'Сейчас стоят шутки, написанные вашим ИИ-помощником: ' . (int) $t['own_jokes'] . '.' : 'Сейчас стоят встроенные шутки.')
            . ' По кнопке подключённая модель придумает новые. Её ответ принимается только как короткие строки текста: строка с любым лишним знаком отбрасывается.</p></div>'
            . (!empty($t['ai']) ? $post('traps_jokes', [], 'Попросить ИИ придумать новые') : '<span class="muted">ИИ-помощник не подключён</span>') . '</div>'
            . '<div class="trap-opts"><div><b>Тянуть время</b><p class="muted">«Резервная копия базы» отдаётся со скоростью 2 КБ в секунду: сканер ждёт её полторы минуты. Серверу это почти ничего не стоит.</p></div>'
            . $post('traps_opt', ['key' => 'slow', 'on' => !empty($t['slow']) ? '' : '1'], !empty($t['slow']) ? 'Выключить' : 'Включить') . '</div>'
            . '<div class="trap-opts"><div><b>Звать стража</b><p class="muted">После второй приманки страж закрывает адрес на время, как при обычной атаке. Работает, когда страж в режиме «Сообщать и блокировать».</p></div>'
            . $post('traps_opt', ['key' => 'block', 'on' => !empty($t['block']) ? '' : '1'], !empty($t['block']) ? 'Выключить' : 'Включить') . '</div>';
    }
    echo '</section>';

    // Сайты
    $rest = count(array_filter((array) $t['sites'], function ($s) {
        return empty($s['on']);
    }));
    echo '<section class="panel" id="sites"><h2>Сайты <span class="badge">' . count($sitesOn) . ' из ' . count((array) $t['sites']) . '</span></h2>'
        . '<p class="muted rules-lead">На сайты, созданные в панели, ловушки встают сами. Сайты, созданные не в панели, она без вашей кнопки не меняет: поставьте ловушки на них здесь. '
        . 'Каждая установка проверяется (nginx и ответ сайта до и после) и записывается в историю настроек сайта, так что её можно вернуть.</p>';
    foreach ((array) $t['sites'] as $s) {
        $skip = (array) $s['skip'];
        echo '<div class="hist"><div class="hist-when"><b>' . e((string) $s['domain']) . '</b><small>' . ($s['managed'] ? 'создан в панели' : 'создан не в панели') . '</small></div><div class="hist-what">'
            . ($s['on'] ? '<span class="badge ok">стоят: ' . count((array) $s['paths']) . '</span>' : '<span class="badge none">не стоят</span>')
            . ($s['on'] && $skip ? ' <details class="trap-skip"><summary>пропущено адресов: ' . count($skip) . '</summary><ul>' . implode('', array_map(function ($p, $why) {
                return '<li><span class="mono">' . e((string) $p) . '</span>: ' . e((string) $why) . '</li>';
            }, array_keys($skip), $skip)) . '</ul></details>' : '') . '</div><div class="rm-acts">'
            . ($admin ? $post('traps_site', ['domain' => $s['domain'], 'on' => $s['on'] ? '' : '1'], $s['on'] ? 'Убрать' : 'Поставить') : '') . '</div></div>';
    }
    if ($admin && $rest && $active) {
        echo '<div class="form-foot"><span class="muted">Без ловушек сайтов: ' . $rest . '.</span>' . $post('traps_all', [], 'Поставить на все сайты', 'primary', 'Поставить ловушки на все сайты, включая созданные не в панели? В настройки каждого добавится одна строка; убрать её можно кнопкой «Убрать» или через историю настроек.') . '</div>';
    }
    echo '</section>';
    layout('Безопасность', 'security-traps', (string) ob_get_clean(), 'Приманки с ложными данными для тех, кто ищет на сайтах забытые файлы с паролями. Только правила, без вреда гостю.');
}
