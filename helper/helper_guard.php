<?php
/**
 * Страж: сам замечает атаку на сайты, сам временно закрывает нарушителей и отчитывается.
 *
 * Зачем. «Экран» показывает атаку, но заблокировать источник может только человек, который в эту минуту на него смотрит.
 * Автоматический инструмент работает быстрее человека. Страж делает то же, что сделал бы владелец, глядя на экран:
 * по тем же уликам, той же временной блокировкой, только сразу и круглые сутки.
 *
 * Почему решает правило, а не ИИ. Решение «закрыть адрес» страж принимает по счётчикам из журналов, а не по тексту:
 * так его нельзя уговорить строкой, которую нападающий сам подложил в журнал, он работает без интернета и за секунды.
 * ИИ-помощник нужен после: объяснить отчёт человеческими словами — по кнопке, как и раньше.
 *
 * Рамки, за которые страж не выходит:
 *  - закрывает только отдельные адреса с уликами (подбор пароля, поиск уязвимостей, шквал), замеченные дважды подряд;
 *  - только временно, на тот же срок, что и блокировка с экрана; снять можно в любой момент;
 *  - никогда не трогает: адреса, отмеченные «своими»; адреса, с которых входили в панель; сам сервер и частные сети;
 *    проверенных поисковых роботов; ничего не закрывает, если перед сайтами похоже стоит CDN;
 *  - не больше GUARD_MAX_HOUR блокировок в час и GUARD_MAX_ACTIVE одновременно: при распределённой атаке он останавливается
 *    и зовёт человека, а не закрывает полмира;
 *  - больше он не делает ничего: не правит настройки, не останавливает службы, не трогает файлы.
 *
 * По умолчанию выключен. Режимы: off — выключен, watch — только сообщает, block — сообщает и блокирует.
 */

const GUARD_FILE = '/etc/dewiar-panel/guard.json';
const GUARD_DIR = '/var/lib/dewiar-checks/guard';
const GUARD_TICK = 30;        // как часто страж смотрит на журналы, секунд
const GUARD_LOOP = 285;       // сколько живёт один запуск цикла: его перезапускает таймер панели раз в 5 минут
const GUARD_CONFIRM = 2;      // сколько проверок подряд источник должен выглядеть нападающим, прежде чем страж его закроет
const GUARD_ACTIVE = 180;     // источник считается действующим, если обращался не раньше стольких секунд назад
const GUARD_QUIET = 300;      // атака считается законченной после стольких секунд без действующих нарушителей
const GUARD_MAX_HOUR = 20;    // блокировок в час, не больше
const GUARD_MAX_ACTIVE = 100; // блокировок стража одновременно, не больше
const GUARD_STEPS = [4, 24, 168]; // часы блокировки: первый раз, повторно, в третий раз и дальше
const GUARD_KEEP = 200;       // сколько отчётов хранить
const GUARD_KINDS = ['brute' => 'подбор пароля', 'scan' => 'поиск уязвимостей', 'flood' => 'шквал запросов'];
// Поисковые роботы, которых страж не закрывает, если их имя подтверждается обратным и прямым запросом DNS
const GUARD_BOTS = '~\.(googlebot\.com|google\.com|search\.msn\.com|yandex\.(ru|net|com)|applebot\.apple\.com|crawl\.baidu\.(com|jp)|duckduckgo\.com|mail\.ru)$~i';

function guard_cfg(): array
{
    $c = json_decode((string) @file_get_contents(GUARD_FILE), true);
    $c = (is_array($c) ? $c : []) + ['mode' => 'off', 'since' => 0];
    if (!in_array($c['mode'], ['off', 'watch', 'block'], true)) {
        $c['mode'] = 'off';
    }
    return $c;
}

function guard_state(?array $set = null): array
{
    $f = GUARD_DIR . '/state.json';
    if ($set !== null) {
        if (!is_dir(GUARD_DIR)) {
            @mkdir(GUARD_DIR, 0700, true);
        }
        @file_put_contents("$f.tmp", json_encode($set, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE), LOCK_EX);
        @rename("$f.tmp", $f);
        return $set;
    }
    $s = json_decode((string) @file_get_contents($f), true);
    return (is_array($s) ? $s : []) + ['seen' => [], 'episode' => null, 'blocks' => [], 'tick' => 0, 'bots' => [], 'cant' => ''];
}

/**
 * Адреса, которые человек разблокировал сам: адрес → когда. Страж уважает это решение и не закрывает адрес
 * за то, что тот делал до разблокировки. С параметром — запоминает адрес.
 */
function guard_freed(?string $add = null): array
{
    $f = GUARD_DIR . '/freed.json';
    $l = json_decode((string) @file_get_contents($f), true);
    $l = array_filter(is_array($l) ? $l : [], function ($t) {
        return (int) $t > time() - 86400;
    });
    if ($add !== null && strpos($add, '/') === false) {
        if (!is_dir(GUARD_DIR)) {
            @mkdir(GUARD_DIR, 0700, true);
        }
        $l[$add] = time();
        @file_put_contents($f, json_encode($l), LOCK_EX);
    }
    return $l;
}

/** Чем страж может блокировать: [можно ли, пояснение]. */
/**
 * Нарастающая блокировка. Первый раз адрес закрывается на 4 часа; если он попадается снова в течение 30 дней —
 * на сутки, в третий раз и дальше — на неделю. Возвращает [часы, который раз]. $commit — записать, что блокировка сделана.
 */
function guard_repeat(string $ip, bool $commit = false): array
{
    $file = GUARD_DIR . '/repeat.json';
    $all = json_decode((string) @file_get_contents($file), true) ?: [];
    $e = isset($all[$ip]) && (int) $all[$ip][1] > time() - 30 * 86400 ? $all[$ip] : [0, 0];
    $n = (int) $e[0];
    $hours = GUARD_STEPS[min($n, count(GUARD_STEPS) - 1)];
    if ($commit) {
        $all[$ip] = [$n + 1, time()];
        foreach ($all as $k => $v) {
            if ((int) $v[1] < time() - 30 * 86400) {
                unset($all[$k]);
            }
        }
        if (!is_dir(GUARD_DIR)) {
            @mkdir(GUARD_DIR, 0700, true);
        }
        @file_put_contents($file, json_encode(array_slice($all, -5000, null, true)), LOCK_EX);
    }
    return [$hours, $n + 1];
}

/** «4 ч», «сутки», «неделю»: на сколько закрыт адрес. */
function guard_hours_text(int $h): string
{
    return $h >= 168 ? 'неделю' : ($h >= 24 ? 'сутки' : "$h ч");
}

function guard_can_block(): array
{
    $cs = crowdsec_status();
    if (!empty($cs['active']) && which(['cscli'])) {
        return [true, 'через CrowdSec'];
    }
    if (!which(['ufw'])) {
        return [false, 'На сервере нет ни файрвола ufw, ни CrowdSec: блокировать нечем. Включите файрвол: «Безопасность» → «Файрвол».'];
    }
    run(['ufw', 'status'], $o);
    if (!preg_match('/^Status:\s*active/mi', (string) $o)) {
        return [false, 'Файрвол выключен, поэтому блокировки не подействуют. Включите его: «Безопасность» → «Файрвол».'];
    }
    return [true, 'правилами файрвола'];
}

/** Адреса, с которых за последние две недели работали в панели, войдя в неё: их страж не закрывает никогда. */
function guard_admin_ips(): array
{
    $panel = is_file(PANEL_CFG) ? (array) (include PANEL_CFG) : [];
    $file = (string) ($panel['data_dir'] ?? '/var/lib/dewiar-panel') . '/audit.log';
    $out = [];
    foreach (array_slice(@file($file, FILE_IGNORE_NEW_LINES) ?: [], -3000) as $l) {
        $r = json_decode($l, true);
        // Только действия вошедшего человека. Неудачная попытка входа записывается без имени («-»): если считать и её,
        // любой, кто один раз ошибся паролем у входа в панель, на две недели стал бы для стража «своим».
        if (is_array($r) && (int) ($r[0] ?? 0) > time() - 14 * 86400 && (string) ($r[1] ?? '-') !== '-' && ($r[5] ?? null) !== false && filter_var((string) ($r[2] ?? ''), FILTER_VALIDATE_IP)) {
            $out[(string) $r[2]] = true;
        }
    }
    return array_keys($out);
}

/** Настоящий ли это поисковый робот: имя адреса принадлежит поисковику и само указывает обратно на этот адрес. */
function guard_good_bot(string $ip, array &$cache): bool
{
    if (isset($cache[$ip]) && $cache[$ip][1] > time() - 86400) {
        return (bool) $cache[$ip][0];
    }
    $host = (string) @gethostbyaddr($ip);
    $ok = $host !== '' && $host !== $ip && preg_match(GUARD_BOTS, '.' . $host) && in_array($ip, (array) @gethostbynamel($host), true);
    $cache[$ip] = [$ok ? 1 : 0, time()];
    if (count($cache) > 300) {
        $cache = array_slice($cache, -200, null, true);
    }
    return $ok;
}

function guard_event(array &$ep, string $kind, string $text): void
{
    $ep['events'][] = [time(), $kind, $text];
    if (count($ep['events']) > 400) {
        $ep['events'] = array_slice($ep['events'], -400);
    }
}

/** Первая буква заглавная: ucfirst не понимает русских букв. */
function guard_cap(string $s): string
{
    return mb_strtoupper(mb_substr($s, 0, 1)) . mb_substr($s, 1);
}

function guard_plural(int $n, string $one, string $few, string $many): string
{
    $m = $n % 100;
    $d = $n % 10;
    return $n . ' ' . ($m >= 11 && $m <= 14 ? $many : ($d === 1 ? $one : ($d >= 2 && $d <= 4 ? $few : $many)));
}

/** Сводка эпизода одной строкой: «поиск уязвимостей — 3 источника, подбор пароля — 1». */
function guard_kinds_text(array $ep): string
{
    $k = [];
    foreach ($ep['sources'] as $s) {
        $k[$s['label']] = ($k[$s['label']] ?? 0) + 1;
    }
    arsort($k);
    $out = [];
    foreach ($k as $label => $n) {
        $out[] = (GUARD_KINDS[$label] ?? $label) . ': ' . guard_plural($n, 'источник', 'источника', 'источников');
    }
    return implode(', ', $out);
}

function guard_sites_text(array $ep): string
{
    $s = (array) $ep['sites'];
    arsort($s);
    $names = array_slice(array_map('strval', array_keys($s)), 0, 3);
    return $names ? implode(', ', $names) . (count($s) > 3 ? ' и ещё ' . (count($s) - 3) : '') : 'сайты сервера';
}

function guard_tell(string $text): void
{
    if (function_exists('alerts_send') && alerts_cfg()['token'] !== '') {
        alerts_send($text); // Telegram не подключён или недоступен — отчёт всё равно остаётся в панели
    }
}

function guard_save_episode(array $ep): void
{
    if (!is_dir(GUARD_DIR . '/log')) {
        @mkdir(GUARD_DIR . '/log', 0700, true);
    }
    @file_put_contents(GUARD_DIR . '/log/' . $ep['id'] . '.json', json_encode($ep, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE), LOCK_EX);
    $all = glob(GUARD_DIR . '/log/*.json') ?: [];
    sort($all);
    foreach (array_slice($all, 0, max(0, count($all) - GUARD_KEEP)) as $old) {
        @unlink($old);
    }
}

/** Отвечали ли сайты, пока шла атака: по истории проверок доступности. */
function guard_sites_down(array $ep): array
{
    $down = [];
    foreach (checks_read() as $d => $rows) {
        if (!isset($ep['sites'][$d])) {
            continue;
        }
        foreach ($rows as $r) {
            if ($r[0] >= $ep['start'] - 60 && $r[0] <= $ep['end'] + 300 && check_state($r)[0] === 'bad') {
                $down[(string) $d] = date('H:i', (int) $r[0]);
                break;
            }
        }
    }
    return $down;
}

/** Закрывает эпизод: итог, отчёт, сообщение. */
function guard_close(array $ep): array
{
    $ep['end'] = (int) $ep['last_active'];
    $total = count($ep['sources']);
    $blocked = count(array_filter($ep['sources'], function ($s) {
        return !empty($s['blocked_at']);
    }));
    $ep['down'] = guard_sites_down($ep);
    $mins = max(1, (int) round(($ep['end'] - $ep['start']) / 60));
    if ($ep['mode'] === 'block' && $total > 0 && $blocked === $total) {
        $ep['result'] = 'beaten';
        $head = 'атака отбита';
        $what = 'Все нарушители закрыты: ' . guard_plural($blocked, 'адрес', 'адреса', 'адресов') . '. Впервые попавшиеся — на ' . SCREEN_BLOCK_HOURS . ' ч, повторные — на сутки или неделю.';
    } elseif ($blocked > 0) {
        $ep['result'] = 'partly';
        $head = 'атака закончилась';
        $what = "Закрыто нарушителей: $blocked из $total. Остальных страж не тронул: причины в отчёте.";
    } else {
        $ep['result'] = 'watched';
        $head = 'атака закончилась';
        $what = $ep['mode'] === 'block' ? 'Страж никого не закрыл: причины в отчёте.' : 'Страж только наблюдал: блокировок не делал.';
    }
    guard_event($ep, 'end', guard_cap($head) . '. ' . $what);
    $cc = [];
    foreach ($ep['sources'] as $s) {
        if ($s['cc'] !== '') {
            $cc[$s['cc']] = ($cc[$s['cc']] ?? 0) + 1;
        }
    }
    arsort($cc);
    $from = implode(', ', array_map(function ($c, $n) {
        return $c . ($n > 1 ? " $n" : '');
    }, array_keys(array_slice($cc, 0, 5, true)), array_slice($cc, 0, 5, true)));
    guard_tell(($ep['result'] === 'beaten' ? '✅' : 'ℹ️') . " Страж: $head\n"
        . 'Сайты: ' . guard_sites_text($ep) . "\n"
        . "Длилась $mins мин. " . guard_cap(guard_kinds_text($ep)) . '.' . ($from !== '' ? " Откуда: $from." : '') . "\n"
        . $what . "\n"
        . ($ep['down'] ? 'Не отвечали: ' . implode(', ', array_map(function ($d, $t) {
            return "$d (с $t)";
        }, array_keys($ep['down']), $ep['down'])) . ".\n" : "Сайты всё это время отвечали.\n")
        . 'Отчёт: «Безопасность» → «Страж».');
    guard_save_episode($ep);
    return $ep;
}

/** Одна проверка: посмотреть на журналы, открыть или закрыть эпизод, в режиме block закрыть подтверждённых нарушителей. */
function guard_tick(): void
{
    $cfg = guard_cfg();
    if ($cfg['mode'] === 'off') {
        return;
    }
    if (function_exists('traps_tick')) {
        traps_tick(); // обращение к приманке — точный признак атаки: смотрим их в том же ритме, что и журналы
    }
    if (!is_dir(GUARD_DIR)) {
        @mkdir(GUARD_DIR, 0700, true);
    }
    $lock = @fopen(GUARD_DIR . '/tick.lock', 'c'); // две проверки разом открыли бы одну атаку дважды
    if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
        return;
    }
    $scan = screen_scan('');
    if (!isset($scan['rows'])) {
        return; // журналы сейчас разбирает открытый экран: посмотрим в следующий раз
    }
    $now = time();
    $st = guard_state();
    $st['tick'] = $now;

    $attackers = [];
    $freed = guard_freed();
    foreach ($scan['rows'] as $r) {
        if (isset($freed[(string) $r['ip']]) && (int) $r['last'] <= (int) $freed[(string) $r['ip']]) {
            continue; // человек разблокировал этот адрес, и с тех пор тот не обращался
        }
        if ((int) $r['rank'] === 2 && $now - (int) $r['last'] <= GUARD_ACTIVE) {
            $attackers[(string) $r['ip']] = $r;
        }
    }
    foreach ($attackers as $ip => $r) {
        $st['seen'][$ip] = ['n' => (int) ($st['seen'][$ip]['n'] ?? 0) + 1, 't' => $now];
    }
    foreach ($st['seen'] as $ip => $v) {
        if (!isset($attackers[$ip])) {
            unset($st['seen'][$ip]); // пропал из действующих: в следующий раз подтверждаем заново
        }
    }
    $confirmed = array_filter($attackers, function ($r) use ($st) {
        return (int) ($st['seen'][(string) $r['ip']]['n'] ?? 0) >= GUARD_CONFIRM;
    });
    $open = array_filter($confirmed, function ($r) {
        return empty($r['blocked']);
    });

    $ep = is_array($st['episode']) ? $st['episode'] : null;
    if ($ep === null && $open) {
        $ep = ['id' => date('Ymd-His', $now), 'start' => $now, 'end' => 0, 'mode' => $cfg['mode'], 'sites' => [], 'sources' => [], 'events' => [],
            'last_active' => $now, 'result' => '', 'capped' => false, 'down' => [], 'peak' => 0];
    }
    if ($ep === null) {
        guard_state($st);
        return;
    }
    $ep['mode'] = $cfg['mode'] === 'block' ? 'block' : $ep['mode']; // режим усилили посреди атаки — действуем по новому
    $new = 0;
    foreach ($confirmed as $ip => $r) {
        if (!isset($ep['sources'][$ip])) {
            if (count($ep['sources']) >= 300 || !empty($r['blocked'])) { // уже закрытый раньше адрес — не участник этой атаки
                continue;
            }
            $ep['sources'][$ip] = ['cc' => (string) $r['cc'], 'label' => (string) $r['label'], 'first' => $now, 'blocked_at' => 0, 'until' => 0, 'skip' => ''];
            $new++;
        }
        $ep['sources'][$ip] = ['hits' => (int) $r['hits'], 'rpm' => (float) $r['rpm'], 'e4' => (int) $r['e4'], 'e5' => (int) $r['e5'], 'sites' => (array) $r['sites'], 'last' => (int) $r['last'],
            'label' => (string) $r['label']] + $ep['sources'][$ip];
        foreach ((array) $r['sites'] as $d) {
            $ep['sites'][$d] = ($ep['sites'][$d] ?? 0) + 1;
        }
    }
    $ep['peak'] = max((int) $ep['peak'], (int) max(array_map('intval', array_column((array) $scan['series'], 0)) ?: [0]));
    if ($open) {
        $ep['last_active'] = $now;
    }
    [$can, $canText] = $ep['mode'] === 'block' ? guard_can_block() : [false, ''];
    if (!$ep['events']) { // первое сообщение — до блокировок: сначала «началась», потом что сделано
        guard_event($ep, 'start', 'Началась атака на ' . guard_sites_text($ep) . ': ' . guard_kinds_text($ep) . '.');
        guard_tell("🛡 Страж: началась атака\nСайты: " . guard_sites_text($ep) . "\nЧто вижу: " . guard_kinds_text($ep) . ".\n"
            . ($ep['mode'] !== 'block' ? 'Режим «только сообщать»: блокировок не делаю. Откройте «Экран».'
                : ($can ? 'Закрываю нарушителей: впервые на ' . SCREEN_BLOCK_HOURS . ' ч, повторных на сутки и дольше.' : "Закрыть не могу. $canText")));
    }

    // Блокировки: только в режиме block, только подтверждённых и ещё не закрытых, в пределах рамок
    if ($ep['mode'] === 'block' && $open) {
        $st['blocks'] = array_values(array_filter((array) $st['blocks'], function ($t) use ($now) {
            return $t > $now - 3600;
        }));
        $active = count(array_filter(screen_blocks(), function ($b) {
            return $b['who'] === 'guard';
        }));
        $admins = null;
        foreach ($open as $ip => $r) {
            if (!isset($ep['sources'][$ip]) || !empty($ep['sources'][$ip]['blocked_at'])) {
                continue;
            }
            $src = &$ep['sources'][$ip];
            $skip = '';
            if (!$can) {
                $skip = $canText;
            } elseif (!empty($scan['cdn_hint'])) {
                $skip = 'Похоже, перед сайтами стоит CDN или прокси: в журнале его адрес, а не нападающего. Закрыть его — значит закрыть сайт для всех.';
            } elseif (in_array($ip, $admins ?? ($admins = guard_admin_ips()), true)) {
                $skip = 'С этого адреса недавно работали в панели: страж такие адреса не закрывает.';
            } elseif ($r['label'] === 'flood' && guard_good_bot($ip, $st['bots'])) {
                $skip = 'Это настоящий поисковый робот: его имя подтверждено. Страж роботов поисковиков не закрывает.';
            } elseif (count($st['blocks']) >= GUARD_MAX_HOUR || $active >= GUARD_MAX_ACTIVE) {
                $skip = 'Достигнут предел: не больше ' . GUARD_MAX_HOUR . ' блокировок в час и ' . GUARD_MAX_ACTIVE . ' одновременно.';
                if (!$ep['capped']) {
                    $ep['capped'] = true;
                    guard_event($ep, 'cap', 'Нарушителей больше, чем страж закрывает сам: похоже на распределённую атаку. Дальше нужны вы.');
                    guard_tell("⚠️ Страж: нарушителей слишком много\nСайты: " . guard_sites_text($ep) . "\nЯ закрыл " . guard_plural(count($st['blocks']), 'адрес', 'адреса', 'адресов')
                        . " за час и остановился: это мой предел, чтобы не закрыть лишнего. Похоже на распределённую атаку.\nОткройте «Экран»: дальше решать вам.");
                }
            } elseif (($err = screen_block_do($ip, '', 'guard', guard_repeat($ip)[0])) !== null) {
                $skip = 'Не получилось: ' . mb_substr($err, 0, 200);
            }
            if ($skip === '') {
                [$hrs, $nth] = guard_repeat($ip, true);
                $src['blocked_at'] = $now;
                $src['until'] = $now + $hrs * 3600;
                $src['nth'] = $nth;
                $src['skip'] = '';
                $st['blocks'][] = $now;
                $active++;
                guard_event($ep, 'block', "Закрыт $ip" . ($r['cc'] !== '' ? " ({$r['cc']})" : '') . ': ' . (GUARD_KINDS[$r['label']] ?? $r['label']) . ', ' . guard_plural((int) $r['hits'], 'запрос', 'запроса', 'запросов')
                    . ', ' . (int) $r['e4'] . ' отказов. ' . ($nth > 1 ? "Попался уже $nth-й раз: закрыт на " . guard_hours_text($hrs) . ', до ' . date('d.m H:i', $src['until']) : 'До ' . date('H:i', $src['until'])) . '.');
            } elseif ($src['skip'] !== $skip) {
                $src['skip'] = $skip;
                guard_event($ep, 'skip', "Не закрыт $ip: $skip");
            }
            unset($src);
        }
    }
    if ($now - (int) $ep['last_active'] >= GUARD_QUIET) {
        guard_close($ep);
        $st['episode'] = null;
    } else {
        $st['episode'] = $ep;
        guard_save_episode($ep);
    }
    guard_state($st);
}

/** Цикл стража: проверка каждые GUARD_TICK секунд. Один на сервер; перезапускается таймером панели. */
function guard_loop(): void
{
    if (!is_dir(GUARD_DIR)) {
        @mkdir(GUARD_DIR, 0700, true);
    }
    $lock = @fopen(GUARD_DIR . '/loop.lock', 'c');
    if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
        return; // цикл уже идёт
    }
    @set_time_limit(0);
    $until = time() + GUARD_LOOP;
    while (time() < $until && guard_cfg()['mode'] !== 'off') {
        $t = microtime(true);
        try {
            guard_tick();
        } catch (Throwable $e) {
            @file_put_contents(GUARD_DIR . '/error.log', date('c') . ' ' . $e->getMessage() . "\n", FILE_APPEND);
        }
        $rest = GUARD_TICK - (microtime(true) - $t);
        if ($rest > 0 && time() + $rest < $until) {
            usleep((int) ($rest * 1000000));
        } else {
            break;
        }
    }
    flock($lock, LOCK_UN);
}

/** Раз в пять минут из таймера панели: если страж включён, запускает его цикл в фоне. */
function guard_spawn(): void
{
    if (guard_cfg()['mode'] === 'off') {
        return;
    }
    $self = is_file('/usr/local/sbin/dewiar-helper') ? ['/usr/local/sbin/dewiar-helper'] : [PHP_BINARY, $_SERVER['SCRIPT_FILENAME']];
    // Цикл должен пережить того, кто его запустил. Таймер панели — служба systemd: когда она завершается, systemd завершает
    // и всё, что она запустила в фоне. Поэтому цикл получает собственную единицу systemd; nohup остаётся для систем без systemd.
    if (which(['systemd-run'])) {
        $unit = 'dewiar-guard-' . time();
        if (run(array_merge(['systemd-run', '--no-block', '--collect', '--quiet', '--unit', $unit], $self, ['guard-loop']), $o) === 0
            || run(array_merge(['systemd-run', '--no-block', '--quiet', '--unit', $unit . 'b'], $self, ['guard-loop']), $o) === 0) {
            return;
        }
    }
    run(['sh', '-c', 'nohup ' . implode(' ', array_map('escapeshellarg', array_merge($self, ['guard-loop']))) . ' >/dev/null 2>&1 &'], $o);
}

function guard_set(string $mode): void
{
    if (!in_array($mode, ['off', 'watch', 'block'], true)) {
        fail('Неизвестный режим стража.');
    }
    $c = guard_cfg();
    $was = $c['mode'];
    $c['mode'] = $mode;
    $c['since'] = $mode === 'off' ? 0 : ($was === 'off' ? time() : (int) $c['since']);
    file_put_contents(GUARD_FILE, json_encode($c));
    chmod(GUARD_FILE, 0600);
    if ($mode === 'off') {
        echo "Страж выключен. Блокировки, которые он уже поставил, снимутся сами в свой срок; снять раньше можно на странице стража.\n";
        exit(0);
    }
    guard_spawn();
    [$can, $how] = guard_can_block();
    $tg = alerts_cfg()['token'] !== '';
    echo $mode === 'watch' ? "Страж включён: наблюдает и сообщает, блокировок не делает.\n"
        : ($can ? "Страж включён: наблюдает, сообщает и сам закрывает нарушителей на " . SCREEN_BLOCK_HOURS . " ч ($how).\n" : "Страж включён, но закрывать нарушителей пока не может. $how\n");
    echo $tg ? "Сообщения о начале и конце атаки придут в Telegram.\n" : "Telegram не подключён: сообщений не будет, отчёты останутся на этой странице. Подключить: «Настройки» → «Оповещения».\n";
    exit(0);
}

/** Для страницы: режим, состояние, чем блокирует, отчёты. */
function guard_report(string $id = ''): array
{
    $cfg = guard_cfg();
    $st = guard_state();
    [$can, $how] = guard_can_block();
    $blocks = [];
    foreach (screen_blocks() as $t => $b) {
        if ($b['who'] === 'guard') {
            $blocks[] = ['target' => (string) $t, 'until' => (int) $b['until'], 'at' => (int) $b['at']];
        }
    }
    $out = ['mode' => $cfg['mode'], 'since' => (int) $cfg['since'], 'can_block' => $can, 'how' => $how, 'telegram' => alerts_cfg()['token'] !== '',
        'alive' => $cfg['mode'] !== 'off' && (int) $st['tick'] > time() - 120, 'tick' => (int) $st['tick'], 'now' => time(),
        'attack' => is_array($st['episode']), 'blocks' => $blocks, 'hours' => SCREEN_BLOCK_HOURS,
        'limits' => ['hour' => GUARD_MAX_HOUR, 'active' => GUARD_MAX_ACTIVE, 'confirm' => GUARD_CONFIRM * GUARD_TICK], 'episodes' => [], 'episode' => null];
    $files = glob(GUARD_DIR . '/log/*.json') ?: [];
    rsort($files);
    foreach (array_slice($files, 0, 60) as $f) {
        $e = json_decode((string) @file_get_contents($f), true);
        if (!is_array($e)) {
            continue;
        }
        $out['episodes'][] = ['id' => (string) $e['id'], 'start' => (int) $e['start'], 'end' => (int) $e['end'], 'mode' => (string) $e['mode'], 'result' => (string) $e['result'],
            'sites' => array_slice(array_map('strval', array_keys((array) $e['sites'])), 0, 4), 'sources' => count((array) $e['sources']),
            'blocked' => count(array_filter((array) $e['sources'], function ($s) {
                return !empty($s['blocked_at']);
            })), 'kinds' => guard_kinds_text($e), 'down' => (array) ($e['down'] ?? [])];
        if ($id !== '' && $e['id'] === $id) {
            $live = screen_blocks();
            foreach ($e['sources'] as $ip => &$s) {
                $s['still'] = isset($live[$ip]) ? (int) $live[$ip]['until'] : 0; // закрыт ли адрес сейчас
            }
            unset($s);
            $e['kinds'] = guard_kinds_text($e);
            $out['episode'] = $e;
        }
    }
    return $out;
}

function guard_dispatch(string $cmd, array $argv): bool
{
    switch ($cmd) {
        case 'guard':
            $id = (string) ($argv[2] ?? '');
            echo json_encode(guard_report(preg_match('/^\d{8}-\d{6}$/', $id) ? $id : ''), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
            return true;
        case 'guard-set':
            guard_set((string) ($argv[2] ?? ''));
            return true;
        case 'guard-loop':
            guard_loop();
            return true;
        case 'guard-tick': // одна проверка сразу: для стенда и для диагностики
            guard_tick();
            return true;
    }
    return false;
}
