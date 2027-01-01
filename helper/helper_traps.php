<?php
/**
 * Ловушки: приманки для тех, кто ищет на сайтах забытые файлы с паролями, резервные копии и страницы входа.
 *
 * Как устроено. На сайте появляются адреса, куда обычный посетитель не ходит: /.env, /backup.sql, /wp-login.php там,
 * где WordPress нет. По этим адресам nginx отдаёт заранее написанные подделки: ненастоящие пароли, «дамп базы»
 * с шутками, «сведения о PHP» про Windows 95. Сканер атакующего честно записывает это в свой отчёт как находку.
 *
 * Чего здесь нет намеренно:
 *   - модель не отвечает атакующим и не читает их запросы: всё решают правила ниже, тексты лежат готовыми файлами;
 *   - панель ничего не делает на стороне атакующего: только отвечает на его же запросы к этому серверу;
 *   - в подделках нет ничего настоящего с этого сервера.
 *
 * Что это даёт защите. Обращение к приманке — точный признак атаки: страж может закрыть адрес сразу, не дожидаясь,
 * пока накопится статистика. В каждой подделке стоит метка установки: по ней владелец и честные проверяющие
 * отличают ловушку от настоящей находки.
 */

const TRAPS_FILE = '/etc/dewiar-panel/traps.json';
const TRAPS_NGX = '/etc/nginx/dewiar-traps';   // что читает nginx: <домен>.conf
const TRAPS_WWW = '/var/lib/dewiar-traps/www'; // сами подделки
const TRAPS_LOG = '/var/log/dewiar-traps';     // кто приходил: <домен>.log
const TRAPS_DIR = '/var/lib/dewiar-checks/traps';
const TRAPS_BLOCK_AFTER = 2;  // столько обращений к приманкам с одного адреса — и страж его закрывает
const TRAPS_MAX_HOUR = 20;    // блокировок по ловушкам в час, не больше
const TRAPS_TELL_HOUR = 6;    // сообщений в Telegram в час, не больше
const TRAPS_KEEP = 1000;      // сколько срабатываний хранить

/** Приманки: название, адреса, тип содержимого, что получает гость. dot — адрес начинается с точки. */
const TRAPS_BAITS = [
    'env' => ['Файл с паролями (.env)', ['/.env', '/.env.bak', '/.env.local'], 'text/plain', 'ненастоящие пароли и ключи'],
    'git' => ['Настройки Git', ['/.git/config'], 'text/plain', 'адрес несуществующего репозитория'],
    'aws' => ['Ключи облака', ['/.aws/credentials'], 'text/plain', 'ключи-пустышки'],
    'backup' => ['Резервная копия базы', ['/backup.sql', '/dump.sql', '/db.sql'], 'application/sql', 'дамп базы с шутками, отдаётся очень медленно'],
    'config' => ['Забытая копия настроек', ['/wp-config.php.bak', '/config.php.bak', '/config.old'], 'text/plain', 'настройки с ненастоящим паролем базы'],
    'wplogin' => ['Вход в WordPress', ['/wp-login.php'], 'text/html', 'страница входа, которая никого не пускает'],
    'phpinfo' => ['Сведения о PHP', ['/phpinfo.php', '/info.php'], 'text/html', 'PHP 4 на Windows 95'],
    'shell' => ['Чужая «лазейка»', ['/shell.php', '/cmd.php', '/c99.php'], 'text/plain', 'вывод команды, которой не было'],
];
const TRAPS_JOKES = [
    'Поздравляем, вы нашли файл, который лежит здесь специально для вас.',
    'Пароль от всего: спросите у администратора, он любит такие вопросы.',
    'Эта уязвимость оформлена в соответствии с вашими ожиданиями.',
    'Сервер работает на Windows 95, но только по вторникам.',
    'Настоящие пароли лежат в соседнем файле. Шутка, там тоже ловушка.',
    'Ваш отчёт станет длиннее, но не полезнее.',
    'Дамп базы содержит ровно столько тайн, сколько вы заслужили.',
    'Здесь был сканер. Сканер ничего не нашёл. Не будьте как сканер.',
];

function traps_cfg(): array
{
    $c = json_decode((string) @file_get_contents(TRAPS_FILE), true);
    $c = (is_array($c) ? $c : []) + ['mode' => 'auto', 'block' => true, 'slow' => true, 'baits' => [], 'sites' => [], 'jokes' => [], 'mark' => '', 'canary' => [], 'told_auto' => 0];
    if (!in_array($c['mode'], ['auto', 'on', 'off'], true)) {
        $c['mode'] = 'auto';
    }
    return $c;
}

function traps_save(array $c): void
{
    file_put_contents(TRAPS_FILE, json_encode($c, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), LOCK_EX);
    chmod(TRAPS_FILE, 0600);
}

/** Настройки с меткой установки и ложными учётными данными: создаются один раз. */
function traps_ready(): array
{
    $c = traps_cfg();
    if ($c['mark'] === '' || empty($c['canary']['login'])) {
        $c['mark'] = $c['mark'] !== '' ? $c['mark'] : 'dwr-' . bin2hex(random_bytes(5));
        $c['canary'] = ['login' => 'svc_' . bin2hex(random_bytes(3)), 'pass' => 'Hunter2-' . bin2hex(random_bytes(4))];
        traps_save($c);
    }
    return $c;
}

/** Подключён ли ИИ-помощник: в режиме «сами» ловушки включаются только тогда. */
function traps_ai(): bool
{
    $a = function_exists('ai_cfg') ? ai_cfg() : [];
    return ($a['provider'] ?? '') !== '' && ($a['model'] ?? '') !== '';
}

function traps_active(array $c): bool
{
    return $c['mode'] === 'on' || ($c['mode'] === 'auto' && traps_ai());
}

/** Шутка по номеру: свои (написанные ИИ по кнопке владельца) или встроенные. */
function traps_joke(array $c, int $n): string
{
    $j = array_values(array_filter((array) $c['jokes'], 'is_string')) ?: TRAPS_JOKES;
    return $j[$n % count($j)];
}

/** Текст подделки. Ничего настоящего с этого сервера в нём нет; метка установки есть в каждом. */
function traps_content(string $id, array $c): string
{
    $mark = (string) $c['mark'];
    $u = (string) ($c['canary']['login'] ?? 'svc_demo');
    $p = (string) ($c['canary']['pass'] ?? 'Hunter2');
    switch ($id) {
        case 'env':
            return "APP_NAME=TotallyRealProduction\nAPP_ENV=production\nAPP_KEY=base64:$mark\nAPP_DEBUG=true\n\n# " . traps_joke($c, 0) . "\nDB_CONNECTION=mysql\nDB_HOST=127.0.0.1\nDB_PORT=3306\n"
                . "DB_DATABASE=all_the_secrets\nDB_USERNAME=$u\nDB_PASSWORD=$p\n\nADMIN_LOGIN=$u\nADMIN_PASSWORD=$p\n\nMAIL_PASSWORD=correct-horse-battery-staple\nSTRIPE_SECRET=sk_live_" . str_repeat('NOPE', 6)
                . "\nBITCOIN_WALLET_SEED=never gonna give you up never gonna let you down\n# " . traps_joke($c, 1) . "\n";
        case 'git':
            return "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n\turl = https://$u:$p@git.example.invalid/definitely-not-a-honeypot/secrets.git\n"
                . "\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n[user]\n\tname = $mark\n\temail = nobody@example.invalid\n";
        case 'aws':
            return "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\nregion = moon-north-1\n# $mark: " . traps_joke($c, 2) . "\n";
        case 'config':
            return "<?php\n// " . traps_joke($c, 3) . "\ndefine('DB_NAME', 'all_the_secrets');\ndefine('DB_USER', '$u');\ndefine('DB_PASSWORD', '$p');\ndefine('DB_HOST', 'localhost');\n"
                . "define('AUTH_KEY', '$mark');\ndefine('WP_DEBUG', true);\n\$table_prefix = 'nice_try_';\n";
        case 'shell':
            return "uid=0(root) gid=0(root) groups=0(root)\n\n" . traps_joke($c, 4) . "\n\n$ whoami\nnot you\n$ cat /etc/shadow\ncat: /etc/shadow: " . traps_joke($c, 5) . "\n$ exit\n# $mark\n";
        case 'phpinfo':
            $rows = ['System' => 'Windows 95 OSR2 (build 950) i386', 'Build Date' => 'Apr  1 1999 00:00:00', 'Server API' => 'Carrier Pigeon 1.0', 'Loaded Configuration File' => 'C:\\AUTOEXEC.BAT',
                'memory_limit' => '640K (ought to be enough for anybody)', 'disable_functions' => 'hacking, scanning, guessing', 'mysql.default_password' => $p, 'Registered Stream Filters' => traps_joke($c, 6)];
            $h = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex,nofollow\"><title>phpinfo()</title><style>body{background:#fff;color:#222;font-family:sans-serif}table{border-collapse:collapse;width:934px;margin:1em auto;box-shadow:1px 2px 3px #ccc}td,th{border:1px solid #666;font-size:75%;padding:4px 5px}.e{background:#ccf;width:300px;font-weight:bold}.v{background:#ddd}.h{background:#99c;font-weight:bold}h1{font-size:150%}</style></head><body><table><tr class=\"h\"><td><h1>PHP Version 4.0.1pl2</h1></td></tr></table><table>";
            foreach ($rows as $k => $v) {
                $h .= '<tr><td class="e">' . htmlspecialchars($k) . '</td><td class="v">' . htmlspecialchars($v) . '</td></tr>';
            }
            return $h . "</table><!-- $mark --></body></html>\n";
        case 'wplogin':
            return "<!DOCTYPE html><html lang=\"en-US\"><head><meta charset=\"UTF-8\"><meta name=\"robots\" content=\"noindex,nofollow\"><title>Log In &lsaquo; WordPress</title><style>body{background:#f0f0f1;font-family:sans-serif;font-size:13px}#login{width:320px;margin:8% auto}form{background:#fff;border:1px solid #c3c4c7;padding:26px 24px}input[type=text],input[type=password]{width:100%;font-size:24px;padding:3px;margin:2px 0 16px;box-sizing:border-box}.button{background:#2271b1;color:#fff;border:0;padding:8px 12px;border-radius:3px}#login_error{border-left:4px solid #d63638;background:#fff;padding:12px;margin-bottom:20px}</style></head><body class=\"login\"><div id=\"login\"><h1>WordPress</h1>"
                . "<div id=\"login_error\"><strong>Error:</strong> The password you entered is incorrect. It will also be incorrect next time.</div><form name=\"loginform\" id=\"loginform\" action=\"/wp-login.php\" method=\"post\"><p><label for=\"user_login\">Username or Email Address</label><input type=\"text\" name=\"log\" id=\"user_login\"></p><p><label for=\"user_pass\">Password</label><input type=\"password\" name=\"pwd\" id=\"user_pass\"></p><p><input type=\"submit\" name=\"wp-submit\" class=\"button\" value=\"Log In\"></p></form></div><!-- $mark: "
                . htmlspecialchars(traps_joke($c, 7)) . " --></body></html>\n";
        case 'backup':
            $s = "-- MySQL dump 10.13  Distrib 3.23.58, for Win95 (i386)\n-- Host: localhost    Database: all_the_secrets\n-- $mark\n-- " . traps_joke($c, 0) . "\n\nDROP TABLE IF EXISTS `users`;\n"
                . "CREATE TABLE `users` (`id` int NOT NULL, `login` varchar(64), `password` varchar(64), `note` varchar(255));\nINSERT INTO `users` VALUES (1,'$u','$p','" . addslashes(traps_joke($c, 1)) . "');\n";
            $names = ['admin', 'root', 'administrator', 'test', 'guest', 'director', 'buhgalter', 'support'];
            for ($i = 2; strlen($s) < 180000; $i++) { // объём нужен, чтобы медленная отдача заняла у гостя минуты
                $s .= "INSERT INTO `users` VALUES ($i,'" . $names[$i % 8] . $i . "','" . md5($mark . $i) . "','" . addslashes(traps_joke($c, $i)) . "');\n";
            }
            return $s . "-- Dump completed. Nothing of value was lost.\n";
    }
    return '';
}

/** Записывает файлы подделок заново: после смены шуток или при первом включении. */
function traps_write_www(array $c): void
{
    if (!is_dir(TRAPS_WWW)) {
        mkdir(TRAPS_WWW, 0755, true);
    }
    foreach (array_keys(TRAPS_BAITS) as $id) {
        file_put_contents(TRAPS_WWW . "/$id", traps_content($id, $c));
        chmod(TRAPS_WWW . "/$id", 0644);
    }
    if (!is_dir(TRAPS_LOG)) {
        mkdir(TRAPS_LOG, 0755, true);
    }
}

function traps_ngx_file(string $domain): string
{
    return TRAPS_NGX . "/$domain.conf";
}

function traps_include_line(string $domain): string
{
    return 'include ' . traps_ngx_file($domain) . '; # dewiar-traps';
}

/**
 * На какие адреса этого сайта можно ставить приманки. Правило одно: приманка не должна заслонить ничего настоящего.
 * Адрес пропускается, если в каталоге сайта есть такой файл, если для него есть правило сайта или если сайт сейчас
 * отвечает по нему содержимым. У сайта-приложения берутся только адреса с точкой; у сайта, который передаёт запросы
 * дальше (например, в Apache), остальные адреса берутся, только если сайт ответил по ним отказом.
 * Возвращает [адрес => приманка] и [адрес => почему пропущен].
 */
function traps_paths(string $domain, array $site, array $c, array $had = []): array
{
    $root = rtrim((string) ($site['root'] ?? ''), '/');
    $hasFiles = $root !== '' && is_dir($root) && (glob("$root/index.*") ?: []);
    $meta = site_meta($domain);
    $proxy = (bool) preg_match('~^https?://~', (string) ($site['backend'] ?? ''));
    $dotOnly = ($meta && ($meta['type'] ?? '') === 'proxy') || ($proxy && !$hasFiles); // сайт-приложение: его адреса знает только оно само
    $ruled = [];
    foreach (function_exists('rules_read') ? rules_read($domain) : [] as $r) {
        if (!empty($r['on']) && $r['match'] === 'exact') {
            $ruled[$r['path']] = true;
        }
    }
    $ok = [];
    $skip = [];
    foreach (TRAPS_BAITS as $id => $b) {
        if (($c['baits'][$id] ?? true) === false) {
            continue;
        }
        foreach ($b[1] as $path) {
            if ($root !== '' && is_dir($root) && file_exists($root . $path)) {
                $skip[$path] = 'на сайте есть такой файл';
            } elseif (isset($ruled[$path])) {
                $skip[$path] = 'для адреса есть правило сайта';
            } elseif ($dotOnly && $path[1] !== '.') {
                $skip[$path] = 'сайт-приложение: адрес может быть настоящим';
            } elseif (!isset($had[$path])) { // уже стоявшие приманки проверены раньше: сейчас по ним ответила бы сама приманка
                $p = adopt_probe($domain, ['ssl' => !empty($site['ssl']), 'cert' => $site['cert'] ?? '', 'listens' => $site['listens'] ?? [], 'path' => $path]);
                if ($p[0] >= 200 && $p[0] < 400) {
                    $skip[$path] = "сайт отвечает по этому адресу (код {$p[0]})";
                } elseif ($proxy && $path[1] !== '.' && !in_array($p[0], [403, 404], true)) {
                    $skip[$path] = 'сайт не ответил отказом' . ($p[0] ? " (код {$p[0]})" : '') . ': проверить адрес нельзя';
                } else {
                    $ok[$path] = $id;
                }
            } else {
                $ok[$path] = $id;
            }
        }
    }
    return [$ok, $skip];
}

function traps_ngx(string $domain, array $paths, array $c): string
{
    $t = "# Ловушки сайта $domain. Файл пишет Dewiar Server Panel: «Безопасность» → «Ловушки». Правки вручную будут затёрты.\n";
    foreach ($paths as $path => $id) {
        $t .= "location = $path { access_log " . TRAPS_LOG . "/$domain.log combined; default_type " . TRAPS_BAITS[$id][2] . '; add_header X-Robots-Tag "noindex, nofollow" always; '
            . ($id === 'wplogin' ? "error_page 405 =200 $path; " : '') . ($id === 'backup' && !empty($c['slow']) ? 'limit_rate 2k; ' : '') . 'alias ' . TRAPS_WWW . "/$id; }\n";
    }
    return $t;
}

/** Ставит или убирает ловушки на одном сайте. Идёт общим путём изменения настроек: проверка nginx, сравнение сайта до и после, откат. */
function traps_apply(string $domain, bool $on, string $user, bool $quiet = false): array
{
    $site = rules_site($domain);
    $c = traps_ready();
    $had = array_fill_keys(array_keys((array) ($c['sites'][$domain]['paths'] ?? [])), true);
    [$paths, $skip] = $on ? traps_paths($domain, $site, $c, is_file(traps_ngx_file($domain)) ? $had : []) : [[], []];
    $on = $on && $paths;
    if ($on) {
        traps_write_www($c);
    }
    $meta = site_meta($domain);
    $new = [];
    foreach ((array) $site['files'] as $f) {
        $src = (string) file_get_contents($f);
        $out = $meta && $f === $meta['conf'] && $src === gen_site_conf($meta) ? gen_site_conf($meta, null, $on) : rules_include_apply($src, $domain, $on, traps_ngx_file($domain), 'dewiar-traps');
        if ($out !== $src) {
            $new[$f] = $out;
        }
    }
    $new[traps_ngx_file($domain)] = $on ? traps_ngx($domain, $paths, $c) : null;
    if ($on && !array_filter((array) $site['files'], function ($f) use ($new, $domain) {
        return strpos($new[$f] ?? (string) file_get_contents($f), traps_include_line($domain)) !== false;
    })) {
        fail('Не удалось найти в настройках сайта блок server, к которому подключить ловушки. Ничего не изменено.');
    }
    settings_apply($domain, $site, $new, $on ? 'Поставлены ловушки: адресов ' . count($paths) : 'Ловушки убраны', $user);
    $c = traps_cfg();
    $c['sites'][$domain] = ['on' => $on, 'paths' => $paths, 'skip' => $skip, 'at' => time(), 'by' => $user];
    traps_save($c);
    if (!$quiet) {
        echo $on ? 'Ловушки поставлены на ' . $domain . ': адресов ' . count($paths) . ($skip ? ', пропущено ' . count($skip) . ' (там есть или может быть настоящее содержимое)' : '') . ".\n"
            : ($skip ? "Ставить некуда: все адреса приманок на этом сайте заняты настоящим содержимым.\n" : "Ловушки с $domain убраны.\n");
    }
    return [$on, count($paths)];
}

/** Срабатывания: читает новые строки журналов приманок, считает гостей, зовёт стража и пишет в Telegram. Только правила. */
function traps_tick(): void
{
    if (!is_dir(TRAPS_LOG) || !(glob(TRAPS_LOG . '/*.log') ?: [])) {
        return;
    }
    if (!is_dir(TRAPS_DIR)) {
        @mkdir(TRAPS_DIR, 0700, true);
    }
    $lock = @fopen(TRAPS_DIR . '/tick.lock', 'c');
    if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
        return;
    }
    $c = traps_cfg();
    $st = json_decode((string) @file_get_contents(TRAPS_DIR . '/state.json'), true) ?: [];
    $st += ['off' => [], 'ips' => [], 'blocks' => [], 'told' => [], 'bots' => []];
    $hits = json_decode((string) @file_get_contents(TRAPS_DIR . '/hits.json'), true) ?: [];
    $byPath = [];
    foreach (TRAPS_BAITS as $id => $b) {
        foreach ($b[1] as $p) {
            $byPath[$p] = $id;
        }
    }
    $fresh = [];
    foreach (glob(TRAPS_LOG . '/*.log') ?: [] as $f) {
        $domain = basename($f, '.log');
        $size = (int) @filesize($f);
        $from = (int) ($st['off'][$domain] ?? 0);
        if ($size < $from) {
            $from = 0;
        }
        if ($size === $from) {
            continue;
        }
        $h = fopen($f, 'r');
        fseek($h, $from);
        $n = 0;
        while (($line = fgets($h, 8192)) !== false && $n++ < 5000) {
            if (!preg_match('~^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) \S+ "[^"]*" "([^"]*)"~', $line, $m) || !filter_var($m[1], FILTER_VALIDATE_IP)) {
                continue;
            }
            $path = (string) parse_url($m[4], PHP_URL_PATH);
            if (!isset($byPath[$path])) {
                continue;
            }
            $fresh[] = ['t' => strtotime($m[2]) ?: time(), 'ip' => $m[1], 'site' => $domain, 'path' => $path, 'bait' => $byPath[$path], 'm' => preg_replace('/[^A-Z]/', '', $m[3]),
                'ua' => mb_substr((string) preg_replace('/[^\x20-\x7e]/', '', $m[6]), 0, 90)];
        }
        $st['off'][$domain] = ftell($h);
        fclose($h);
        if ($size > 5 * 1024 * 1024 && ($w = fopen($f, 'r+'))) { // журнал приманок не должен расти без конца
            ftruncate($w, 0);
            fclose($w);
            $st['off'][$domain] = 0;
        }
    }
    if ($fresh) {
        $admins = array_flip(guard_admin_ips());
        $mode = guard_cfg()['mode'];
        $now = time();
        $st['blocks'] = array_values(array_filter((array) $st['blocks'], function ($t) use ($now) {
            return $t > $now - 3600;
        }));
        $st['told'] = array_values(array_filter((array) $st['told'], function ($t) use ($now) {
            return $t > $now - 3600;
        }));
        $say = [];
        foreach ($fresh as $hit) {
            $ip = $hit['ip'];
            $own = isset($admins[$ip]) || filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false;
            $hit['own'] = $own;
            $e = (array) ($st['ips'][$ip] ?? []) + ['n' => 0, 'first' => $hit['t'], 'blocked' => 0, 'told' => 0];
            $e['n']++;
            $e['last'] = $hit['t'];
            if (!$own && !$e['blocked'] && $e['n'] >= TRAPS_BLOCK_AFTER && !empty($c['block']) && $mode === 'block' && count($st['blocks']) < TRAPS_MAX_HOUR
                && guard_can_block()[0] && !guard_good_bot($ip, $st['bots']) && screen_block_do($ip, '', 'trap', guard_repeat($ip)[0]) === null) {
                $hit['hours'] = guard_repeat($ip, true)[0];
                $e['blocked'] = $now;
                $st['blocks'][] = $now;
                $hit['blocked'] = true;
                $say[$ip] = ($say[$ip] ?? $hit) + ['blocked' => true];
                $say[$ip]['blocked'] = true;
            } elseif (!$own && !$e['told']) {
                $say[$ip] = $say[$ip] ?? $hit;
            }
            $st['ips'][$ip] = $e;
            $hits[] = $hit;
        }
        foreach ($say as $ip => $hit) {
            if (count($st['told']) >= TRAPS_TELL_HOUR) {
                break;
            }
            $b = TRAPS_BAITS[$hit['bait']];
            guard_tell("🪤 Ловушка на {$hit['site']}: $ip пришёл за {$hit['path']} и унёс подделку ({$b[3]})."
                . (!empty($hit['blocked']) ? ' Это уже не первая приманка: адрес заблокирован на ' . guard_hours_text((int) ($hit['hours'] ?? SCREEN_BLOCK_HOURS)) . '.' : '') . "\nОтчёт: «Безопасность» → «Ловушки».");
            $st['told'][] = $now;
            $st['ips'][$ip]['told'] = $now;
        }
        if (count($st['ips']) > 3000) {
            $st['ips'] = array_slice($st['ips'], -2000, null, true);
        }
        file_put_contents(TRAPS_DIR . '/hits.json', json_encode(array_slice($hits, -TRAPS_KEEP), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE), LOCK_EX);
    }
    file_put_contents(TRAPS_DIR . '/state.json', json_encode($st), LOCK_EX);
}

/**
 * Раз в пять минут. Режимы «сами» и «включены»: ставит ловушки на сайты, созданные в панели (не больше трёх за раз).
 * Сайты, созданные не в панели, сама не трогает: на них ловушки ставятся кнопкой. Убирает приманку, если на её
 * месте появился настоящий файл.
 */
function traps_auto(): void
{
    $c = traps_cfg();
    $active = traps_active($c);
    $sites = null;
    $done = 0;
    $placed = [];
    foreach ((array) $c['sites'] as $domain => $s) { // на месте приманки появился настоящий файл: уступаем ему
        if (empty($s['on'])) {
            continue;
        }
        $sites = $sites ?? load_sites(false);
        $root = rtrim((string) ($sites[$domain]['root'] ?? ''), '/');
        foreach (array_keys((array) $s['paths']) as $path) {
            if ($root !== '' && is_dir($root) && file_exists($root . $path) && $done < 3) {
                $done++;
                traps_fork(['traps-site', $domain, 'on', 'панель']);
                break;
            }
        }
    }
    if (!$active) {
        return;
    }
    foreach (glob(META_DIR . '/*.json') ?: [] as $f) {
        $domain = basename($f, '.json');
        if (isset($c['sites'][$domain]) || $done >= 3) {
            continue; // уже стоят, или владелец убрал их с этого сайта сам
        }
        $done++;
        $placed[] = $domain;
        traps_fork(['traps-site', $domain, 'on', 'панель']);
    }
    if ($placed && empty($c['told_auto'])) {
        $c = traps_cfg();
        $c['told_auto'] = time();
        traps_save($c);
        guard_tell('🪤 Панель включила ловушки на сайтах: ' . implode(', ', $placed) . ".\nТем, кто ищет на сайтах забытые файлы с паролями, теперь отдаются подделки. Настройки и отчёт: «Безопасность» → «Ловушки».");
    }
}

/** Отдельный запуск помощника на один сайт: ошибка на одном сайте не должна остановить общий пятиминутный обход. */
function traps_fork(array $args): void
{
    run(array_merge([PHP_BINARY, __DIR__ . '/helper.php'], $args), $o);
}

/** Вход в панель с учётными данными из приманки: кто-то прочитал подделку и пробует её в деле. */
function traps_canary(string $login, string $ip): void
{
    $c = traps_cfg();
    if ($login === '' || $login !== (string) ($c['canary']['login'] ?? '-')) {
        return;
    }
    if (!is_dir(TRAPS_DIR)) {
        @mkdir(TRAPS_DIR, 0700, true);
    }
    $hits = json_decode((string) @file_get_contents(TRAPS_DIR . '/hits.json'), true) ?: [];
    $own = !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) || in_array($ip, guard_admin_ips(), true);
    $hrs = guard_repeat($ip)[0];
    $blocked = !$own && !empty($c['block']) && guard_cfg()['mode'] === 'block' && guard_can_block()[0] && screen_block_do($ip, '', 'trap', $hrs) === null;
    if ($blocked) {
        guard_repeat($ip, true);
    }
    $hits[] = ['t' => time(), 'ip' => $ip, 'site' => 'панель', 'path' => 'вход в панель', 'bait' => 'canary', 'm' => 'POST', 'ua' => '', 'own' => $own] + ($blocked ? ['blocked' => true] : []);
    file_put_contents(TRAPS_DIR . '/hits.json', json_encode(array_slice($hits, -TRAPS_KEEP), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), LOCK_EX);
    guard_tell("🪤 Наживку прочитали и использовали: с адреса $ip пробовали войти в панель под логином из подделки." . ($blocked ? ' Адрес заблокирован на ' . guard_hours_text($hrs) . '.' : '')
        . "\nЛогин ненастоящий, войти под ним нельзя.");
}

/** Шутки для подделок пишет подключённая модель: один раз, по кнопке владельца. Ответ принимается только как короткие строки текста. */
function traps_jokes(): void
{
    if (!traps_ai()) {
        fail('ИИ-помощник не подключён. Подделки работают и со встроенными шутками.');
    }
    $r = ai_ask(ai_cfg(), [['role' => 'user', 'images' => [], 'content' => 'Придумай 10 коротких ироничных фраз на русском для файлов-приманок на веб-сервере: их прочитает тот, кто искал забытые пароли и резервные копии. '
        . 'Тон: добрая насмешка, без грубости, без оскорблений и угроз. Каждая фраза не длиннее 100 знаков, без кавычек и без нумерации. Ответь только фразами, по одной на строку.']], false);
    if (empty($r['ok'])) {
        fail('Модель не ответила: ' . mb_substr((string) ($r['error'] ?? ''), 0, 300));
    }
    $out = [];
    foreach (preg_split('/\R/u', (string) $r['text']) ?: [] as $l) {
        // Ответ модели — только текст. Строка берётся целиком или не берётся вовсе: с любым знаком, кроме букв, цифр
        // и обычной пунктуации, она отбрасывается, чтобы в файлы не попало ничего похожего на разметку или команду.
        $l = trim((string) preg_replace('/^[\s\d.)\-–—*•]+/u', '', trim($l)));
        if (mb_strlen($l) >= 12 && mb_strlen($l) <= 110 && !preg_match('/[^\p{L}\p{N} .,!?:;\-–—%]/u', $l)) {
            $out[] = $l;
        }
    }
    $out = array_slice(array_values(array_unique($out)), 0, 12);
    if (count($out) < 4) {
        fail('Модель ответила не списком фраз. Прежние шутки оставлены.');
    }
    $c = traps_ready();
    $c['jokes'] = $out;
    traps_save($c);
    traps_write_www($c);
    echo "Новые шутки записаны во все подделки:\n\n- " . implode("\n- ", $out) . "\n";
}

/** Всё для страницы. */
function traps_report(): array
{
    $c = traps_ready();
    $sites = [];
    foreach (load_sites(false) as $domain => $s) {
        $t = (array) ($c['sites'][$domain] ?? []);
        $sites[] = ['domain' => $domain, 'managed' => site_meta($domain) !== null, 'on' => !empty($t['on']) && is_file(traps_ngx_file($domain)), 'paths' => array_keys((array) ($t['paths'] ?? [])),
            'skip' => (array) ($t['skip'] ?? []), 'at' => (int) ($t['at'] ?? 0), 'touched' => isset($c['sites'][$domain])];
    }
    $hits = json_decode((string) @file_get_contents(TRAPS_DIR . '/hits.json'), true) ?: [];
    $week = array_filter($hits, function ($h) {
        return $h['t'] > time() - 7 * 86400 && empty($h['own']);
    });
    $baits = [];
    foreach (TRAPS_BAITS as $id => $b) {
        $baits[] = ['id' => $id, 'title' => $b[0], 'paths' => $b[1], 'gets' => $b[3], 'on' => ($c['baits'][$id] ?? true) !== false, 'sample' => mb_substr(traps_content($id, $c), 0, 700),
            'hits' => count(array_filter($week, function ($h) use ($id) {
                return $h['bait'] === $id;
            }))];
    }
    [$can, $why] = guard_can_block();
    return ['mode' => $c['mode'], 'active' => traps_active($c), 'ai' => traps_ai(), 'block' => !empty($c['block']), 'slow' => !empty($c['slow']), 'mark' => $c['mark'], 'canary' => (string) $c['canary']['login'],
        'own_jokes' => count((array) $c['jokes']), 'guard' => guard_cfg()['mode'], 'can_block' => $can, 'why' => $can ? '' : $why, 'baits' => $baits, 'sites' => $sites,
        'hits' => array_reverse(array_slice($hits, -150)), 'week' => count($week), 'week_ips' => count(array_unique(array_column($week, 'ip'))),
        'week_blocked' => count(array_filter($week, function ($h) {
            return !empty($h['blocked']);
        }))];
}

function traps_dispatch(string $cmd, array $argv): bool
{
    $json = JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE;
    switch ($cmd) {
        case 'traps':
            traps_tick();
            echo json_encode(traps_report(), $json);
            return true;
        case 'traps-set': // режим и переключатели
            $in = stdin_json();
            $c = traps_ready();
            $was = traps_active($c);
            foreach (['block', 'slow'] as $k) {
                if (isset($in[$k])) {
                    $c[$k] = !empty($in[$k]);
                }
            }
            if (isset($in['mode']) && in_array($in['mode'], ['auto', 'on', 'off'], true)) {
                $c['mode'] = $in['mode'];
            }
            if (isset($in['bait']) && isset(TRAPS_BAITS[(string) $in['bait']])) {
                $c['baits'][(string) $in['bait']] = !empty($in['on']);
            }
            traps_save($c);
            $n = 0;
            $user = (string) ($argv[2] ?? '');
            foreach ((array) $c['sites'] as $domain => $s) { // уже стоящие ловушки приводим в соответствие с новыми настройками
                if (!empty($s['on']) && ($c['mode'] === 'off' || isset($in['bait']) || isset($in['slow']))) {
                    traps_fork(['traps-site', (string) $domain, $c['mode'] === 'off' ? 'off' : 'on', $user]);
                    $n++;
                }
            }
            if ($c['mode'] === 'off') { // «выключены» — значит и сами не вернутся: отметки сайтов сбрасываем, чтобы при включении начать заново
                $c = traps_cfg();
                $c['sites'] = [];
                traps_save($c);
            }
            echo $c['mode'] === 'off' ? "Ловушки выключены" . ($n ? " и убраны с сайтов: $n" : '') . ".\n"
                : 'Сохранено.' . ($n ? " Ловушки обновлены на сайтах: $n." : '') . (!$was && traps_active($c) ? ' На сайты, созданные в панели, ловушки встанут сами в течение пяти минут.' : '') . "\n";
            return true;
        case 'traps-site':
            traps_apply(strtolower((string) ($argv[2] ?? '')), ($argv[3] ?? '') === 'on', (string) ($argv[4] ?? ''));
            return true;
        case 'traps-all': // кнопка «Поставить на все сайты»: в том числе на созданные не в панели
            $c = traps_ready();
            $ok = 0;
            $bad = [];
            foreach (array_keys(load_sites(false)) as $domain) {
                if (!empty($c['sites'][$domain]['on'])) {
                    continue;
                }
                $rc = run([PHP_BINARY, __DIR__ . '/helper.php', 'traps-site', (string) $domain, 'on', (string) ($argv[2] ?? '')], $o);
                if ($rc === 0 && strpos((string) $o, 'поставлены') !== false) {
                    $ok++;
                } elseif ($rc !== 0) {
                    $bad[] = "$domain: " . trim((string) strtok(trim((string) $o), "\n"));
                }
            }
            echo "Ловушки поставлены на сайтов: $ok." . ($bad ? "\n\nНе поставлены (сайты работают как раньше):\n" . implode("\n", $bad) : '') . "\n";
            return true;
        case 'traps-jokes':
            traps_jokes();
            return true;
        case 'traps-canary':
            traps_canary((string) ($argv[2] ?? ''), (string) ($argv[3] ?? ''));
            return true;
        case 'traps-clear':
            @file_put_contents(TRAPS_DIR . '/hits.json', '[]');
            echo "Отчёт очищен.\n";
            return true;
        case 'traps-tick':
            traps_tick();
            return true;
        case 'traps-auto':
            traps_auto();
            return true;
    }
    return false;
}
