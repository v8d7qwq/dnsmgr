<?php

// Run with: php -n tests/mcp-monitor-key.php
namespace think\facade {
    class Db
    {
        public static function name($table)
        {
            return \app\lib\NewDb::$store->name($table);
        }
    }
}

namespace {
    use app\lib\NewDb;
    use app\lib\mcp\McpServer;
    use app\lib\mcp\MonitorKey;
    use app\lib\mcp\ToolRegistry;
    use app\middleware\AuthMcp;

    require __DIR__ . '/support/monitor.php';
    require __DIR__ . '/../app/common.php';
    require __DIR__ . '/../app/lib/mcp/McpException.php';
    require __DIR__ . '/../app/lib/mcp/ControllerInvoker.php';
    require __DIR__ . '/../app/lib/mcp/ToolRegistry.php';
    require __DIR__ . '/../app/lib/mcp/McpServer.php';
    require __DIR__ . '/../app/lib/mcp/MonitorKey.php';
    require __DIR__ . '/../app/middleware/AuthMcp.php';

    class FakeRequest
    {
        public $user = null;
        public $islogin = false;
        public $isApi = false;
        public string $token = '';
        public function header($name, $default = '') { return $name === 'authorization' ? $this->token : $default; }
    }

    class FakeResponse
    {
        public int $status = 200;
        public function __construct(public array $data) {}
        public function code($status): self { $this->status = $status; return $this; }
        public function header($headers): self { return $this; }
    }

    function json($data) { return new FakeResponse($data); }

    function request()
    {
        static $request;
        return $request ??= new FakeRequest();
    }

    function expect($condition, $message): void
    {
        if (!$condition) throw new RuntimeException($message);
        echo "PASS $message\n";
    }

    // 登录成功返回 true，被拒绝返回 false
    function login(string $token): bool
    {
        $request = request();
        $request->user = null;
        $request->token = 'Bearer ' . $token;
        return (new AuthMcp())->handle($request, fn() => true) === true;
    }

    NewDb::$store = new tests\Store();
    $tables = &NewDb::$store->tables;
    $tables['config'] = [];
    $tables['user'] = [
        ['id' => 1000, 'username' => 'admin', 'apikey' => 'admin-key', 'is_api' => 1, 'status' => 1, 'level' => 2],
    ];
    $tables['domain'] = [
        ['id' => 1, 'name' => 'watched.test'],
        ['id' => 2, 'name' => 'private.test'],
    ];
    $tables['dmtask'] = [
        ['id' => 7, 'did' => 1, 'rr' => 'lab', 'main_value' => '192.0.2.1', 'backup_value' => 'backup.watched.test', 'active' => 1, 'status' => 0, 'checktime' => 1798600000, 'recordinfo' => '{"TTL":600}', 'remark' => 'note'],
        ['id' => 8, 'did' => 1, 'rr' => '@', 'main_value' => null, 'backup_value' => '', 'active' => 0, 'status' => 1, 'checktime' => 0, 'recordinfo' => '', 'remark' => ''],
    ];
    $tables['dmlog'] = [
        ['id' => 1, 'taskid' => 7, 'action' => 1, 'errmsg' => 'timeout', 'date' => '2026-12-30 01:00:00'],
        ['id' => 2, 'taskid' => 7, 'action' => 2, 'errmsg' => '', 'date' => '2026-12-30 02:00:00'],
        ['id' => 3, 'taskid' => 7, 'action' => 0, 'errmsg' => 'proxy', 'date' => '2026-12-30 03:00:00'],
    ];
    $move = 'lab2 [A] 192.0.2.2 → lab2 [CNAME] entry.watched.test (线路:0 TTL:1)';
    $rename = 'lab1 [A] 192.0.2.1 → lab2 [A] 192.0.2.2 (线路:0 TTL:1)';
    $tables['log'] = [
        ['id' => 1, 'uid' => 1000, 'action' => '修改解析', 'domain' => 'watched.test', 'data' => 'old', 'addtime' => '2026-12-30 01:00:00'],
        ['id' => 2, 'uid' => 1000, 'action' => '修改解析', 'domain' => 'watched.test', 'data' => $rename, 'addtime' => '2026-12-30 02:00:00'],
        ['id' => 3, 'uid' => 1000, 'action' => '修改解析', 'domain' => 'private.test', 'data' => 'secret', 'addtime' => '2026-12-30 02:00:00'],
        ['id' => 4, 'uid' => 1000, 'action' => '删除解析', 'domain' => 'watched.test', 'data' => 'gone', 'addtime' => '2026-12-30 02:00:00'],
        ['id' => 5, 'uid' => 1000, 'action' => '修改解析', 'domain' => 'watched.test', 'data' => '_acme [TXT] old-token → _acme [TXT] new-token (线路:0 TTL:1)', 'addtime' => '2026-12-30 02:00:00'],
        ['id' => 6, 'uid' => 1000, 'action' => '修改解析', 'domain' => 'watched.test', 'data' => 'x [TXT] token → x [A] 192.0.2.3 (线路:0 TTL:1)', 'addtime' => '2026-12-30 02:00:00'],
        ['id' => 7, 'uid' => 1000, 'action' => '修改解析', 'domain' => 'watched.test', 'data' => 'lab2 [A] 192.0.2.2 (线路:1 TTL:1)', 'addtime' => '2026-12-30 02:00:00'],
        ['id' => 8, 'uid' => 1000, 'action' => '修改解析', 'domain' => 'watched.test', 'data' => $move, 'addtime' => '2026-12-30 03:00:00'],
    ];

    // 密钥
    expect(!login('monitor:') && !login('monitor:anything'), 'Without a monitor key nobody gets in');
    $first = MonitorKey::create();
    expect(preg_match('/^monitor:[0-9a-zA-Z]{40}$/', $first) === 1, 'A new key has the monitor prefix and 40 random characters');
    expect(!str_contains(json_encode($tables['config']), substr($first, 8)), 'Only a hash of the key is stored');
    expect(login($first), 'The monitor key is accepted');
    expect(!login($first . 'x') && !login('monitor:' . $tables['config'][0]['value']), 'A wrong key and the stored hash are refused');
    $second = MonitorKey::create();
    expect(!login($first) && login($second), 'Creating a new key replaces the old one');

    // 权限
    expect(!checkPermission(0) && !checkPermission(1) && !checkPermission(2) && !checkPermission(0, 'watched.test'),
        'The monitor key has no permission in any controller');
    $registry = new ToolRegistry();
    expect(array_column($registry->listTools(), 'name') === ['monitor_feed'], 'The monitor key sees one tool only');
    $before = serialize($tables);
    $refused = 0;
    foreach (glob(__DIR__ . '/../app/lib/mcp/tools/*.php') as $file) {
        foreach (require $file as $tool) {
            foreach (array_merge(array_keys($tool['actions']), ['no-such-action', null]) as $action) {
                if ($tool['name'] === 'monitor_feed') continue;
                $result = $registry->call($tool['name'], ['action' => $action, 'id' => 7]);
                if (empty($result['isError']) || $result['structuredContent'] !== ['code' => -1, 'msg' => '无权限']) {
                    throw new RuntimeException('Monitor key reached ' . $tool['name'] . '/' . $action);
                }
                $refused++;
            }
        }
    }
    expect($refused > 60 && serialize($tables) === $before, "All $refused other actions are refused and change nothing");

    // 内容
    $data = $registry->call('monitor_feed', ['event' => 1, 'change' => 1])['structuredContent'];
    expect(array_keys($data) === ['ok', 'now', 'tasks', 'events', 'changes'] && $data['ok'] === true && abs($data['now'] - time()) < 5,
        'The feed has a fixed shape');
    expect($data['tasks'] === [
        ['id' => 7, 'host' => 'lab.watched.test', 'value' => '192.0.2.1', 'active' => 1, 'status' => 0, 'checked' => 1798600000],
        ['id' => 8, 'host' => 'watched.test', 'value' => '', 'active' => 0, 'status' => 1, 'checked' => 0],
    ], 'Tasks carry the host, value and state, nothing else');
    expect($data['events'] === [['id' => 2, 'task' => 7, 'kind' => 2, 'at' => strtotime('2026-12-30 02:00:00')]],
        'Events are newer failures and recoveries only');
    expect($data['changes'] === [
        ['id' => 2, 'at' => strtotime('2026-12-30 02:00:00'), 'domain' => 'watched.test', 'data' => $rename],
        ['id' => 8, 'at' => strtotime('2026-12-30 03:00:00'), 'domain' => 'watched.test', 'data' => $move],
    ], 'Changes are host and address edits of monitored domains only, never TXT values');
    $tasks = $tables['dmtask'];
    $tables['dmtask'] = [];
    expect($registry->call('monitor_feed', [])['structuredContent']['changes'] === [], 'Without monitoring tasks no change is returned');
    $tables['dmtask'] = $tasks;

    // 一次请求只能读一次，避免批量请求拖垮数据库
    $server = new McpServer();
    $ask = ['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/call', 'params' => ['name' => 'monitor_feed']];
    expect(isset($server->handleBody(json_encode($ask))['result']['structuredContent']['ok']), 'A single request is answered');
    $reads = NewDb::$store->reads;
    unset($ask['id']);
    expect(($server->handleBody(json_encode([$ask, $ask]))['error']['code'] ?? 0) === -32600 && $server->handleBody(json_encode($ask)) === null
        && NewDb::$store->reads === $reads, 'Batches and calls without an id read nothing');

    // 停用，以及不影响原有用户
    MonitorKey::remove();
    expect(!MonitorKey::exists() && !login($second), 'A removed key stops working');
    expect(!login('1000:wrong') && login('1000:admin-key'), 'User keys work as before');
    $names = array_column($registry->listTools(), 'name');
    expect(in_array('dmonitor_manage', $names, true) && in_array('monitor_feed', $names, true), 'Administrators keep every tool');
    $ping = ['jsonrpc' => '2.0', 'id' => 1, 'method' => 'ping'];
    expect(count($server->handleBody(json_encode([$ping, $ping]))) === 2, 'Batches still work for users');
    request()->user['level'] = 1;
    expect(!in_array('monitor_feed', array_column($registry->listTools(), 'name'), true), 'Ordinary users do not get the feed');
}
