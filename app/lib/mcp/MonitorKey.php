<?php

namespace app\lib\mcp;

/**
 * 只读监控密钥：只能调用标记了 monitor 的 MCP 动作，不对应任何用户，也不能登录后台。
 * 数据库里只存散列，密钥原文只在生成时返回一次。
 */
class MonitorKey
{
    const PREFIX = 'monitor:';
    const CONFIG = 'mcp_monitor_key';

    /** 生成新密钥，旧密钥立即失效 */
    public static function create(): string
    {
        $key = random(40);
        config_set(self::CONFIG, hash('sha256', $key));
        return self::PREFIX . $key;
    }

    public static function remove(): void
    {
        config_set(self::CONFIG, '');
    }

    public static function exists(): bool
    {
        return config_get(self::CONFIG, '', true) !== '';
    }

    public static function verify(string $token): bool
    {
        $hash = (string)config_get(self::CONFIG, '', true);
        return $hash !== '' && str_starts_with($token, self::PREFIX)
            && hash_equals($hash, hash('sha256', substr($token, strlen(self::PREFIX))));
    }

    /** 当前请求是否由只读监控密钥发起 */
    public static function active(): bool
    {
        return (request()->user['type'] ?? '') === 'monitor';
    }

    /** 等级为负，checkPermission 都不会通过；真正的限制在 ToolRegistry，monitor 标记不要加给调用控制器的动作 */
    public static function user(): array
    {
        return ['id' => 0, 'username' => 'monitor', 'type' => 'monitor', 'level' => -1, 'permission' => []];
    }
}
