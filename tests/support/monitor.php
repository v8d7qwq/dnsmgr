<?php

namespace tests;

// Keep the real probe, task runner and message formatter; replace external storage,
// DNS APIs and notification delivery so this suite cannot change live records.
class Store
{
    public array $tables = [];
    public array $dnsChanges = [];
    public array $messages = [];
    public int $reads = 0;

    public function name($name): Query
    {
        return new Query($this, $name);
    }
}

class Query
{
    private array $conditions = [];
    private array $filters = [];
    private ?string $increment = null;
    private string $extra = '';
    private bool $replace = false;

    public function __construct(private Store $store, private string $table) {}

    public function where($field, $value, $operand = null, $logic = 'AND'): self
    {
        $field = preg_replace('/^.*\./', '', $field);
        if ($value === 'like' && $operand !== null) {
            $like = fn($text, $pattern) => preg_match('/^' . str_replace('%', '.*', preg_quote($pattern, '/')) . '$/su', $text) === 1;
            $this->filters[] = function ($row) use ($field, $operand, $logic, $like) {
                $hits = count(array_filter((array)$operand, fn($pattern) => $like($row[$field], $pattern)));
                return $logic === 'OR' ? $hits > 0 : $hits === count((array)$operand);
            };
            return $this;
        }
        if ($value === '>' && $operand !== null) {
            $this->filters[] = fn($row) => $row[$field] > $operand;
        } else {
            $this->conditions[$field] = $value;
        }
        return $this;
    }

    public function whereIn($field, array $values): self
    {
        $this->filters[] = fn($row) => in_array($row[$field], $values, true);
        return $this;
    }

    public function alias($alias): self { return $this; }
    public function join($table, $condition): self { return $this; }
    public function field($field): self { return $this; }
    public function extra($extra): self { $this->extra = $extra; return $this; }
    public function inc($field): self { $this->increment = $field; return $this; }
    public function order($field): self { return $this; }
    public function limit($limit): self { return $this; }
    public function replace(): self { $this->replace = true; return $this; }

    private function matches(array $row): bool
    {
        foreach ($this->conditions as $field => $value) {
            if (($row[$field] ?? null) != $value) return false;
        }
        foreach ($this->filters as $filter) {
            if (!$filter($row)) return false;
        }
        return true;
    }

    public function select(): array
    {
        $this->store->reads++;
        return array_values(array_filter($this->store->tables[$this->table] ?? [], fn($row) => $this->matches($row)));
    }

    public function column($field, $key = null): array { return array_column($this->select(), $field, $key); }

    public function find(): ?array
    {
        foreach ($this->store->tables[$this->table] ?? [] as $row) {
            if ($this->matches($row)) return $row;
        }
        return null;
    }

    public function value($field) { return $this->find()[$field] ?? null; }

    public function insert(array $row): int
    {
        if ($this->replace) {
            $this->where('key', $row['key'])->delete();
        } elseif ($this->table === 'config') {
            foreach ($this->store->tables['config'] ?? [] as $existing) {
                if ($existing['key'] === $row['key']) {
                    if ($this->extra === 'IGNORE') return 0;
                    throw new \RuntimeException('Duplicate config key');
                }
            }
        }
        $this->store->tables[$this->table][] = $row;
        return 1;
    }

    public function update(array $changes = []): int
    {
        $count = 0;
        foreach ($this->store->tables[$this->table] as &$row) {
            if (!$this->matches($row)) continue;
            $row = array_replace($row, $changes);
            if ($this->increment !== null) $row[$this->increment]++;
            $count++;
        }
        return $count;
    }

    public function delete(): int
    {
        $count = 0;
        foreach ($this->store->tables[$this->table] ?? [] as $index => $row) {
            if (!$this->matches($row)) continue;
            unset($this->store->tables[$this->table][$index]);
            $count++;
        }
        return $count;
    }
}

namespace app\lib;

class NewDb
{
    public static \tests\Store $store;
    public static function pool() { return self::$store; }
    public static function release($connection, $broken = false) {}
}

class DnsHelper
{
    public static function getModel2($domain) { return new self(); }
    public function updateDomainRecord(...$args): bool
    {
        NewDb::$store->dnsChanges[] = ['update', $args];
        return true;
    }
    public function setDomainRecordStatus(...$args): bool
    {
        NewDb::$store->dnsChanges[] = ['status', $args];
        return true;
    }
}

namespace GuzzleHttp;

class Client
{
    public function request($method, $url, $options)
    {
        \app\lib\NewDb::$store->messages[] = json_decode($options['body'], true, 512, JSON_THROW_ON_ERROR);
        return new class {
            public function getStatusCode() { return 200; }
        };
    }
}
