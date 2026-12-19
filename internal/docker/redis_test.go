package docker

import "testing"

func TestRedisAuth(t *testing.T) {
	cases := []struct {
		args       []string
		pass, conf string
	}{
		{[]string{"docker-entrypoint.sh", "redis-server", "--requirepass", "x1"}, "x1", ""},
		{[]string{"redis-server", "--requirepass=x2", "--appendonly", "yes"}, "x2", ""},
		{[]string{"docker-entrypoint.sh", "redis-server", "/usr/local/etc/redis/redis.conf"}, "", "/usr/local/etc/redis/redis.conf"},
		{[]string{"redis-server"}, "", ""},
	}
	for _, c := range cases {
		if p, f := RedisAuth(c.args); p != c.pass || f != c.conf {
			t.Errorf("%v: got %q %q", c.args, p, f)
		}
	}
}
