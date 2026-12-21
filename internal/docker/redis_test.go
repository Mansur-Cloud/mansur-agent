package docker

import "testing"

func TestRedisArgs(t *testing.T) {
	cases := []struct {
		args []string
		want RedisConn
	}{
		{[]string{"docker-entrypoint.sh", "redis-server", "--requirepass", "x1"}, RedisConn{Pass: "x1"}},
		{[]string{"redis-server", "--requirepass=x2", "--appendonly", "yes"}, RedisConn{Pass: "x2"}},
		{[]string{"docker-entrypoint.sh", "redis-server", "/usr/local/etc/redis/redis.conf"}, RedisConn{Conf: "/usr/local/etc/redis/redis.conf"}},
		{[]string{"redis-server"}, RedisConn{}},
		{[]string{"redis-server", "--port", "6380"}, RedisConn{Port: "6380"}},
		// remnawave: TCP off, only a unix socket
		{[]string{"docker-entrypoint.sh", "valkey-server", "--save", "", "--appendonly", "no", "--maxmemory-policy", "noeviction",
			"--loglevel", "warning", "--unixsocket", "/var/run/valkey/valkey.sock", "--unixsocketperm", "777", "--port", "0"},
			RedisConn{Port: "0", Socket: "/var/run/valkey/valkey.sock"}},
		{[]string{"valkey-server", "--unixsocket=/tmp/v.sock", "--port=0"}, RedisConn{Port: "0", Socket: "/tmp/v.sock"}},
		// the last word must not be read past the end
		{[]string{"redis-server", "--requirepass"}, RedisConn{}},
	}
	for _, c := range cases {
		if got := RedisArgs(c.args); got != c.want {
			t.Errorf("%q: got %+v, want %+v", c.args, got, c.want)
		}
	}
}
