import Config

config :hiveswarm,
  port: 0,
  bootstrap: []

config :hive,
  port: 0,
  transport: Hiveswarm.Transport.TcpPlain
