import Config

config :hive,
  port: 0,
  transport: Hiveswarm.Transport.TcpNoise

if config_env() == :test do
  import_config "test.exs"
end
